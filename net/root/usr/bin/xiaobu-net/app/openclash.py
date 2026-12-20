"""小布的网络设置 - OpenClash 配置管理
管理 OpenClash 的两个关键自定义配置:
1. 出站接口(interface-name): 写 custom/openclash_custom_overwrite.sh 的 ruby_edit 注入行
   - 作用: 让 OpenClash 直连流量走指定的主出口网卡, 解决 mihomo 直连 IPv6 被系统
     ip6 rule (LAN 段 unreachable) 拦堵导致的超时问题
2. 直连规则(域名/IP): 写 custom/openclash_custom_rules.list 的 rules: 活跃区
   - 类型自动识别: 裸主域(baidu.com)->DOMAIN-SUFFIX 整域; 带前缀(www.baidu.com)->DOMAIN 精确;
     IPv4->IP-CIDR; IPv6->IP-CIDR6; 均自动补全规则格式
本模块只负责读写这两个文件, 重启 OpenClash 由前端按钮触发(/etc/init.d/openclash restart)
"""
import io
import time
import re
import shutil
import os
import shlex
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("openclash")

router = APIRouter()

# ==================================================================
# 文件路径
# ==================================================================
CUSTOM_DIR = "/etc/openclash/custom"
OVERWRITE_FILE = f"{CUSTOM_DIR}/openclash_custom_overwrite.sh"
RULES_FILE = f"{CUSTOM_DIR}/openclash_custom_rules.list"
FAKE_FILTER_FILE = f"{CUSTOM_DIR}/openclash_custom_fake_filter.list"
BACKUP_DIR = f"{CUSTOM_DIR}/.xiaobu_backup"

# ruby_edit 注入行关键字(识别/删除出站接口绑定行)
_IFNAME_MARK = "ruby_edit"

# ==================================================================
# OpenClash UCI 联动开关(写 OpenClash 插件自身的 UCI 配置)
#   - ipv6_dns                  : "允许 IPv6 类型 DNS 解析"(settings.lua -> IPV6 DNS Resolve)
#   - enable_custom_clash_rules : "自定义规则 Custom Clash Rules"(config-overwrite.lua)
# 项目2 "Fake-IP 放行域名"滑动开关显示状态 = 两者都勾选才为开启;
# 当主人手动划开到开启时, 自动把这两个勾选框也设为勾选(写入并存档 UCI, 需重启 OpenClash 生效)。
# ==================================================================
_OC_REQ_FLAGS = ["ipv6_dns", "enable_custom_clash_rules"]


def _read_oc_flag(name):
    """读 OpenClash 插件 UCI 布尔项, 返回 True/False"""
    ok, out = system.run(["uci", "get", f"openclash.config.{name}"], timeout=5)
    if not ok:
        return False
    return out.strip() == "1"


def _write_oc_flag(name, val):
    """写 OpenClash 插件 UCI 布尔项并 commit, 失败抛错"""
    v = "1" if val else "0"
    ok, _ = system.run(["uci", "set", f"openclash.config.{name}={v}"], timeout=5)
    if not ok:
        raise RuntimeError(f"uci set {name} 失败")
    system.run(["uci", "commit", "openclash"], timeout=5)


def _read_oc_req_flags():
    """读联动所需两个勾选框的当前状态, 返回 {ipv6_dns, enable_custom_clash_rules}"""
    return {f: _read_oc_flag(f) for f in _OC_REQ_FLAGS}


def _read_outbound_iface():
    """从 overwrite 脚本读取当前绑定的出站接口(容忍带 \' 转义), 无则返回空"""
    try:
        with open(OVERWRITE_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "interface-name" not in line:
                    continue
                # 从行里抠出最后一个引号包裹的值
                parts = re.findall(r"['\"]([^'\"]+)['\"]", line)
                if parts:
                    return parts[-1].strip()
    except Exception:
        pass
    return ""


def _has_outbound_iface():
    """overwrite 脚本是否已存在出站接口绑定行"""
    return bool(_read_outbound_iface())


def _set_outbound_iface(iface: str):
    """先删全部 interface-name 绑定行, 再在 exit 0 前插入一条干净的绑定行"""
    with open(OVERWRITE_FILE, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    out = []
    for ln in lines:
        if "interface-name" in ln and "ruby_edit" in ln:
            continue  # 删除旧绑定行
        out.append(ln)
    if iface:
        # 在 exit 0 之前插入, 格式须与原始一致: ruby_edit "$CONFIG_FILE" "['interface-name']" "'<值>'"
        new_line = (
            '    ruby_edit "$CONFIG_FILE" "[\'interface-name\']" "\''
            + iface
            + '\'"\n'
        )
        idx = next((i for i, l in enumerate(out) if l.strip().startswith("exit ")
                    or l.strip() == "exit 0"), None)
        if idx is not None:
            out.insert(idx, new_line)
        else:
            out.append(new_line + "exit 0\n")
    with open(OVERWRITE_FILE, "w", encoding="utf-8") as f:
        f.writelines(out)


def _backup(path: str):
    """保存前备份原文件(带时间戳), 仅保留最近若干份.
    文件不存在时直接返回: 未安装 OpenClash 时 /etc/openclash/custom 下还没有文件,
    备份导入仍需把配置写下来(装 OpenClash 后生效), 不能被 FileNotFoundError 卡住。"""
    try:
        if not os.path.exists(path):
            return
        os.makedirs(BACKUP_DIR, exist_ok=True)
        name = os.path.basename(path)
        ts = __import__("time").strftime("%Y%m%d_%H%M%S")
        dst = os.path.join(BACKUP_DIR, f"{name}.{ts}")
        shutil.copy2(path, dst)
        # 清理同文件超过 10 份的旧备份
        pat = re.compile(re.escape(name) + r"\.\d{8}_\d{6}$")
        olds = sorted(
            p for p in os.listdir(BACKUP_DIR) if pat.match(p)
        )
        for old in olds[:-10]:
            try:
                os.remove(os.path.join(BACKUP_DIR, old))
            except OSError:
                pass
    except Exception as e:
        log.warning(f"备份失败 {path}: {e}")


# ==================================================================
# 网卡列表
# ==================================================================
def _list_ifaces():
    """列出可用出站接口(供下拉框): 内核真实网卡 + 活跃 + 有全局地址(排除仅链路本地fe80)
    排除 lo、纯内网/无全局地址的物理口(如PPPoE拨号后的eth0只有fe80)、逻辑接口名(如PPPOE)
    PPP 点对点接口(state=UNKNOWN)也算活跃。mihomo 的 interface-name 需要内核 ifname 且能真正出站
    返回: [{"name": 内核名, "ipv4": [...], "ipv6": [...], "up": bool}]
    """
    # 1. 收集有全局地址(非 fe80/127/::1/lo)的接口
    addr_map = {}
    ok, out = system.run(["ip", "-o", "addr", "show"], timeout=5)
    if ok:
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+.*\binet6?\s+(\S+)/?", line)
            if not m:
                continue
            name = m.group(1)
            if name == "lo":
                continue
            addr = m.group(2).split("/")[0]
            is6 = " inet6 " in line
            # 跳过链路本地(fe80::)和回环(127./::1)
            if addr.startswith("fe80") or addr == "::1" or addr.startswith("127."):
                continue
            a = addr_map.setdefault(name, {"ipv4": [], "ipv6": []})
            if is6:
                if addr not in a["ipv6"]:
                    a["ipv6"].append(addr)
            else:
                if addr not in a["ipv4"]:
                    a["ipv4"].append(addr)
    # 2. 活跃状态(PPP 接口 state=UNKNOWN 也算活跃)
    active = set()
    ok2, out2 = system.run(["ip", "-o", "link", "show"], timeout=5)
    if ok2:
        for line in out2.splitlines():
            m = re.match(r"^\d+:\s+(\S+):\s+.*state\s+(\S+)", line)
            if m and m.group(2) in ("UP", "UNKNOWN"):
                active.add(m.group(1))
    # 3. 组装: 只留有全局地址且活跃的
    result = []
    for name, addrs in sorted(addr_map.items()):
        if name not in active:
            continue
        result.append({"name": name, "ipv4": addrs["ipv4"], "ipv6": addrs["ipv6"], "up": True})
    return result


# OpenClash 是否已安装的检测脚本路径(安装后会提供该 init 脚本)
_OC_INIT = "/etc/init.d/openclash"


def openclash_installed():
    """检测宿主机是否安装了 OpenClash 插件.

    只以 init 脚本是否存在为准(openclash 安装后必然提供 /etc/init.d/openclash)。
    不再用 uci openclash 配置兜底: 备份导入时即使没装 OpenClash 也会先写
    /etc/config/openclash(等装上后生效), 用 uci 判断会把「没装」误判成「已装」,
    导致前端错误地取消未安装遮蔽、以及启动时误触发应用逻辑。
    """
    return os.path.exists(_OC_INIT) and os.access(_OC_INIT, os.X_OK)


@router.get("/installed")
async def get_installed():
    """返回宿主机是否安装了 OpenClash:
    {success: True, data: {installed: bool}}
    前端据此决定是否用遮蔽罩罩住 OpenClash 设置区(未安装时)。
    """
    return {"success": True, "data": {"installed": openclash_installed()}}


@router.get("/interfaces")
async def list_interfaces():
    """列出全部接口/网卡(下拉框用)"""
    return {"success": True, "data": _list_ifaces()}


@router.get("/interfaces/active")
async def list_active_interfaces():
    """列出接口及其运行状态/IPv6, 供展示"""
    return {"success": True, "data": system.collect_interfaces()}


# ==================================================================
# 直连规则: 类型自动识别 + 序列化
# ==================================================================
# 默认常见顶级域/多级后缀(识别"裸主域"): 可被主人增删(db 存于 uci xiaobunet oc_tld list)
# 域名去掉首标签后剩余命中此集合 -> 无前缀 -> 整域。例外: com.cn / cn.com 本身作主域后缀 -> 整域
_DEFAULT_TLDS = [
    "com", "net", "org", "cn", "edu", "gov", "mil", "int", "info", "biz", "name", "mobi", "pro", "tel", "asia",
    "top", "xyz", "club", "online", "site", "tech", "store", "app", "dev", "io", "ai", "me", "cc", "tv", "vc",
    "co", "uk", "jp", "us", "de", "fr", "ru", "au", "ca", "br", "in", "it", "es", "nl", "se", "pl", "kr", "hk", "tw", "mo",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "bj.cn", "sh.cn", "gd.cn",
    "cn.com", "com.hk", "co.uk", "com.au", "com.br", "com.mx", "com.sg", "com.my",
    "org.uk", "net.uk", "me.uk", "ltd.uk", "plc.uk", "co.jp", "ne.jp", "or.jp", "ac.jp",
]

# uci 路径: 主域后缀表存于项目2配置 xiaobunet 的 @config[0].oc_tld list
_TLD_UCI_LIST = "xiaobunet.@config[0].oc_tld"


def _get_tlds():
    """读取主域后缀表: 优先 uci xiaobunet oc_tld, 无则用默认表
    uci show 输出 list 形如: xiaobunet.config.oc_tld='com' 'cn' 'com.cn'
    """
    ok, out = system.run(["uci", "show", "xiaobunet"], timeout=5)
    tlds = []
    if ok:
        for line in out.splitlines():
            if "oc_tld" not in line:
                continue
            val = line.split("=", 1)[1] if "=" in line else ""
            items = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", val)
            tlds = [p[0] or p[1] or p[2] for p in items if any(p)]
            break
    if tlds:
        return tlds
    return list(_DEFAULT_TLDS)


def _save_tlds(tlds):
    """全量写主域后缀表到 uci xiaobunet oc_tld list(先清后写), 返回是否成功"""
    # 先删旧 list
    system.run(["uci", "-q", "delete", _TLD_UCI_LIST], timeout=5)
    if tlds:
        for t in tlds:
            system.run(["uci", "-q", "add_list", f"{_TLD_UCI_LIST}={t}"], timeout=5)
    ok, _ = system.run(["uci", "commit", "xiaobunet"], timeout=5)
    return ok


@router.get("/tlds")
async def get_tlds():
    """读主域后缀表"""
    return {"success": True, "data": _get_tlds()}


class TldsIn(BaseModel):
    tlds: list = []


@router.put("/tlds")
async def save_tlds(body: TldsIn):
    """全量保存主域后缀表(前端传整个数组)"""
    cleaned = []
    for t in (body.tlds or []):
        s = str(t).strip().strip("'\"").lower()
        if s and s not in cleaned:
            if not re.match(r"^[a-z0-9]+(\.[a-z0-9]+)*$", s):
                raise HTTPException(400, f"后缀 [{s}] 格式非法(仅字母数字/点)")
            cleaned.append(s)
    if not _save_tlds(cleaned):
        raise HTTPException(500, "写入主域后缀表失败")
    log.info(f"主域后缀表已保存: {len(cleaned)} 项")
    return {"success": True, "message": "主域后缀表已保存", "data": cleaned}


# ==================================================================
# Fake-IP 放行域名: 读写 /etc/openclash/custom/openclash_custom_fake_filter.list
# + UCI 开关 custom_fakeip_filter (0=关 1=开)
# 放行规则(每行一个): OpenClash/mihomo 语法
#   +.domain  主域+所有子域(含根)  例: +.baidu.com
#   domain    仅精确子域          例: music.163.com
# ==================================================================
_FAKE_FILTER_UCI = "openclash.config.custom_fakeip_filter"

# 放行列表文件里非放行项的注释/尾部行(纯注释、空行、非 域名/+.域 格式)系统会自动忽略

def _read_fake_filter_enabled():
    """读 Fake-IP 放行总开关: uci custom_fakeip_filter=='1' -> 开"""
    ok, out = system.run(["uci", "get", _FAKE_FILTER_UCI], timeout=5)
    return ok and out.strip() == "1"


def _read_fake_filter_list():
    """读放行列表: 只解析 本项目托管块(xiaobu-fake-filter-start/end 之间) 的域名条目.
    内置系统项其它区块(如 *.lan / +.qq.com 等)不展示, 保证面板只显示主人自己添加的域名。
    存储形式: 带 '+' 前缀(如 +.baidu.com)表示含根通配。
    返回: ["baidu.com", "dnas.baidu.com"] (域名形式, 不带 +. 前缀)
    """
    items = []
    block_start = "#===xiaobu-fake-filter-start==="
    block_end = "#===xiaobu-fake-filter-end==="
    in_block = False
    try:
        with open(FAKE_FILTER_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if s == block_start:
                    in_block = True
                    continue
                if s == block_end:
                    in_block = False
                    continue
                if not in_block:
                    continue
                # 仅在托管块内收集
                if not s or s.startswith("#"):
                    continue
                dom = (s[1:] if s.startswith("+") else s).lstrip(".").strip().rstrip(".")
                if not dom or dom.startswith("*"):
                    continue
                if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-]*(\.[a-zA-Z0-9\-]+)+$", dom):
                    continue
                low = dom.lower().lstrip(".")
                if low not in items:
                    items.append(low)
    except Exception as e:
        log.warning(f"读取 fake filter 失败: {e}")
    # 兼容: 托管块尚不存在(旧版手写 +.xxx 在文件其它位置)时, 回退收集带 '+' 前缀的域名到列表,
    # 便于首次保存后平滑迁移进托管块。为避免捞到 OpenClash 内置放行项(如 +.qq.com),
    # 只从 '放行自用'/'xiaobu' 注释行之后收集。
    if not items:
        try:
            custom_started = False
            with open(FAKE_FILTER_FILE, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    s = line.strip()
                    if not custom_started and (("放行自用" in s) or ("xiaobu" in s.lower())):
                        custom_started = True
                        continue
                    if custom_started and s:
                        if s.startswith("#"):
                            continue
                        if s.startswith("+"):
                            dom = s[1:].lstrip(".").strip().rstrip(".")
                            if re.match(r"^[a-zA-Z0-9][a-zA-Z0-9\-]*(\.[a-zA-Z0-9\-]+)+$", dom) and dom not in items:
                                items.append(dom.lower())
        except Exception:
            pass
    return items


def _normalize_fake_filter_domain(v: str):
    """规范化放行域名: 去协议/路径/端口, 小写, 去前后点; 返回 (域名, 统一为 '+.域名' 形式).
    例: https://dnas.baidu.com:445/ -> dnas.baidu.com ; www.BAIDU.com -> www.baidu.com"""
    v = str(v or "").strip()
    if not v:
        raise ValueError("域名不能为空")
    if "://" in v or "/" in v or "?" in v or "#" in v or ":" in v:
        try:
            from urllib.parse import urlsplit
            host = urlsplit(v if "://" in v else "//" + v).hostname or ""
            if host:
                v = host
        except Exception:
            pass
    v = v.strip().strip("'\"").strip().lstrip(".").rstrip(".").lower()
    if not v or not re.match(r"^[a-zA-Z0-9*]([a-zA-Z0-9\-*]*\.)*[a-zA-Z0-9\-]+$", v):
        raise ValueError("无法识别的域名")
    if v.startswith("*"):
        raise ValueError("不支持通配符 *，请输入具体域名")
    return v


def _save_fake_filter(enabled: bool, domains: list):
    """保存 Fake-IP 放行: 全量重写列表文件(仅本项目托管条目) + 写 UCI 开关.
    domains: 域名列表(不带 +. 前缀), 写入文件时统一转成 '+.域名' 形式(含根通配)。
    说明: 列表文件还包含 OpenClash 默认的内置放行项(如 *.lan 等), 本项目只追加/维护自己的条目,
    因此全量重写时需保留文件里非内建的其他条目(合并), 避免覆盖丢失系统内置。
    策略: 读取旧文件, 去掉本项目曾写入的条目, 追加新条目 -> 保持系统内置不受影响。
    """
    # 1. 合并: 保留旧文件里 非本项目管理 的内置条目(注释/系统项等), 只替换本项目放行的域名行
    try:
        with open(FAKE_FILTER_FILE, "r", encoding="utf-8", errors="replace") as f:
            old_lines = f.read().splitlines()
    except Exception:
        old_lines = []

    # 本项目托管标记: 用独立注释块包裹, 便于反复读写不污染内置项
    block_start = "#===xiaobu-fake-filter-start==="
    block_end = "#===xiaobu-fake-filter-end==="
    kept = []
    in_block = False
    skip_old_mark = 0   # >0 时跳过旧版"放行自用"手写块(兼容迁移)
    for ln in old_lines:
        s = ln.strip()
        if s == block_start:
            in_block = True
            continue
        if s == block_end:
            in_block = False
            continue
        if not in_block:
            # 旧版手写块: “放行自用”注释行 -> 跳过该域(其下 +.xxx / 空行都归托管块管)
            if skip_old_mark:
                # 连续跳过到非 放行/+./ 空行 为止
                if s.startswith("+") or s == "" or s.startswith("#放行自用") or "放行自用" in s:
                    continue
                else:
                    skip_old_mark = 0
            elif ("放行自用" in s) or ("xiaobu" in s.lower() and "fake-filter" in s.lower()):
                skip_old_mark = 1
                continue
            kept.append(ln)

    # 2. 追加本项目托管块
    lines = list(kept)
    if lines and lines[-1].strip() != "":
        lines.append("")
    lines.append(block_start)
    lines.append("# 放行自用域名(不入fake-ip,走真实解析) -- 由 xiaobu-net 面板托管")
    seen = set()
    for d in domains:
        dd = d.strip().lstrip(".").lower()
        if not dd:
            continue
        if dd.startswith("+"):
            dd = dd[1:]
        key = "+." + dd
        if key in seen:
            continue
        seen.add(key)
        lines.append(key)
    lines.append(block_end)

    # 3. 写文件
    _backup(FAKE_FILTER_FILE)
    try:
        with open(FAKE_FILTER_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip("\n") + "\n")
    except Exception as e:
        log.error(f"写 fake filter 失败: {e}")
        raise HTTPException(500, f"写入放行列表失败: {e}")

    # 4. 写 UCI 开关
    try:
        system.run(["uci", "-q", "set", f"{_FAKE_FILTER_UCI}={1 if enabled else 0}"], timeout=5)
        system.run(["uci", "-q", "commit", "openclash"], timeout=5)
    except Exception as e:
        log.warning(f"写 UCI 开关失败: {e}")
        raise HTTPException(500, f"写入开关失败: {e}")

    # 5. 清除 OpenClash Quick Start 标记, 保证下次重启会重建运行配置并合并新放行项
    #    (2026-12-01: 只改 Fake-IP 放行时也必须清, 否则 watchdog 的 write_run_quick
    #     会把标记写回, 重启时误判"配置没变"而跳过 Fake-IP 合并)
    system.run(["rm", "-f", "/tmp/openclash.change"], timeout=5)
    log.info("已清除 OpenClash Quick Start 标记(Fake-IP 放行保存后)")


def _classify(value: str, tld_set=None):
    """根据输入内容识别规则类型, 返回 (type, rule_line)
    规则行自动补全:
      无前缀裸主域  baidu.com / baidu.com.cn  -> - DOMAIN-SUFFIX,<域>,DIRECT (整域)
      有前缀子域    jnas.baidu.com / www.baidu.com / 222.xxx.com -> - DOMAIN,<域>,DIRECT (精确)
      例外: com.cn / cn.com 本身按裸主域(整域)处理
      IPv4 -> - IP-CIDR,1.2.3.4,DIRECT,no-resolve
      IPv6 -> - IP-CIDR6,240e::1,DIRECT,no-resolve
    """
    v = str(value or "").strip().strip("\"'")
    if not v:
        raise ValueError("内容不能为空")
    # 自动提取纯净 IP/域名: 含 URL/路径特征(协议头 :// 或 / ? #)时, 去掉协议/端口/路径/参数/锚点/尾部斜杠
    # 例: http://144.34.183.119/ -> 144.34.183.119 ; https://jnas.baidu.com:8080/x?a=1 -> jnas.baidu.com ; www.baidu.com/ -> www.baidu.com
    # 纯裸 IPv6(240e::1)不含这些特征, 不会被误拆
    if "://" in v or "/" in v or "?" in v or "#" in v:
        try:
            from urllib.parse import urlsplit
            host = (urlsplit(v if "://" in v else "//" + v).hostname or "").strip().strip(".").strip()
            if host:
                v = host
        except Exception:
            pass
    low = v.lower()
    # IPv4
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v):
        return "ipv4", f"IP-CIDR,{v},DIRECT,no-resolve"
    # IPv6 (含冒号, 且为十六进制/冒号/点)
    if ":" in v and re.match(r"^[0-9a-fA-F:.]*$", v) and \
            re.match(r"^[0-9a-fA-F:]+$", v.replace("::", "")):
        return "ipv6", f"IP-CIDR6,{v},DIRECT,no-resolve"
    # 域名: 校验基本域名结构
    if not re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)*[a-zA-Z0-9\-]+$", low):
        raise ValueError("无法识别的输入(需为域名或IP)")
    labels = low.split(".")
    # 去首标签后剩余命中 TLD 表 -> 无前缀 -> 整域SUFFIX; 否则首标签是子域前缀 -> 子域
    rest = ".".join(labels[1:])
    tld_set = tld_set if tld_set is not None else set(_get_tlds())
    if rest in tld_set:
        return "domain-suffix", f"DOMAIN-SUFFIX,{low},DIRECT"
    return "domain", f"DOMAIN,{low},DIRECT"


def _parse_existing_rules(text: str):
    """解析 custom rules 文件 rules: 活跃区的规则为列表条目
    返回: [{"raw": 规则行原样, "type":..., "value":..., "rule":规则行}]
    """
    items = []
    in_rules = False
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s == "rules:":
            in_rules = True
            continue
        # 活跃区结束: 遇到 ## 注释模板行(general 的 rules 里 ## 开头为示例)
        if in_rules and (s.startswith("##") or s.startswith("#")):
            break
        if in_rules and s.startswith("- "):
            rule = s[2:].strip()
            if not rule or any(k in rule for k in ("PROCESS", "SRC-", "DST-", "IN-PORT", "IN-USER", "IN-NAME", "IN-TYPE", "IN-NAME", "REMATCH", "GEOSITE", "GEOIP", "SRC-GEOIP", "SRC-IP", "AND,", "OR,", "NOT,", "SUB-RULE", "MATCH", "NETWORK", "DSCP", "UID,")):
                # 忽略非 域名/IP 类规则(不归本模块管), 但保留展示? 为避免误解, 仅管理域名/IP类
                continue
            # 解析 value
            val = ""
            if rule.startswith("DOMAIN-SUFFIX,"):
                val = rule.split(",")[1]
                typ = "domain-suffix"
            elif rule.startswith("DOMAIN,"):
                val = rule.split(",")[1]
                typ = "domain"
            elif rule.startswith("IP-CIDR,"):
                val = rule.split(",")[1]
                typ = "ipv4"
            elif rule.startswith("IP-CIDR6,"):
                val = rule.split(",")[1]
                typ = "ipv6"
            else:
                continue
            items.append({"type": typ, "value": val, "rule": rule})
    return items


# ==================================================================
# 读当前配置
# ==================================================================
@router.get("/config")
async def get_config():
    """读当前 OpenClash 配置状态:
    outbound_iface: 当前绑定的出站接口(无则空)
    outbound_enabled: 是否启用了出站接口绑定
    rules: 现有直连规则列表[{type,value,rule}]
    """
    # 1. 出站接口
    iface = ""
    enabled = False
    try:
        iface = _read_outbound_iface()
        enabled = bool(iface)
    except Exception as e:
        log.warning(f"读取 overwrite 失败: {e}")

    # 2. 直连规则
    rules = []
    try:
        text2 = open(RULES_FILE, "r", encoding="utf-8").read()
        rules = _parse_existing_rules(text2)
    except Exception as e:
        log.warning(f"读取 rules 失败: {e}")

    return {
        "success": True,
        "data": {
            "outbound_iface": iface,
            "outbound_enabled": enabled,
            "rules": rules,
            # 直连规则总开关(== OpenClash enable_custom_clash_rules)
            "rule_enabled": _read_oc_flag("enable_custom_clash_rules"),
            # Fake-IP 放行滑动开关联动所需: OpenClash 插件两个勾选框状态
            "prereq": _read_oc_req_flags(),
        },
    }


# ==================================================================
# 保存配置(写两个文件)
# ==================================================================
class OCConfigIn(BaseModel):
    outbound_enabled: bool = False
    outbound_iface: str = ""
    rule_enabled: bool = True   # 直连规则总开关(写 OpenClash enable_custom_clash_rules)
    rules: list = None   # [{type, value}]   # None=本次不修改规则(避免误清空); 数组=全量重写


@router.post("/config")
async def save_config(body: OCConfigIn):
    """保存 OpenClash 配置:
    - 出站接口: 开关开 -> overwrite 脚本加 ruby_edit 行(exit 0 前); 关 -> 删除该行
    - 直连规则: 全量重写 rules 活跃区
    """
    changed = False

    # ---- 0. 直连规则总开关: 写 OpenClash enable_custom_clash_rules ----
    try:
        cur_r = _read_oc_flag("enable_custom_clash_rules")
        want_r = bool(body.rule_enabled)
        if cur_r != want_r:
            ok, out = system.run(["uci", "set", f"openclash.config.enable_custom_clash_rules={'1' if want_r else '0'}"], timeout=8)
            if not ok:
                log.error(f"写 enable_custom_clash_rules 失败: {out}")
            ok2, _ = system.run(["uci", "commit", "openclash"], timeout=8)
            if ok and ok2:
                log.info(f"直连规则总开关: {'开启' if want_r else '关闭'}")
                changed = True
    except Exception as e:
        log.error(f"写 enable_custom_clash_rules 异常: {e}")

    # ---- 1. 出站接口 ----
    iface = (body.outbound_iface or "").strip().strip("'\"")
    want_enabled = body.outbound_enabled and bool(iface)
    try:
        if os.path.exists(OVERWRITE_FILE):
            cur = _read_outbound_iface()
            if want_enabled:
                if cur != iface:
                    # 新增或切换
                    _backup(OVERWRITE_FILE)
                    _set_outbound_iface(iface)
                    log.info(f"出站接口绑定: {iface}")
                    changed = True
            else:
                if cur:
                    # 关闭 -> 删除绑定
                    _backup(OVERWRITE_FILE)
                    _set_outbound_iface("")
                    log.info("出站接口绑定已禁用")
                    changed = True
    except Exception as e:
        log.error(f"写 overwrite 失败: {e}")
        raise HTTPException(500, f"写出站接口配置失败: {e}")

    # ---- 2. 直连规则(全量重写活跃区) ----
    # 仅当请求携带 rules 字段(非 None)时才重写; 未携带则保留现有规则(防止只保存开关时误清空)
    if body.rules is not None:
        new_rules = []
        for it in (body.rules or []):
            val = str(it.get("value", "") if isinstance(it, dict) else it).strip()
            if not val:
                continue
            try:
                _typ, line = _classify(val, tld_set=set(_get_tlds()))
            except ValueError as e:
                raise HTTPException(400, f"规则 [{val}] 无效: {e}")
            if line not in [x[1] for x in new_rules]:
                new_rules.append((_typ, line))

        try:
            if os.path.exists(RULES_FILE):
                _backup(RULES_FILE)
                text = open(RULES_FILE, "r", encoding="utf-8").read()
                lines = text.splitlines()
                # 找到 rules: 行, 重写其后的活跃区(到第一个 ## 注释模板行止)
                output = []
                idx = -1
                for i, l in enumerate(lines):
                    if l.strip() == "rules:":
                        idx = i
                        break
                if idx >= 0:
                    # 保留 rules: 之前的所有内容(rule-providers 等)
                    output = lines[: idx + 1]
                    output.append("")
                    # 写入新的活跃规则
                    for _t, line in new_rules:
                        output.append(f"- {line}")
                    # 追加原文件的注释模板部分(rules: 之后到文件尾, 但不含旧的活跃规则)
                    tail_start = idx + 1
                    # 找到第一个 ## 注释
                    tmpl = []
                    for l in lines[tail_start:]:
                        s = l.strip()
                        if s.startswith("##") or s.startswith("#"):
                            tmpl.append(l)
                    output.append("")
                    output.extend(tmpl)
                    open(RULES_FILE, "w", encoding="utf-8").write("\n".join(output) + "\n")
                    log.info(f"直连规则已保存: {len(new_rules)} 条")
                    # 清除 OpenClash Quick Start 标记, 下次重启时完整处理(注入 custom rules)
                    ok_qs, _ = system.run(["rm", "-f", "/tmp/openclash.change"], timeout=5)
                    log.info("已清除 OpenClash Quick Start 标记(/tmp/openclash.change), 下次重启将完整注入直连规则")
                    changed = True
        except Exception as e:
            log.error(f"写 rules 失败: {e}")
            raise HTTPException(500, f"写直连规则失败: {e}")

    return {"success": True, "message": "配置已保存" if changed else "配置无变化"}


# ==================================================================
# 重启 OpenClash
#   2026-12-01 修复: OpenClash 启动带 Quick Start 机制
#   (/tmp/openclash.change 存在且各文件修改时间与记录一致 -> 跳过运行配置重建)。
#   面板保存时虽然删过该标记, 但 OpenClash 的 watchdog 会在"保存"和"重启"之间
#   因 UCI 变更自动 reload 防火墙, reload 结束调用 write_run_quick 又把标记写回,
#   并且记录的就是刚改过文件的最新时间 -> 重启时误判"配置没变" -> 新直连规则和
#   Fake-IP 放行全部没写进运行配置, 流量继续落到最后的 Match 走代理。
#   所以这里:
#     1) 把"删标记 + 重启"放进同一条 shell 命令, 不给 watchdog 插空档;
#     2) 重启后校验运行配置是否真的包含直连规则/Fake-IP 放行, 缺失就再强制重建一次;
#     3) 仍缺失时如实返回, 前端可提示主人检查。
# ==================================================================
def _running_config_path() -> str:
    """返回 mihomo 当前使用的运行配置文件路径(优先从进程 -f 参数取, 兜底用 uci)"""
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    cmd = f.read().split(b"\0")
            except Exception:
                continue
            if not any(b"/clash" in c for c in cmd):
                continue
            try:
                idx = cmd.index(b"-f")
            except ValueError:
                continue
            if idx + 1 < len(cmd) and cmd[idx + 1]:
                p = cmd[idx + 1].decode("utf-8", "replace").strip()
                if p and os.path.exists(p):
                    return p
    except Exception:
        pass
    # 兜底: uci config_path 指向 /etc/openclash/config/xxx.yaml, 运行配置在同级 /etc/openclash/xxx.yaml
    ok, out = system.run(["uci", "get", "openclash.config.config_path"], timeout=5)
    p = out.strip()
    if ok and p:
        if p.startswith("/etc/openclash/config/"):
            return os.path.join("/etc/openclash", os.path.basename(p))
        return p
    return ""


def _wait_core_ready(timeout: int = 90) -> bool:
    """等待重启后 mihomo(clash) 进程起来, 最长 timeout 秒"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        ok, out = system.run(["pidof", "clash"], timeout=5)
        if ok and out.strip():
            return True
        time.sleep(2)
    return False


def _runtime_config_missing():
    """校验本次保存的直连规则 / Fake-IP 放行是否已写入运行配置。
    返回: 缺失项列表(空列表=全部生效); None=运行配置读不到(无法判断, 不报错)。
    """
    path = _running_config_path()
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except Exception:
        return None

    missing = []
    # 1) 直连规则(仅总开关开启时校验)
    if _read_oc_flag("enable_custom_clash_rules"):
        try:
            with open(RULES_FILE, "r", encoding="utf-8", errors="replace") as f:
                items = _parse_existing_rules(f.read())
        except Exception:
            items = []
        for it in items:
            if f"- {it['rule']}" not in text:
                missing.append(it["rule"])
    # 2) Fake-IP 放行(仅放行开关开启时校验)
    if _read_fake_filter_enabled():
        try:
            for d in _read_fake_filter_list():
                if f"+.{d}" not in text:
                    missing.append(f"fake-ip-filter: +.{d}")
        except Exception:
            pass
    return missing


@router.post("/restart")
async def restart_openclash():
    """重启 OpenClash 并确保新规则真正写进运行配置(规避 Quick Start 误判)"""
    missing = None
    attempts = 2
    for i in range(attempts):
        # 同一条 shell 里先删标记再 exec restart, 避免两次命令之间被 watchdog 写回
        ok, out = system.run(
            ["/bin/sh", "-c", "rm -f /tmp/openclash.change; exec /etc/init.d/openclash restart"],
            timeout=180,
        )
        if not ok:
            # 可能已停止或路径不同
            log.warning(f"重启 OpenClash 返回非0: {out}")
        _wait_core_ready(90)
        time.sleep(2)
        missing = _runtime_config_missing()
        if not missing:   # [] 或 None 都视为通过(读不到运行配置时不能误报)
            break
        log.warning(
            f"运行配置仍缺少 {len(missing)} 项(第 {i + 1} 次重启后), 强制再重建: {missing[:5]}"
        )
    log.info("OpenClash 已触发重启")
    if missing:
        return {
            "success": True,
            "message": f"OpenClash 已重启, 但有 {len(missing)} 项配置未写入运行配置, 请检查 OpenClash 日志",
            "missing": missing[:20],
        }
    return {"success": True, "message": "OpenClash 已重启, 配置已生效"}


# ==================================================================
# 修复局域网IP地址不可访问 (放行全部端口防火墙规则)
#   按钮互斥状态: 检测“src=wan 且 无端口限定(dest_port 为空) 且 target=ACCEPT”的
#   lan 入站/full 规则是否存在。检测依据是规则内容特征(非规则名), 手动改名不影响判定。
#   添加时: uci 写 /etc/config/firewall 一条 src=wan 无 dest_port 的 ACCEPT 规则(持久,重启不丢)。
# ==================================================================

# 该功能标记规则名(仅用于便于人工识别; 判定不依赖它)
_LANFIX_RULE_NAME = "xiaobu-lanfix-allow-all"


def _lanfix_rules():
    """返回当前配置里符合“放行全部端口(无 dest_port) 的 wan 入站 ACCEPT 规则”的 uci 段列表"""
    ok, out = system.run(["uci", "show", "firewall"], timeout=8)
    if not ok:
        return []
    # 收集: 每个 @rule[n] 的 name/src/dest/dest_port/target
    rules = {}
    order = []
    lines = out.splitlines()
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        if "=rule" in ln:
            sec = ln.split("=")[0]
            rules[sec] = {}
            order.append(sec)
            continue
        if "=" in ln:
            key, _, val = ln.partition("=")
            key = key.strip()
            val = val.strip()
            # uci show 输出形如 firewall.@rule[12].src='wan' 或 firewall.@rule[12]=rule
            if key.startswith("firewall.@rule[") or key.startswith("firewall.@forwarding["):
                pass
            m = key.rfind(".")
            if m < 0:
                continue
            sec = key[:m]
            attr = key[m + 1:]
            if sec in rules:
                rules[sec][attr] = val.strip("'")
    res = []
    for sec in order:
        r = rules.get(sec)
        if not r:
            continue
        # 放行全部端口: src=wan, target=ACCEPT, 无 dest_port(或为空),
        #   且 proto=all(或 proto 未指定)。排除 icmp/igmp/esp/udp 等带具体协议的规则
        if r.get("src") == "wan" and r.get("target") == "ACCEPT":
            dp = (r.get("dest_port") or "").strip()
            if dp != "":
                continue
            proto = (r.get("proto") or "").strip().lower()
            # 仅当协议为 all/any/空 才视为“放行全部端口”
            if proto not in ("", "all", "any", "tcp", "udp", "tcp udp"):
                continue
            # dest_ip 不能指向组播等特殊地址
            if r.get("dest_ip"):
                continue
            res.append(r)
    return res


@router.get("/lanfix/status")
async def lanfix_status():
    """检测“放行全部端口”规则是否存在"""
    return {"success": True, "exists": bool(_lanfix_rules())}


@router.post("/lanfix")
async def lanfix_add():
    """添加一条放行全部端口(无 dest_port) 的 wan 入站 ACCEPT 规则(幂等)"""
    if _lanfix_rules():
        return {"success": True, "exists": True, "message": "放行全部端口的规则已存在,无需重复添加"}
    try:
        ok, out = system.run(["uci", "add", "firewall", "rule"], timeout=8)
        if not ok:
            log.error(f"uci add rule 失败: {out}")
            return {"success": False, "message": "创建规则失败"}
        sec = out.strip()
        # 逐字段设置
        setters = [
            ["uci", "set", f"firewall.{sec}.name={_LANFIX_RULE_NAME}"],
            ["uci", "set", "firewall.{0}.src=wan".format(sec)],
            ["uci", "set", "firewall.{0}.dest=lan".format(sec)],
            ["uci", "set", "firewall.{0}.proto=all".format(sec)],
            ["uci", "set", "firewall.{0}.target=ACCEPT".format(sec)],
        ]
        for cmd in setters:
            ok, out = system.run(cmd, timeout=8)
            if not ok:
                log.error(f"设置规则字段失败 {cmd}: {out}")
                return {"success": False, "message": "设置规则字段失败"}
        ok, out = system.run(["uci", "commit", "firewall"], timeout=8)
        if not ok:
            log.error(f"uci commit 失败: {out}")
            return {"success": False, "message": "保存防火墙配置失败"}
        log.info(f"已添加放行全部端口规则: {sec}")
        return {"success": True, "exists": True, "message": "已添加放行全部端口的规则"}
    except Exception as e:
        log.error(f"添加放行规则异常: {e}")
        return {"success": False, "message": f"添加规则异常: {e}"}


# ==================================================================
# Fake-IP 放行域名
# ==================================================================
@router.get("/fakefilter")
async def get_fake_filter():
    """读 Fake-IP 放行配置: enabled(总开关) + domains(放行域名列表, 域名形式不带 +. 前缀)"""
    enabled = _read_fake_filter_enabled()
    domains = _read_fake_filter_list()
    return {"success": True, "data": {"enabled": enabled, "domains": domains}}


class FakeFilterIn(BaseModel):
    enabled: bool = False
    domains: list = []


@router.put("/fakefilter")
async def save_fake_filter(body: FakeFilterIn):
    """保存 Fake-IP 放行:
    domains: 域名列表(可带/不带前缀, 后台统一转 +.域名 含根通配)
    保存后需重启 OpenClash 才生效(前端按钮触发)
    """
    cleaned = []
    for d in (body.domains or []):
        s = str(d).strip()
        if not s:
            continue
        try:
            sd = _normalize_fake_filter_domain(s)
        except ValueError as e:
            raise HTTPException(400, str(e))
        if sd not in cleaned:
            cleaned.append(sd)
    _save_fake_filter(bool(body.enabled), cleaned)
    log.info(f"Fake-IP放行已保存: enabled={body.enabled}, 域名={len(cleaned)} 项: {cleaned}")
    return {"success": True, "message": "Fake-IP 放行已保存", "data": {"enabled": bool(body.enabled), "domains": cleaned}}


# ==================================================================
# Fake-IP 放行滑动开关联动: 设置/回滚 OpenClash 插件两个勾选框
#   ipv6_dns(允许IPv6 DNS) + enable_custom_clash_rules(自定义规则)
# 手动划开滑动开关 -> 将两者写入并存档; 若放弃重启, 调到 rollback 恢复原值
# ==================================================================
class OCFakePrereqBody(BaseModel):
    enable: bool = False  # True=将两个勾选框设为勾选并存档


class OCFakeRollbackBody(BaseModel):
    old: dict = {}  # 原值快照 {ipv6_dns: bool, enable_custom_clash_rules: bool}, 用于放弃重启时回滚


@router.post("/fakefilter/prereq")
async def set_fake_prereq(body: OCFakePrereqBody):
    """将 OpenClash 插件两个勾选框(ipv6_dns + enable_custom_clash_rules)写入并存档。
    body.enable=True -> 两个都勾选(设1); body.enable=False -> 两个都反勾选(设0)。
    返回原值(供前端取消/放弃时 rollback 恢复)。
    """
    old = _read_oc_req_flags()
    target = True if body.enable else False
    for f in _OC_REQ_FLAGS:
        cur = _read_oc_flag(f)
        if cur != target:
            _write_oc_flag(f, target)
            log.info(f"Fake-IP滑动开关 设置 OpenClash 选项: {f}={1 if target else 0}")
    return {
        "success": True,
        "message": "已与 OpenClash 配置存档",
        "data": {"old": old, "now": _read_oc_req_flags()},
    }


@router.post("/fakefilter/prereq/rollback")
async def rollback_fake_prereq(body: OCFakeRollbackBody):
    """放弃重启时回滚: 依据 old 里存的原值快照逐个恢复"""
    old = body.old or {}
    if not isinstance(old, dict):
        return {"success": True, "message": "无需回滚"}
    for f in _OC_REQ_FLAGS:
        target = bool(old.get(f, False))
        cur = _read_oc_flag(f)
        if cur != target:
            _write_oc_flag(f, target)
            log.info(f"Fake-IP滑动开关放弃重启, 恢复 OpenClash 选项: {f}={1 if target else 0}")
    return {"success": True, "message": "已放弃修改, 恢复原状态", "data": _read_oc_req_flags()}


# ==================================================================
# 域名→DNS 定向(IPv6 绕开 OpenClash) -- 列表管理
# 每条 = 域名 + 自定义 DNS 地址。保存后生成 dnsmasq 域名定向规则
#   server=/<域名>/<DNS地址>
# 作用: 让该域名(尤其纯 IPv6 的 DDNS 域名)绕过 OpenClash(clash) 的
#   fake-ip + ipv6:false 拦截, 由指定 DNS 直接解析出最新真实 IPv6,
#   避免 OpenClash 缓存旧前缀导致的解析错误。
# 持久文件存 /etc/openclash/custom/ (磁盘), dnsmasq 实际读 conf-dir(/tmp)。
#   /tmp 为内存盘, 重启会丢 -> 项目2服务启动时(tasks.start_all)调用
#   apply_dns_map() 幂等重写 conf 并重载 dnsmasq。
# ==================================================================
DNS_MAP_FILE = f"{CUSTOM_DIR}/openclash_custom_domain_dns_map.list"
DNS_MAP_CONF_NAME = "dnsmasq_xiaobu_dns_map.conf"


def _dnsmasq_conf_dir():
    """动态获取 dnsmasq 的 conf-dir(与 OpenClash 脚本同逻辑),
    取不到回退 /tmp/dnsmasq.d"""
    DEFAULT_CFGID = None
    ok, out = system.run(["uci", "-q", "show", "dhcp.@dnsmasq[0]"], timeout=5)
    if ok:
        for line in out.splitlines():
            if line.startswith("dhcp.") and "=" in line:
                # 行形如 dhcp.cfg01411c=dnsmasq -> 取 cfg01411c
                seg = line.split(".", 2)
                if len(seg) >= 2:
                    DEFAULT_CFGID = seg[1].split("=", 1)[0]
                    break
    if DEFAULT_CFGID:
        ok2, out2 = system.run(
            ["grep", "^conf-dir=", f"/tmp/etc/dnsmasq.conf.{DEFAULT_CFGID}"], timeout=5)
        if ok2 and out2:
            # conf-dir 可能是逗号分隔的多路径, 取第一个
            for part in out2.split():
                if part.startswith("conf-dir="):
                    return part.split("=", 1)[1].split(",")[0]
    return "/tmp/dnsmasq.d"


def _read_dns_map():
    """读持久列表: 每行 `域名 DNS地址`(可 # 注释/空行), 返回 [{domain, dns}] 去重保序"""
    items = []
    seen = set()
    try:
        with open(DNS_MAP_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split()
                if len(parts) < 2:
                    continue
                domain = parts[0].strip().lstrip(".").rstrip(".").lower()
                dns = parts[1].strip()
                if not domain or not dns:
                    continue
                key = (domain, dns)
                if key not in seen:
                    seen.add(key)
                    items.append({"domain": domain, "dns": dns})
    except Exception as e:
        log.warning(f"读取域名定向列表失败: {e}")
    return items


def _normalize_dns_map_domain(v):
    """规范化域名: 去协议/路径/端口, 小写, 去前后点. 支持 *.x 通配前缀(转 dnsmasq 的 /域/)"""
    v = str(v or "").strip()
    if not v:
        raise ValueError("域名不能为空")
    if "://" in v or "/" in v or "?" in v or "#" in v or ":" in v:
        try:
            from urllib.parse import urlsplit
            host = urlsplit(v if "://" in v else "//" + v).hostname or ""
            if host:
                v = host
        except Exception:
            pass
    v = v.strip().strip("'\"").strip().lstrip(".").rstrip(".").lower()
    if not v or not re.match(r"^[a-zA-Z0-9*]([a-zA-Z0-9\-*]*\.)*[a-zA-Z0-9\-]+$", v):
        raise ValueError("无法识别的域名")
    return v


def _normalize_dns_server(v):
    """规范化 DNS 地址: 允许 IPv4 / IPv6 / 域名 或带端口形式 1.2.3.4#5353 / [::1]#5353"""
    v = str(v or "").strip().strip("'\"").strip()
    if not v:
        raise ValueError("DNS地址不能为空")
    if any(c.isspace() for c in v):
        raise ValueError("DNS地址不能包含空格")
    # 去掉 IPv6 的方括号(仅展示用), 保留内部地址
    return v.strip("[]")


def _build_dns_map_conf(items):
    """由列表生成 dnsmasq server= 规则文本(每域一条). 域名前的 *. 去掉(server=/x/ 本身含子域)"""
    lines = ["# 由 xiaobu-net 面板托管(域名绕过OpenClash,走自定义DNS直接解析真实IPV6)"]
    for it in items:
        d = (it.get("domain") or "").lstrip(".").strip()
        dns = (it.get("dns") or "").strip()
        if not d or not dns:
            continue
        # dnsmasq server=/domain/dns 匹配该域及其子域
        lines.append(f"server=/{d}/{dns}")
    return "\n".join(lines) + ("\n" if lines else "")


def apply_dns_map():
    """把持久列表重写到 dnsmasq conf-dir 并重载 dnsmasq(幂等).
    供服务启动(tasks)与保存接口共用。返回 (ok, msg)"""
    items = _read_dns_map()
    conf_dir = _dnsmasq_conf_dir()
    try:
        os.makedirs(conf_dir, exist_ok=True)
        conf_path = os.path.join(conf_dir, DNS_MAP_CONF_NAME)
        text = _build_dns_map_conf(items)
        with open(conf_path, "w", encoding="utf-8") as f:
            f.write(text)
        log.info(f"域名定向DNS conf 已写入 {conf_path} ({len(items)} 条)")
    except Exception as e:
        log.error(f"写域名定向DNS conf 失败: {e}")
        return False, f"写入 dnsmasq 配置失败: {e}"
    # 重载 dnsmasq
    ok, out = system.run(["/etc/init.d/dnsmasq", "restart"], timeout=15)
    if not ok:
        log.warning(f"dnsmasq restart 失败: {out}")
    log.info(f"dnsmasq 已重载(域名定向 {len(items)} 条)")
    return True, f"已生效 {len(items)} 条"


@router.get("/dnsmap")
async def get_dns_map():
    """读当前 域名→DNS 定向列表"""
    return {"success": True, "data": {"items": _read_dns_map()}}


class DnsMapIn(BaseModel):
    items: list = []   # [{domain, dns}]


@router.put("/dnsmap")
async def save_dns_map(body: DnsMapIn):
    """保存 域名→DNS 定向列表: 全量重写持久文件 + 重写 dnsmasq conf + 重载 dnsmasq"""
    cleaned = []
    seen = set()
    for it in (body.items or []):
        if not isinstance(it, dict):
            continue
        try:
            domain = _normalize_dns_map_domain(it.get("domain", ""))
            dns = _normalize_dns_server(it.get("dns", ""))
        except ValueError as e:
            raise HTTPException(400, str(e))
        key = (domain, dns)
        if key in seen:
            continue
        seen.add(key)
        cleaned.append({"domain": domain, "dns": dns})
    # 写持久文件
    try:
        _backup(DNS_MAP_FILE)
        with open(DNS_MAP_FILE, "w", encoding="utf-8") as f:
            for it in cleaned:
                f.write(f"{it['domain']} {it['dns']}\n")
        log.info(f"域名定向DNS列表已保存: {len(cleaned)} 条")
    except Exception as e:
        raise HTTPException(500, f"保存列表失败: {e}")
    # 写 dnsmasq conf + 重载
    ok, msg = apply_dns_map()
    if not ok:
        raise HTTPException(500, msg)
    return {"success": True, "message": f"已保存并生效 {len(cleaned)} 条", "data": {"items": cleaned}}


# ==================================================================
# 修复 OpenClash 面板不能公网访问
#   OpenClash 会把 7874/7890/7891/7892/7893/7895/9090 在 input 链(priority 0)
#   里 reject, 且早于 fw4 的 input_wan ACCEPT, 导致公网进不来。
#   这里用 /etc/nftables.d/ 自定义链(priority -1)在 fw4 之前放行,
#   写入文件 -> firewall reload / 重启都不丢。
# ==================================================================
# 修复 OpenClash 面板不能公网访问
#   OpenClash 会把 7874/7890/7891/7892/7893/7895/9090 在 input 链(priority 0)
#   里 reject, 且早于 fw4 的 input_wan ACCEPT, 导致公网进不来。
#
#   常见误区(2026-10-23 实测踩坑):
#     不要用 /etc/nftables.d/*.nft 建 priority -1 的独立链!
#     nftables 的 accept 只终止"当前链"的遍历, 不会终止整个 hook。
#     fw4 input 链会继续执行, 最终落到 jump handle_reject -> 回 tcp reset。
#     表现为: 规则计数器一直在涨(确实命中并 accept 了), 但外网仍是 ERR_CONNECTION_REFUSED。
#
#   正确做法: 写 /etc/config/firewall 的 uci rule(src=wan, proto=tcp,
#   dest_port=9090, target=ACCEPT), 由 fw4 生成到 input_wan 链,
#   与 80/443 完全同款, 规则持久且重启/reload 都不丢。
# ==================================================================

_OC_WAN_RULE_NAME = "xiaobu-oc-wan-9090"
_OC_WAN_PORT = 9090


def _oc_wan_find_rule():
    """返回现有放行规则的 uci 段引用(如 firewall.cfg4092bd 或 firewall.@rule[52])

    注意: uci show 对匿名段输出 'firewall.@rule[52]=rule',
    对具名段输出 'firewall.cfg4092bd=rule'。
    两者都要能正确识别并返回可用作 uci set 目标的段引用。
    """
    ok, out = system.run(["uci", "show", "firewall"], timeout=8)
    if not ok or not out:
        return None
    cur = None
    fields = {}
    for ln in out.splitlines():
        ln = ln.strip()
        if "=" not in ln:
            continue
        if ln.endswith("=rule"):
            cur = ln[:-len("=rule")]
            fields[cur] = {}
            continue
        if cur and ln.startswith(cur + "."):
            k, _, v = ln[len(cur) + 1:].partition("=")
            fields[cur][k] = v.strip().strip("'")
    for sec, kv in fields.items():
        if kv.get("name") == _OC_WAN_RULE_NAME:
            return sec
    return None


def _oc_wan_rule_ok(kv):
    """规则内容是否符合放行要求"""
    return (
        kv.get("src") == "wan"
        and kv.get("target") == "ACCEPT"
        and str(kv.get("dest_port", "")).strip() == str(_OC_WAN_PORT)
        and str(kv.get("proto", "")).strip().lower() in ("tcp", "tcp udp", "")
    )


def _oc_wan_runtime_ok():
    """检测运行态 input_wan 链里是否已有 9090 放行"""
    ok, out = system.run(["nft", "list", "chain", "inet", "fw4", "input_wan"], timeout=8)
    if not ok or not out:
        return False
    for line in out.splitlines():
        if "dport 9090" in line and "accept" in line:
            return True
    return False


def _oc_wan_read_rule(sec):
    """用 uci get 逐字段读取规则(不依赖 uci show 的段定义行格式)"""
    kv = {}
    for k in ("name", "src", "proto", "dest_port", "target"):
        ok, out = system.run(["uci", "get", "%s.%s" % (sec, k)], timeout=5)
        kv[k] = out.strip().strip("'") if ok else ""
    return kv


@router.get("/ocwan/status")
async def ocwan_status():
    """检测 OpenClash 公网放行规则是否存在"""
    sec = _oc_wan_find_rule()
    exists = False
    if sec:
        exists = _oc_wan_rule_ok(_oc_wan_read_rule(sec))
    return {
        "success": True,
        "exists": exists,
        "runtime": _oc_wan_runtime_ok(),
        "ports": [_OC_WAN_PORT],
    }


@router.post("/ocwan")
async def ocwan_fix():
    """写入持久化防火墙放行规则(uci -> input_wan)并立即生效"""
    try:
        # 已存在且内容正确: 只需确保运行态生效
        sec = _oc_wan_find_rule()
        if sec:
            kv = _oc_wan_read_rule(sec)
            if _oc_wan_rule_ok(kv):
                if not _oc_wan_runtime_ok():
                    system.run_shell("/etc/init.d/firewall reload 2>&1", timeout=40)
                    time.sleep(2)
                return {
                    "success": True,
                    "exists": True,
                    "runtime": _oc_wan_runtime_ok(),
                    "message": "放行规则已存在, 无需重复添加",
                }
            # 内容不对: 修正
            setters = [
                "name", "src", "proto", "dest_port", "target",
            ]
            vals = {
                "name": _OC_WAN_RULE_NAME,
                "src": "wan",
                "proto": "tcp",
                "dest_port": str(_OC_WAN_PORT),
                "target": "ACCEPT",
            }
            for k in setters:
                system.run(["uci", "set", "firewall.%s.%s=%s" % (sec, k, vals[k])], timeout=8)
        else:
            ok, out = system.run(["uci", "add", "firewall", "rule"], timeout=8)
            if not ok:
                log.error("uci add firewall rule 失败: " + (out or ""))
                return {"success": False, "message": "创建防火墙规则失败"}
            sec = out.strip()
            vals = {
                "name": _OC_WAN_RULE_NAME,
                "src": "wan",
                "proto": "tcp",
                "dest_port": str(_OC_WAN_PORT),
                "target": "ACCEPT",
            }
            for k, v in vals.items():
                system.run(["uci", "set", "firewall.%s.%s=%s" % (sec, k, v)], timeout=8)

        ok, out = system.run(["uci", "commit", "firewall"], timeout=8)
        if not ok:
            log.error("uci commit firewall 失败: " + (out or ""))
            return {"success": False, "message": "保存防火墙配置失败"}

        # fw4 重新生成 input_wan 链, 规则立即生效
        system.run_shell("/etc/init.d/firewall reload 2>&1", timeout=40)
        time.sleep(2)
        runtime = _oc_wan_runtime_ok()
        log.info("OpenClash 公网放行规则已写入 uci(%s), runtime=%s" % (sec, runtime))
        msg = "已放行 9090 公网访问(重启不丢)" if runtime else "规则已写入, 但未能确认生效, 请手动 firewall reload"
        return {"success": True, "exists": True, "runtime": runtime, "message": msg}
    except Exception as ex:
        log.error("OpenClash 公网放行失败: " + str(ex))
        return {"success": False, "message": str(ex)}
