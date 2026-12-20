"""小布的网络设置 - 多 IPv6 地址(功能4)
为用户提供"多 IPv6 地址"管理:
- 默认 iStoreOS 条目直接使用系统下发的 WAN 口公网 IPv6(不自定义后缀, 不额外绑定 /128)。
- 其他条目 = 一个挂在 lan 口上的独立全局 IPv6。

核心机制:
- 不建 macvlan/虚拟接口,不做任何二层虚拟化(避免拖慢传输)。
- 其他条目直接在 lan 物理设备(eth3)上绑定一个 /128 全局 IPv6 地址。
- 其他条目 IPv6 = "lan 当前 PD 前缀" + "条目随机段",前缀实时读取,不写死。
  -> 运营商换前缀 / 重启重拨后,lan 前缀变了,条目地址自动跟随。
- 存储:项目自身 JSON 文件(/app/data/xiaobu-net/multiipv6.json),不碰 iStoreOS 存储。

仅管理"地址分配/绑定/启停/删除"。端口转发、DDNS、冲突检测均不在本分类。
"""
import re
import time
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from . import config as config_mod
from .logger import get_logger

log = get_logger("multiipv6")
router = APIRouter()

# ==================================================================
# 数据存储:项目自身 JSON 文件,不依赖 uci / 系统存储
# ==================================================================
MULTIIPV6_DIR = config_mod.DATA_DIR / "multiipv6"
ENTRIES_FILE = MULTIIPV6_DIR / "entries.json"
CONFIG_FILE = MULTIIPV6_DIR / "config.json"   # 存全局设置(如手动接口)

# 首次安装默认自带的一条 iStoreOS 条目:
# 让"多 IPv6"页面开箱即有一条名为 iStoreOS 的地址, 并作为 ui_access 默认的
# 80/22/443 监听地址(其他 IPv6 的 80/22/443 空出, 给端口转发/反向代理用)。
# 默认条目直接使用系统下发的 WAN 口公网 IPv6, 不再自定义随机后缀。
ISTOREOS_ENTRY_ID = "453c0321"
ISTOREOS_ENTRY_NAME = "iStoreOS"
DEFAULT_ISTOREOS_ENTRY = {
    "id": ISTOREOS_ENTRY_ID,
    "name": ISTOREOS_ENTRY_NAME,
    "enabled": True,
    "source": "wan",
}


def _is_istoreos_entry(e):
    """是否默认 iStoreOS 条目(改用系统 WAN 下发地址, 不再使用自定义 rand)。"""
    if not isinstance(e, dict):
        return False
    return (str(e.get("id") or "") == ISTOREOS_ENTRY_ID
            or str(e.get("source") or "").strip().lower() == "wan")


def _load_global_config():
    """加载全局配置(手动接口 override 等)"""
    try:
        if CONFIG_FILE.exists():
            return __import__("json").loads(CONFIG_FILE.read_text()) or {}
    except Exception as e:
        log.warning(f"读取多IPv6全局配置失败: {e}")
    return {}


def _save_global_config(cfg):
    """原子写回全局配置"""
    import json
    try:
        MULTIIPV6_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2))
        tmp.replace(CONFIG_FILE)
        return True
    except Exception as e:
        log.error(f"保存多IPv6全局配置失败: {e}")
        return False


def _load_entries():
    """从项目 JSON 文件加载条目列表。

    首次安装(文件不存在或为空数组)时, 自动写入一条默认 iStoreOS 条目,
    保证"多 IPv6"页面和 ui_access 开箱即有一条可用地址, 不需要人工先添加。
    用户已有非空条目时原样返回, 不覆盖、不追加。
    """
    try:
        if ENTRIES_FILE.exists():
            entries = __import__("json").loads(ENTRIES_FILE.read_text()) or []
            if isinstance(entries, list) and entries:
                return entries
    except Exception as e:
        # 文件损坏时不覆盖原文件, 返回空列表交给上层处理
        log.warning(f"读取多IPv6条目失败: {e}")
        return []
    entries = [dict(DEFAULT_ISTOREOS_ENTRY)]
    _save_entries(entries)
    log.info("多IPv6: 首次初始化默认条目 iStoreOS")
    return entries


def _save_entries(entries):
    """原子写回项目 JSON 文件"""
    import json
    try:
        MULTIIPV6_DIR.mkdir(parents=True, exist_ok=True)
        tmp = ENTRIES_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(entries, ensure_ascii=False, indent=2))
        tmp.replace(ENTRIES_FILE)
        return True
    except Exception as e:
        log.error(f"保存多IPv6条目失败: {e}")
        return False


# ==================================================================
# lan 前缀读取
# ==================================================================
LAN_IFACE = "eth3"   # lan 物理设备(实测为 eth3); 也支持从 network.lan.device 动态读

def _lan_device():
    """智能识别 lan 物理设备。优先读 uci network.lan.device;识别不到则尝试找
    具有全局 IPv6 的 eth/br 口;都不行则回退 eth3。"""
    try:
        ok, out = system.run(["uci", "show", "network.lan.device"])
        if ok and out.strip():
            v = out.split("=", 1)[1].strip().strip("'\"")
            if v:
                return v
    except Exception:
        pass
    # 兜底:找有全局 IPv6 的物理口
    ok, out = system.run_shell(
        "ls /sys/class/net/ | grep -E '^(eth|br-lan)' 2>/dev/null"
    )
    names = out.splitlines() if ok else []
    for n in names:
        if _get_pd_prefix(n):
            return n
    return LAN_IFACE


def _wan_device():
    """智能识别 WAN 物理接口(pppoe-wan/wan/wan6 等),用于读取公网 IPv6。
    优先读 uci network 的 PPPoE/WAN .device; 找不到则遍历找有全局IPv6\
    且非 lan 的接口, 优先 PPP 网卡(pppoe-*, 因 PPPoE 拨号的 IPv6 在 PPP 虚拟网卡上)。
    返回接口名或 None。"""
    cands = []
    try:
        ok, out = system.run(["uci", "show", "network"])
        if ok:
            for line in out.splitlines():
                # 找 wan*/wan6*/pppoe*/PPPOE*.device = <iface>
                import re as _re
                m = _re.match(r"network\.(wan\d*|wan6\d*|pppoe\S*|PPPOE\S*)+\.device='?([^'\s]+)'?", line.strip())
                if m:
                    iface_name = m.group(1)  # uci 接口名,如 PPPOE
                    dev = m.group(2)         # device 值,如 eth2(PPPoE 底层物理口,IPv6 在虚拟网卡上)
                    cands.append(dev)
                    # PPPoE 实际 IPv6 在 pppoe-<接口名> 虚拟网卡上(如 pppoe-PPPOE), 必须一并加入候选
                    cands.append(f"pppoe-{iface_name}")
    except Exception:
        pass
    # 优先返回已 up 且有全局 IPv6 的候选(先 PPP 虚拟网卡, 后物理口)
    for c in cands:
        if c.startswith("pppoe-") and _iface_has_global_v6(c):
            return c
    for c in cands:
        if _iface_has_global_v6(c):
            return c
    # 常用名
    for c in ["pppoe-wan", "wan", "wan6", "eth0", "eth1"]:
        if _iface_has_global_v6(c):
            return c
    # 最终兜底: 扫描所有有全局 IPv6 的接口, 优先 pppoe-* 的 PPP 网卡(排除 lan/内网口)
    try:
        ok3, out3 = system.run(["ip", "-o", "addr", "show"], timeout=5)
        if ok3:
            v6_ifaces = []
            for line in out3.splitlines():
                import re as _re
                m = _re.match(r"^\d+:\s+(\S+)\s+.*\sinet6\s+([0-9a-fA-F:]+)/", line)
                if m:
                    name, ip = m.group(1), m.group(2)
                    if ip.startswith(("fe80", "fc", "fd", "::")):
                        continue
                    v6_ifaces.append(name)
            # 先去重, 优先 pppoe-*
            seen = set()
            for name in v6_ifaces:
                if name.startswith("pppoe-") and name not in seen:
                    seen.add(name)
            for name in v6_ifaces:
                if name not in seen:
                    seen.add(name)
            # 排除明显的内网/lan 口(eth3 是 lan)
            for name in seen:
                if name in ("lan", "eth3") or name.startswith("docker"):
                    continue
                return name
    except Exception:
        pass
    return None


def _iface_has_global_v6(iface):
    """判断接口是否有全局(非fe80/ULA)IPv6 地址"""
    try:
        ok, out = system.run_shell(
            f"ip -6 addr show dev {iface} 2>/dev/null | grep -oE 'inet6 [0-9a-fA-F:]+/[0-9]+'",
            timeout=5,
        )
        if not ok:
            return False
        for addr in out.splitlines():
            ip = addr.split()[1] if addr.strip() else ""
            ipv6 = ip.split("/")[0]
            if ipv6.startswith("fe80") or ipv6.startswith(("fc", "fd", "::")):
                continue
            return True
    except Exception:
        pass
    return False


def _effective_iface():
    """返回当前生效的挂载接口:手动 override 优先,否则智能识别。"""
    cfg = _load_global_config()
    override = cfg.get("iface_override", "")
    if override and _iface_exists(override):
        return override
    return _lan_device()


def _iface_exists(iface):
    """校验接口名并确认系统存在该接口"""
    if not _safe_iface(iface):
        return False
    return system.is_iface_up(iface)


def _get_token():
    """获取本项目专用的随机标记段(存 config.json,全项目共享,生成后固定)。
    用途:作为 IPv6 地址里的标识段,避免与其它来源手编的后缀冲突。
    返回形如 'a3f1' 的 4 位十六进制。"""
    import secrets
    cfg = _load_global_config()
    tok = cfg.get("token", "")
    if tok and re.match(r"^[0-9a-f]{1,4}$", tok):
        return tok
    tok = format(secrets.randbelow(0x10000), "04x")  # 0000-ffff 随机
    cfg["token"] = tok
    _save_global_config(cfg)
    log.info(f"多IPv6 已生成项目专属标记段: {tok}")
    return tok


def _build_ipv6(pd, rand):
    """由 PD 前缀 + 每条目独立随机标识,生成恰好 8 段的全随机虚拟 IPv6.
    设计: 地址 = <PD网络前4段> : <rand拆4段,每段4hex> (8段, 完全随机, 无共享TAG/无固定0/无递增)
    例(PD=240e:318:5f81:9800::, rand=3f9ab52c7d0e4a61):
      -> 240e:318:5f81:9800:3f9a:b52c:7d0e:4a61
    rand 必须为 16 位 hex(32bit); 若传入旧递增后缀(::2)则不适用(由存量随机化接口统一转 rand)。
    """
    import ipaddress
    raw = (pd.get("prefix") or "").strip()
    head = raw.split("::", 1)[0].rstrip(":")
    net4 = (head.split(":")[:4] + ["0", "0", "0", "0"])[:4]
    r = (rand or "").strip().lstrip(":").lower()
    # 归一化到 16 位 hex(不足补0, 超出截断)
    r = r.replace(":", "")[-16:].rjust(16, "0") if r else "0000000000000000"
    segs = [r[i:i+4] for i in range(0, 16, 4)]  # 4 段, 每段 4hex
    addr_str = ":".join(net4 + segs)
    try:
        return ipaddress.IPv6Address(addr_str).compressed
    except Exception as e:
        log.warning(f"虚拟IPv6生成失败 {addr_str}: {e}")
        return ""


def _gen_rand():
    """生成一条目独立的 16 位随机 hex(数字+字母混合), 用于 IPv6 全随机段."""
    import secrets
    return secrets.token_hex(8)  # 16 hex 字符



def _safe_name(name):
    if not name:
        return ""
    name = name.strip()
    if not re.match(r"^[a-zA-Z0-9_\-\u4e00-\u9fa5]{1,32}$", name):
        return ""
    if name.startswith("@"):
        return ""
    return name


def _safe_iface(iface):
    """校验接口名(仅允许合法网口名,防注入)"""
    if not iface:
        return ""
    iface = iface.strip()
    if not re.match(r"^[a-zA-Z0-9_.-]{1,20}$", iface):
        return ""
    return iface


def _wan_ipv6_addr():
    """读取系统下发的 WAN 口公网 IPv6（默认 iStoreOS 条目使用, 非自定义后缀）。"""
    try:
        wan = _wan_device()
        if wan and _iface_has_global_v6(wan):
            ok, out = system.run_shell(
                f"ip -6 addr show dev {wan} 2>/dev/null | grep -oE 'inet6 [0-9a-fA-F:]+/[0-9]+' | awk '{{print $2}}'",
                timeout=5,
            )
            if ok:
                for a in out.splitlines():
                    ip = a.strip().split("/")[0]
                    if ip and not ip.startswith(("fe80", "fc", "fd", "::")):
                        return ip
    except Exception:
        pass
    return ""


def _get_pd_prefix(iface=None):
    """读取 lan 口当前 PD 前缀(如 240e:318:5f96:4500::)。
    排除 link-local(fe80)、ULA(fd/fc) 以及本项目挂在 lan 口的自建 /128 地址。
    返回 {prefix, full, iface} 或 None。
    """
    iface = iface or _lan_device()
    # 直接读 ip -6 addr 的全局地址
    rc, out = system.run_shell(
        f"ip -6 addr show dev {iface} 2>/dev/null | grep -oE 'inet6 [0-9a-fA-F:]+/[0-9]+' | awk '{{print $2}}'",
        timeout=5,
    )
    if not rc:
        return None
    import ipaddress as _ipa
    for addr in out.splitlines():
        addr = addr.strip()
        if not addr:
            continue
        ip, _, plen = addr.partition("/")
        # 跳过 link-local
        if ip.startswith("fe80"):
            continue
        # 跳过 ULA(fd/fc) 和 回环
        if ip.startswith(("fc", "fd", "::", "fe8", "fe9", "fea", "feb")):
            continue
        # 跳过本项目自建条目在 lan 口绑定的 /128 地址
        if plen == "128":
            continue
        # 跳过本项目自建的带标记段地址(前缀里不应含项目 token)
        tok = _get_token()
        if tok and (":" + tok) in ip:
            continue
        try:
            base = str(_ipa.IPv6Interface(f"{ip}/{plen}").network.network_address)
        except Exception:
            base = _prefix_of(ip)
        if base:
            return {"iface": iface, "full": ip, "prefix": base}
    return None


def _entry_ipv6(e, pd=None):
    """解析条目当前应使用的 IPv6:
    - 默认 iStoreOS 条目: 直接使用系统 WAN 口下发的公网 IPv6(不自定义后缀)
    - 其他条目: LAN PD 前缀 + 条目随机段
    """
    if not isinstance(e, dict):
        return ""
    if _is_istoreos_entry(e):
        return _wan_ipv6_addr()
    if pd is None:
        pd = _get_pd_prefix(_effective_iface())
    if not pd or not e.get("rand"):
        return ""
    return _build_ipv6(pd, e.get("rand"))


def _cleanup_default_legacy_addr(e, iface=None, pd=None):
    """默认 iStoreOS 条目改用系统 WAN 下发地址后, 清理历史上绑定在 lan 口的自定义 /128。"""
    if not isinstance(e, dict) or not _is_istoreos_entry(e):
        return False
    old_r = str(e.get("rand") or "").strip()
    if not old_r:
        return False
    iface = iface or _effective_iface()
    if pd is None:
        pd = _get_pd_prefix(iface)
    if not iface or not pd:
        return False
    old_ip = _build_ipv6(pd, old_r)
    if not old_ip:
        return False
    try:
        ok, out = system.run(["ip", "-6", "addr", "show", "dev", iface], timeout=5)
        if not ok or f"inet6 {old_ip}/128" not in (out or ""):
            return False
    except Exception:
        return False
    _apply_to_kernel(iface, old_ip, enabled=False)
    return True


def cleanup_default_legacy_addr():
    """供启动/前缀跟随调用: 清理默认 iStoreOS 条目历史绑定的自定义 /128 地址。"""
    try:
        entries = _load_entries()
        iface = _effective_iface()
        pd = _get_pd_prefix(iface)
        removed = 0
        for e in entries:
            if _is_istoreos_entry(e) and _cleanup_default_legacy_addr(e, iface, pd):
                removed += 1
        return removed
    except Exception as e:
        log.warning(f"清理默认 iStoreOS 历史自定义地址失败: {e}")
        return 0


def _prefix_of(ipv6):
    """从 PD 地址提取前缀(含接口标识前的部分),返回形如 "240e:318:5f89:5900::"
    典型: 240e:318:5f89:5900::1 -> 240e:318:5f89:5900::
         240e:318:5f89:5900:0:0:0:1 -> 240e:318:5f89:5900::
    """
    ipv6 = ipv6.rstrip("/")
    # 统一展开:先去掉接口标识最后一个组
    if "::" in ipv6:
        head = ipv6.split("::", 1)[0]
        if not head:
            return "::"
        # head 已是前缀部分(形如 240e:318:5f89:5900),补 :: 表示余下为 0
        return head + "::"
    # 无压缩全展开:去掉最后一段接口标识
    parts = ipv6.split(":")
    if len(parts) <= 1:
        return ""
    prefix_parts = parts[:-1]
    # 去掉尾部全 0 段(形如 0:0:0:0:0:0 压缩成 ::)以获得标准前缀
    while len(prefix_parts) > 1 and prefix_parts[-1] == "0":
        prefix_parts.pop()
    if prefix_parts and all(p == "0" for p in prefix_parts):
        return "::"
    return ":".join(prefix_parts) + "::"


def _next_suffix(entries, iface):
    """分配一条目独立的全随机 16 位 hex rand(数字+字母混合, 如 3f9ab52c7d0e4a61),
    避开已用. 语义兼容旧创建调用, 但生成的是全新随机 rand."""
    used = set()
    for e in entries:
        r = e.get("rand")
        if r:
            used.add(r.lower())
    max_try = 200000
    for _ in range(max_try):
        r = _gen_rand()
        if r not in used:
            return r
    return None



# ==================================================================
# API
# ==================================================================
@router.get("/list")
async def list_entries():
    """列出所有条目 + 当前生效接口信息"""
    entries = _load_entries()
    iface = _effective_iface()
    auto_iface = _lan_device()
    pd = _get_pd_prefix(iface)
    result = []
    for e in entries:
        current_ipv6 = _entry_ipv6(e, pd)
        result.append({
            "id": e.get("id", ""),
            "name": e.get("name", ""),
            "iface": iface,
            "rand": e.get("rand", ""),
            "ipv6": current_ipv6,          # 动态推导值(默认 iStoreOS = 系统 WAN 下发地址)
            "enabled": e.get("enabled", True),
        })
    return {"success": True, "data": result, "iface": iface, "auto_iface": auto_iface}


class MultiIpv6In(BaseModel):
    name: Optional[str] = None   # None=未传(仅更新启停时);create 时必须传名称
    enabled: bool = True


def _gen_id():
    import secrets
    return secrets.token_hex(4)


@router.get("/iface")
async def get_iface():
    """读取当前生效接口(手动 override 优先,否则智能识别)"""
    cfg = _load_global_config()
    return {
        "success": True,
        "iface": _effective_iface(),
        "auto_iface": _lan_device(),
        "override": cfg.get("iface_override", ""),
    }


class IfaceIn(BaseModel):
    iface: str = ""


@router.put("/iface")
async def set_iface(body: IfaceIn):
    """保存手动选择的接口(空=恢复智能识别)"""
    iface = body.iface.strip()
    cfg = _load_global_config()
    if iface:
        if not _iface_exists(iface):
            raise HTTPException(400, f"接口 {iface} 不存在")
        cfg["iface_override"] = iface
    else:
        cfg.pop("iface_override", None)
    if not _save_global_config(cfg):
        raise HTTPException(500, "保存失败")
    log.info(f"设置多IPv6挂载接口 override: {iface or '(自动)'}")
    return {"success": True, "message": f"挂载接口已{'设置为 ' + iface if iface else '恢复智能识别'}"}


@router.post("/create")
async def create_entry(body: MultiIpv6In):
    """创建一条多IPv6条目:自动分配全随机 rand,绑定到当前生效接口"""
    name = _safe_name(body.name)
    if not name:
        raise HTTPException(400, "名称不能为空或非法")
    iface = _effective_iface()
    entries = _load_entries()
    pd = _get_pd_prefix(iface)
    if not pd:
        raise HTTPException(400, f"未检测到接口 {iface} 的全局 IPv6 前缀,无法分配地址")
    rand = _next_suffix(entries, iface)
    if not rand:
        raise HTTPException(400, "无法分配空闲随机段")
    entry = {
        "id": _gen_id(),
        "name": name,
        "rand": rand,
        "enabled": True,
    }
    entries.append(entry)
    if not _save_entries(entries):
        raise HTTPException(500, "保存失败")
    # 绑定到接口
    current_ipv6 = _build_ipv6(pd, rand)
    _apply_to_kernel(iface, current_ipv6, enabled=True)
    log.info(f"创建多IPv6[{entry['id']}] {name} @ {iface}: {rand} -> {current_ipv6}")
    _notify_downstream_async()
    return {"success": True, "message": "已创建", "data": {
        "id": entry["id"], "name": name, "rand": rand, "iface": iface, "ipv6": current_ipv6}}


@router.put("/update/{eid}")
async def update_entry(eid: str, body: MultiIpv6In):
    """更新条目(名称/启用)"""
    entries = _load_entries()
    for e in entries:
        if e.get("id") == eid:
            old_enabled = e.get("enabled", True)
            if body.name is not None:
                name = _safe_name(body.name)
                if not name:
                    raise HTTPException(400, "名称不能为空或非法")
                e["name"] = name
            e["enabled"] = body.enabled
            if not _save_entries(entries):
                raise HTTPException(500, "保存失败")
            iface = _effective_iface()
            pd = _get_pd_prefix(iface)
            ipv6 = _entry_ipv6(e, pd)
            # 若启停状态变化,应用/移除内核绑定(默认 iStoreOS 使用系统 WAN 地址, 不额外绑定/移除)
            if old_enabled != body.enabled and ipv6 and not _is_istoreos_entry(e):
                _apply_to_kernel(iface, ipv6, enabled=body.enabled)
            log.info(f"更新多IPv6[{eid}] name={e['name']} enabled={e['enabled']}")
            _notify_downstream_async()
            return {"success": True, "message": "已更新"}
    raise HTTPException(404, "条目不存在")


# ---------------- DDNS 联动: 删除条目时同步清理绑定的 DDNS 记录 ----------------
def _ddns_records():
    """读取 DDNS 记录列表(直接读文件,避免跨模块循环导入)。"""
    try:
        import json
        p = config_mod.DATA_DIR / "ddns" / "records.json"
        if p.exists():
            return json.loads(p.read_text()) or []
    except Exception as e:
        log.warning(f"读DDNS记录失败(联动): {e}")
    return []


def _ddns_domains_by_item(eid):
    """返回绑定指定多IPv6条目 id 的 DDNS 记录域名列表。"""
    out = []
    for r in _ddns_records():
        if r.get("ipv6_item_id") == eid:
            out.append(r.get("domain", ""))
    return [d for d in out if d]


def _delete_ddns_by_item(eid):
    """删除所有绑定指定多IPv6条目 id 的 DDNS 记录(联动同步删除)。返回删除数量。"""
    import json
    p = config_mod.DATA_DIR / "ddns" / "records.json"
    if not p.exists():
        return 0
    try:
        recs = json.loads(p.read_text()) or []
    except Exception:
        return 0
    before = len(recs)
    recs = [r for r in recs if r.get("ipv6_item_id") != eid]
    removed = before - len(recs)
    if removed:
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(recs, ensure_ascii=False, indent=2))
        tmp.replace(p)
        log.info(f"同步删除与多IPv6[{eid}]绑定的 DDNS 记录 {removed} 条")
    return removed


@router.delete("/delete/{eid}")
async def delete_entry(eid: str, sync_ddns: bool = False):
    """删除条目:解除内核绑定 + 移除记录。
    sync_ddns=True 时,联动删除绑定该条目的 DDNS 记录。
    返回 linked_ddns(绑定该条目的DDNS域名),供前端判断是否需要提示同步删除。
    iStoreOS 是 ui_access 默认监听条目, 禁止删除(允许改名)。"""
    if eid == DEFAULT_ISTOREOS_ENTRY.get("id"):
        raise HTTPException(400, "iStoreOS 是默认监听条目，不可删除")
    entries = _load_entries()
    for i, e in enumerate(entries):
        if e.get("id") == eid:
            # 删除前收集: 该条目被哪些 DDNS 记录绑定
            linked = _ddns_domains_by_item(eid)
            iface = _effective_iface()
            pd = _get_pd_prefix(iface)
            # 移除内核绑定: rand(新版) 与 旧 suffix(兼容历史) 都尝试删
            del_ips = set()
            _r = e.get("rand", "")
            if pd and _r:
                _ip = _build_ipv6(pd, _r)
                if _ip:
                    del_ips.add(_ip)
            _sfx = e.get("suffix", "")
            if pd and _sfx:
                try:
                    import ipaddress as _ipa
                    _num = str(_sfx).strip().lstrip(":")
                    _tag = (_get_token() or "0").strip().lstrip(":") or "0"
                    _raw = (pd.get("prefix") or "").strip()
                    _hd = _raw.split("::", 1)[0].rstrip(":")
                    _n4 = (_hd.split(":")[:4] + ["0", "0", "0", "0"])[:4]
                    _old = _ipa.IPv6Address(":".join(_n4) + f":{_tag}:0:0:{_num}").compressed
                    del_ips.add(_old)
                except Exception:
                    pass
            for _ip in del_ips:
                system.run_shell(f"ip -6 addr del {_ip}/128 dev {iface} 2>/dev/null")
            del entries[i]
            _save_entries(entries)
            log.info(f"删除多IPv6[{eid}]")
            # 联动: 同步删除绑定该条目的 DDNS 记录
            if sync_ddns:
                removed = _delete_ddns_by_item(eid)
                return {"success": True, "message": f"已删除,并同步删除 {removed} 条DDNS记录", "linked_ddns": linked}
            _notify_downstream_async()
            return {"success": True, "message": "已删除", "linked_ddns": linked}
    raise HTTPException(404, "条目不存在")


@router.get("/ddns-check/{eid}")
async def ddns_check(eid: str):
    """探测指定多IPv6条目是否被 DDNS 记录绑定(供删除前提示联动)。返回绑定的域名列表。"""
    return {"success": True, "data": {"id": eid, "domains": _ddns_domains_by_item(eid)}}


# ==================================================================
# 内核级应用(挂载 lan 口,动态前缀)
# ==================================================================
def _apply_to_kernel(iface, ipv6, enabled=True):
    """把 IPv6 绑定到 lan 物理设备(跳过 DAD)。enabled=False 时移除。"""
    if enabled:
        # 跳过 DAD,避免地址卡 tentative
        system.run_shell(f"sysctl -w net.ipv6.conf.{iface}.dad_transmits=0 >/dev/null 2>&1")
        system.run_shell(f"ip -6 addr add {ipv6}/128 dev {iface} 2>/dev/null")
        system.run_shell(f"ip -6 addr change {ipv6}/128 dev {iface} nodad 2>/dev/null")
        system.run_shell(f"ip link set {iface} up 2>/dev/null")
        log.info(f"多IPv6 绑定: {ipv6}/128 @ {iface}")
    else:
        system.run_shell(f"ip -6 addr del {ipv6}/128 dev {iface} 2>/dev/null")
        log.info(f"多IPv6 移除: {ipv6}/128 @ {iface}")


@router.post("/apply")
async def apply_all():
    """应用所有启用条目:按当前 lan 前缀重新绑定(默认 iStoreOS 使用系统 WAN 下发地址)"""
    entries = _load_entries()
    iface = _effective_iface()
    pd = _get_pd_prefix(iface)
    ok_count = 0
    for e in entries:
        if _is_istoreos_entry(e):
            _cleanup_default_legacy_addr(e, iface, pd)
            continue
        if e.get("enabled") and e.get("rand"):
            if not pd:
                continue
            ipv6 = _build_ipv6(pd, e.get("rand"))
            _apply_to_kernel(iface, ipv6, enabled=True)
            ok_count += 1
    log.info(f"应用多IPv6: {ok_count}/{len(entries)}")
    return {"success": True, "message": f"已应用 {ok_count}/{len(entries)} 个"}


@router.post("/randomize")
async def randomize_suffixes():
    """把所有存量条目的随机标识全部重新随机化(16位hex), 重新绑定到内核并立即触发下游(DDNS + 端口转发)刷新。
    用于把历史递增后缀(::2,::3...)一次性改为完全随机。"""
    entries = _load_entries()
    if not entries:
        return {"success": True, "message": "无条目可随机化"}
    iface = _effective_iface()
    pd = _get_pd_prefix(iface)
    used = {}
    for e in entries:
        if _is_istoreos_entry(e):
            continue
        r = e.get("rand")
        if r:
            used.setdefault(r.lower(), 0)
            used[r.lower()] += 1
    changed = 0
    for e in entries:
        if _is_istoreos_entry(e):
            _cleanup_default_legacy_addr(e, iface, pd)
            continue
        old_r = e.get("rand", "")
        if old_r:
            used[old_r.lower()] = used.get(old_r.lower(), 1) - 1
            if used[old_r.lower()] <= 0:
                used.pop(old_r.lower(), None)
        max_try = 200000
        new_r = None
        for _ in range(max_try):
            r = _gen_rand()
            if r not in used:
                new_r = r
                break
        if new_r is None:
            if old_r:
                used.setdefault(old_r.lower(), 0)
                used[old_r.lower()] += 1
            continue
        used[new_r] = 1
        if pd:
            # 移除旧地址: rand(新版) 与 旧 suffix(::2 递增, 旧地址格式 net4:TAG:0:0:suffix) 都尝试移除, 不互斥
            old_ips = set()
            old_r = e.get("rand", "")
            if old_r:
                _ip1 = _build_ipv6(pd, old_r)
                if _ip1:
                    old_ips.add(_ip1)
            old_sfx = e.get("suffix", "")
            if old_sfx:
                try:
                    import ipaddress as _ipa
                    num_raw = str(old_sfx).strip().lstrip(":")
                    _tag = (_get_token() or "0").strip().lstrip(":") or "0"
                    _raw = (pd.get("prefix") or "").strip()
                    _hd = _raw.split("::", 1)[0].rstrip(":")
                    _net4 = (_hd.split(":")[:4] + ["0", "0", "0", "0"])[:4]
                    _old = _ipa.IPv6Address(":".join(_net4) + f":{_tag}:0:0:{num_raw}").compressed
                    old_ips.add(_old)
                except Exception:
                    pass
            for _ip in old_ips:
                _apply_to_kernel(iface, _ip, enabled=False)
            # 清理旧 suffix 字段(已转为 rand)
            e.pop("suffix", None)
        e["rand"] = new_r
        changed += 1
    if changed == 0:
        return {"success": True, "message": "无后缀需重随机"}
    if not _save_entries(entries):
        raise HTTPException(500, "保存失败")
    # 重新绑定新地址到内核(默认 iStoreOS 使用系统 WAN 地址, 不参与自定义绑定)
    if pd:
        for e in entries:
            if _is_istoreos_entry(e):
                continue
            if e.get("enabled") and e.get("rand"):
                ipv6 = _build_ipv6(pd, e.get("rand"))
                _apply_to_kernel(iface, ipv6, enabled=True)
    # 触发下游: DDNS 立即更新 + 端口转发重绑
    _notify_downstream_async()
    # 修复(2026-08-23): randomize 改变了条目地址, 异步重新应用 ui_access(80/22/443 跟随新选中地址),
    # 否则 dropbear/uhttpd 还监听在旧地址上, 管理/SSH 入口失联。
    # 用后台线程延迟执行, 避免 dropbear restart 切断当前请求/SSH 连接。
    try:
        import threading as _th
        def _apply_ui():
            import time as _t
            _t.sleep(2)
            try:
                from .ui_access import apply_if_changed
                apply_if_changed()
            except Exception:
                pass
        _th.Thread(target=_apply_ui, daemon=True).start()
    except Exception:
        pass
    log.info(f"多IPv6 随机标识已全部重新随机化: {changed} 条")
    return {"success": True, "message": f"已随机化 {changed} 条并刷新 DDNS/端口转发"}



@router.get("/candidates")
async def ipv6_candidates():
    """供 DDNS/端口转发下拉:列出所有接口所有IPv6 + WAN公网IPv6 + 所有启用多IPv6条目"""
    candidates = []
    iface = _effective_iface()
    # 0) 全列: 遍历所有真实网卡的所有 IPv6(公网/ULA/link-local 都列), 供主人手动选定一条
    #    每项带 iface + index(该接口地址列表序号,第几条), 后台据此自动跟随(地址变动读同序号)
    try:
        rco, outo = system.run(["ip", "-o", "-6", "addr", "show"], timeout=5)
        if rco:
            # 按接口分组, 保序
            per_iface = {}
            order = []
            for line in outo.splitlines():
                m = re.match(r"^\d+:\s+([^\s@]+).*?inet6\s+([0-9a-fA-F:]+)/\d+", line)
                if not m:
                    continue
                inm, ip = m.group(1), m.group(2)
                if inm in ("lo",) or inm.startswith(("docker", "veth", "br-", "sit", "tunl", "gre", "gretap", "erspan", "ip6tnl", "teql", "dummy", "bonding", "siit")):
                    continue
                if inm not in per_iface:
                    per_iface[inm] = []
                    order.append(inm)
                per_iface[inm].append(ip)
            for inm in order:
                for idx, ip in enumerate(per_iface[inm]):
                    # 过滤 scope? 不,全列(local是global的/128主地址,重复); 保留 link-local 但标识
                    candidates.append({
                        "source": "iface",
                        "iface": inm,
                        "index": idx,          # 该接口第几条(0基), 后台自动跟随依据
                        "ipv6": ip,
                        "label": f"{ip} ({inm})",
                        "remark": inm,
                    })
    except Exception:
        pass
    # 1) WAN 口公网 IPv6(pppoe-wan 等的全局地址),排除 fe80/ULA/本项目自建
    wan_iface = _wan_device()
    if wan_iface:
        try:
            rc, out = system.run_shell(
                f"ip -6 addr show dev {wan_iface} 2>/dev/null | grep -oE 'inet6 [0-9a-fA-F:]+/[0-9]+' | awk '{{print $2}}'",
                timeout=5,
            )
            tok = _get_token()
            if rc:
                for addr in out.splitlines():
                    addr = addr.strip()
                    if not addr:
                        continue
                    ip, _, _ = addr.partition("/")
                    if ip.startswith("fe80"):
                        continue
                    if ip.startswith(("::", "fc", "fd")):  # 排除本回环/ULA
                        continue
                    if tok and (":" + tok) in ip:  # 本项目自建的地址
                        continue
                    candidates.append({
                        "source": "wan",
                        "label": f"WAN 公网地址 ({wan_iface})",
                        "iface": wan_iface,
                        "ipv6": ip,
                        "remark": "WAN口公网",
                    })
        except Exception:
            pass
    # 2) 多IPv6条目(默认 iStoreOS 解析为系统 WAN 下发地址, 其他条目为自定义地址)
    entries = _load_entries()
    pd = _get_pd_prefix(iface)
    for e in entries:
        if e.get("enabled"):
            ipv6 = _entry_ipv6(e, pd)
            if not ipv6:
                continue
            candidates.append({
                "source": "multiipv6",
                "id": e.get("id", ""),
                "label": e.get("name", ""),
                "iface": iface,
                "ipv6": ipv6,
                "remark": e.get("name", ""),
            })
    return {"success": True, "data": candidates}


# ==================================================================
# 前缀变化自动跟随(后台 watchdog)
# 作用:重启/重拨后 lan 前缀可能变化,虚拟条目地址应自动跟随新前缀重新绑定。
# 机制:周期读取当前前缀,若与上次不同则重新 apply。
# ==================================================================
import threading as _threading
import time as _time

_watch_stop = _threading.Event()
_watch_thread = None


def _entry_iids(entries):
    """收集所有条目对应的接口标识(地址后 64 位, 整数形式), 兼容新版 rand 与历史 suffix 格式。
    用整数比较, 避免 0f31 vs f31 这类前导零压缩导致的漏匹配。"""
    iids = set()
    tok = (_get_token() or "").strip()
    for e in entries:
        r = (e.get("rand") or "").strip().lstrip(":").lower().replace(":", "")
        if len(r) >= 16:
            try:
                iids.add(int(r[-16:], 16))
            except ValueError:
                pass
        sfx = str(e.get("suffix") or "").strip().lstrip(":")
        if sfx.isdigit() and tok:
            try:
                iids.add((int(tok, 16) << 48) | int(sfx))
            except ValueError:
                pass
    return iids


def _cleanup_stale_prefix_addrs(iface, pd):
    """删除本项目生成、但前缀已不是当前 PD 前缀的 /128 地址。
    判据: 地址为 /128, 后 64 位等于某个条目的接口标识, 且前 64 位 != 当前 PD 前缀。
    运营商/系统自行下发的地址不匹配条目标识, 不会被误删; 删除地址时内核的
    /128 路由会一并消失, 无需再单独删路由。"""
    if not iface or not pd:
        return 0
    import ipaddress as _ipa
    raw = (pd.get("prefix") or "").strip()
    head = raw.split("::", 1)[0].rstrip(":")
    cur4 = (head.split(":")[:4] + ["0", "0", "0", "0"])[:4]
    try:
        cur_net = int(_ipa.IPv6Address(":".join(cur4) + ":0:0:0:0")) >> 64
    except Exception:
        return 0
    iids = _entry_iids(_load_entries())
    if not iids:
        return 0
    rc, out = system.run_shell(
        f"ip -6 -o addr show dev {iface} scope global 2>/dev/null", timeout=6)
    if not rc or not out:
        return 0
    removed = 0
    for line in out.splitlines():
        parts = line.split()
        if "inet6" not in parts:
            continue
        try:
            addr_plen = parts[parts.index("inet6") + 1]
        except (IndexError, ValueError):
            continue
        ip, _, plen = addr_plen.partition("/")
        if plen != "128":
            continue
        try:
            a = _ipa.IPv6Address(ip)
        except Exception:
            continue
        if (int(a) >> 64) == cur_net:
            continue
        if (int(a) & 0xFFFFFFFFFFFFFFFF) not in iids:
            continue
        system.run_shell(f"ip -6 addr del {ip}/128 dev {iface} 2>/dev/null", timeout=6)
        log.info(f"多IPv6 清理旧前缀地址: {ip}/128 @ {iface}")
        removed += 1
    return removed


def apply_enabled_for_real():
    """把当前所有启用条目按当前前缀重新绑定到生效接口(供 watchdog/init 调用)"""
    entries = _load_entries()
    iface = _effective_iface()
    pd = _get_pd_prefix(iface)
    if not pd:
        log.warning(f"前缀跟随:接口 {iface} 暂无全局IPv6,跳过绑定")
        return 0
    n = 0
    for e in entries:
        if _is_istoreos_entry(e):
            # 默认 iStoreOS 条目直接用系统 WAN 下发地址, 并清理历史自定义 /128
            _cleanup_default_legacy_addr(e, iface, pd)
            continue
        if e.get("enabled") and e.get("rand"):
            ipv6 = _build_ipv6(pd, e.get("rand"))
            _apply_to_kernel(iface, ipv6, enabled=True)
            n += 1
    if n:
        log.info(f"前缀跟随:已绑定 {n} 个条目 @ {iface} (前缀 {pd['prefix']})")
    # 绑定新前缀后, 清掉本项目的旧前缀 /128 地址(否则每换一次前缀就残留一批)
    try:
        removed = _cleanup_stale_prefix_addrs(iface, pd)
        if removed:
            log.info(f"前缀跟随:已清理旧前缀地址 {removed} 个 @ {iface}")
    except Exception as e:
        log.warning(f"前缀跟随:清理旧前缀地址失败: {e}")
    return n


def _notify_ddns_immediate():
    """前缀变化后立即通知 DDNS 用新地址更新(不等 DDNS 自身轮询周期)。
    延迟 import 避免循环依赖; 异常仅告警不影响 watchdog。"""
    try:
        from . import ddns as _ddns_mod
        if not _ddns_mod._update_lock.acquire(blocking=False):
            log.info("前缀变化通知 DDNS: 已有更新正在进行,跳过")
            return
        try:
            n = _ddns_mod._update_all()
        finally:
            _ddns_mod._update_lock.release()
        log.info(f"前缀变化通知 DDNS 立即更新,共 {n} 条")
    except Exception as e:
        try:
            log.warning(f"通知 DDNS 立即更新失败: {e}")
        except Exception:
            pass


def _notify_portfwd_apply():
    """前缀变化后重新 apply 端口转发,让 nginx 用新地址重新 bind。
    延迟 import 避免循环依赖; 异常仅告警不影响 watchdog。"""
    try:
        from . import port_forward as _pf
        import asyncio as _ai
        result = _ai.run(_pf.apply_maps())
        ok = result.get("success", False) if isinstance(result, dict) else False
        log.info(f"前缀变化通知端口转发重新 apply: {'成功' if ok else '失败'}")
    except Exception as e:
        try:
            log.warning(f"通知端口转发 apply 失败: {e}")
        except Exception:
            pass


def _notify_downstream_async():
    """多IPv6条目增删改后,后台触发下游收敛: DDNS 立即更新 + 端口转发重新 apply。
    不阻塞 API 请求。"""
    def _run():
        _notify_ddns_immediate()
        _notify_portfwd_apply()
    import threading as _th
    _th.Thread(target=_run, daemon=True).start()


def _watchdog_loop(interval=60):
    """周期检查前缀变化,变化则自动重绑并立即通知 DDNS 更新 + 端口转发重绑。
    前 5 次也各执行一次(覆盖启动初期,只重绑不额外发 DDNS/端口转发)。
    **修复**: 首次检测到有效前缀(重启后从无→有, last为空)也算"关键变化",
    同样触发 DDNS + 端口转发重绑 —— 否则重启后 nginx 端口转发仍用旧前缀配置(旧地址 bind 失败/连不上),
    必须手动 apply 才恢复(2026-08-13 复现: 重启后 pve/wg/dwin 全连不上, 手动 apply 才通)。"""
    last = None
    boot_count = 0
    while not _watch_stop.wait(interval):
        try:
            iface = _effective_iface()
            pd = _get_pd_prefix(iface)
            # key 纳入当前 WAN 下发 IPv6: 默认 iStoreOS 监听地址跟随 WAN 地址变化
            wan6 = _wan_ipv6_addr()
            key = f"{iface}|{pd['prefix'] if pd else ''}|{wan6}"
            # 前缀变化(或首次从无→有,或启动初期) -> 需要重绑多IPv6
            need_rebind = (key != last) or boot_count < 5
            # 关键变化(触发下游 DDNS+端口转发): 真正的前缀变化, 或 首次启动
            # (last 为空 = 启动初期, 即使当前还没拿到前缀,也要先通知下游,
            # 让 DDNS/端口转发尽早去刷新,避免重启后长时间停留在旧配置连不上)
            has_prefix = bool(pd and pd.get("prefix"))
            key_change = (key != last)
            # 启动第一次(last is None):无论有没有前缀都触发下游刷新,
            # 没前缀DDNS会跳过空记录,后续拿到前缀后下一次循环会再次触发
            first_run = (last is None)
            notify_downstream = key_change and (last is not None) or first_run
            if need_rebind:
                apply_enabled_for_real()
                last = key
                boot_count += 1
            # 关键变化 -> 立即用新地址触发 DDNS 更新 + 端口转发重绑
            if notify_downstream:
                # 先让 ui_access 把 uhttpd/dropbear 收窄到选中 IPv6; 成功后再拉起
                # 端口转发/反向代理, 避免启动早期 uhttpd 仍占 [::] 时 bind 失败。
                ready = False
                try:
                    from .ui_access import apply_if_changed
                    ready = bool(apply_if_changed())
                except Exception as e:
                    log.error(f"ui_access 跟随更新失败: {e}")
                if ready:
                    _notify_ddns_immediate()
                    _notify_portfwd_apply()
                    try:
                        from . import reverse_proxy as _rp
                        import asyncio as _ai
                        _ai.run(_rp.apply_rules())
                    except Exception as e:
                        log.error(f"ui_access 就绪后应用反向代理失败: {e}")
                else:
                    log.info("地址未就绪, 暂缓 DDNS/端口转发/反向代理, 等待下次 watchdog")
        except Exception as e:
            log.error(f"前缀跟随 watchdog 异常: {e}")


def start_watchdog(interval=60):
    """启动前缀跟随后台线程(幂等)"""
    global _watch_thread
    if _watch_thread and _watch_thread.is_alive():
        return
    _watch_stop.clear()
    _watch_thread = _threading.Thread(target=_watchdog_loop, args=(interval,), daemon=True)
    _watch_thread.start()
    log.info("多IPv6 前缀跟随 watchdog 已启动")


def stop_watchdog():
    _watch_stop.set()
