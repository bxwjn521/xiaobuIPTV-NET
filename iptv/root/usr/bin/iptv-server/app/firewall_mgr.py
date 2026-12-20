"""
防火墙规则自动同步管理 (firewall_mgr)
=======================================
职责：自动维护 iptv-server 项目所需的 OpenWrt fw4 防火墙规则，保证：
  - 装到全新 iStoreOS/OpenWrt（默认 wan input=REJECT / forward=REJECT）也能"开箱即用"
  - 外网(wan→本机)能访问项目所有活跃端口（主服务 + 代理转发 + 端口转发映射 + udpxy）
  - IP 分流(lan→wan2 转发) 不被默认 forward=REJECT 拦截

两套规则（统一置顶，排在 firewall.@rule[] 最前）：
  1. iptv-server   : wan→本机 放行全部活跃端口 (tcp+udp)
  2. iptv-server-fwd: lan→wan 放行 IP 分流转发

同步策略：每次改动端口/规则后调用 sync_firewall()，全量重算活跃端口集合，
         更新 iptv-server 规则的 dest_port，自动释放不再使用的旧端口。
"""
import subprocess
import re as _re
import threading as _threading

from .logger import logger

# 项目1 logger 只导出单例 logger(无 get_logger)
log = logger

# ==================== 基础命令 ====================

def _cmd(args, timeout=10):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout or "").strip()
    except Exception:
        return False, ""


def _uci_get(section_option):
    ok, out = _cmd(["uci", "get", section_option])
    return out if ok else ""


def _uci_set(section_option, value):
    return _cmd(["uci", "set", f"{section_option}={value}"])[0]


def _uci_add_list(section_option, value):
    """uci add_list，用于 dest_port 多端口列表"""
    return _cmd(["uci", "add_list", f"{section_option}={value}"])[0]


def _uci_del_list(section_option, value):
    return _cmd(["uci", "del_list", f"{section_option}={value}"])[0]


def _uci_commit(config_name):
    return _cmd(["uci", "commit", config_name])[0]


# ==================== 端口收集 ====================

# 规则名（统一, 带项目专用标签前缀 -owned-, 卸载/清理只操作带此标签的规则, 不误删手动规则）
_MAIN_RULE_NAME = "iptvserver-owned-main"
_FWD_RULE_NAME = "iptvserver-owned-fwd"
_MCAST_RULE_NAME = "iptvserver-owned-multicast"
# 旧版本规则名(无标签), 首次同步时自动迁移到新标签(避免升级后孤儿规则/重复规则)
_LEGACY_RULE_NAMES = {"iptv-server", "iptv-server-fwd"}

# 项目 UCI 配置名
_PROJECT_UCI = "iptvserver"
# udpxy UCI 配置名
_UDPXY_UCI = "udpxy"


def _service_port():
    """主服务端口：UCI iptvserver.config.port，默认 1232"""
    port = _uci_get(f"{_PROJECT_UCI}.config.port")
    return int(port) if port and port.isdigit() else 1232


def _proxy_port():
    """代理转发端口：从独立 nginx 配置 (iptv-stream.conf) 精确匹配『代理转发 server 块』的 listen 端口。
    代理 server 的特征是含 `$proxy_target` 变量或 `resolver` 指令；页面 server(固定
    proxy_pass http://127.0.0.1:12320/) 无这些特征，会被跳过。
    （不能简单 re.search 第一个 listen 0.0.0.0:PORT，页面 server 在配置里排前面，
      会误把页面端口当代理端口，导致防火墙放行错端口、代理端口漏放行。）
    """
    for conf_path in ("/etc/nginx/iptv-stream.conf", "/etc/nginx/nginx.conf"):
        try:
            with open(conf_path) as f:
                conf = f.read()
            # 定位 http { 块
            m = _re.search(r"\bhttp\s*\{", conf)
            if not m:
                continue
            rest = conf[m.end():]
            # 按 server { 切分，逐个判断特征
            idx = 0
            while True:
                start = rest.find("server {", idx)
                if start < 0:
                    break
                # 找对应 server 块结束的 }
                depth = 1
                end = start + len("server {")
                while end < len(rest) and depth > 0:
                    ch = rest[end]
                    if ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    end += 1
                block = rest[start:end]
                # 代理转发 server 特征：使用 $proxy_target 变量 或 含 resolver（页面 server 都没有）
                if "$proxy_target" in block or "resolver" in block:
                    mm = _re.search(r"listen\s+(?:(?:\[[0-9a-fA-F:]+\]|[0-9a-fA-F.:]+):)?(\d{1,5})\s*;", block)
                    if mm:
                        return int(mm.group(1))
                idx = end + 1
        except Exception:
            continue
    return 1234


def _udpxy_port():
    """udpxy 端口：UCI udpxy.@udpxy[0].port，默认 4022"""
    port = _uci_get(f"{_UDPXY_UCI}.@udpxy[0].port")
    return int(port) if port and port.isdigit() else 4022


def _portmap_ports():
    """端口转发映射端口：从 port_map 配置收集"""
    ports = set()
    try:
        from . import config
        maps = config.get_port_maps()
        for m in maps:
            # 只放行启用的端口映射，禁用的不开放外部端口（安全隐患）
            if not m.get("enabled", True):
                continue
            lp = m.get("local_port")
            if lp and str(lp).isdigit():
                ports.add(int(lp))
    except Exception as e:
        log.warning(f"收集端口映射端口失败: {e}")
    return ports


def _page_80_enabled():
    """当前对外配置是否在条目 IPv6 上监听 80（「IPv6 监听」选了多IPv6条目时）。"""
    try:
        with open("/etc/nginx/iptv-stream.conf") as f:
            conf = f.read()
        return bool(_re.search(r"listen\s+\[[0-9a-fA-F:]+\]:80\b", conf))
    except Exception:
        return False


def collect_active_ports():
    """收集当前全部活跃端口（去重、去非法）"""
    ports = set()
    for p in (
        _service_port(),      # 主服务
        _proxy_port(),        # 代理转发
        _udpxy_port(),        # udpxy
    ):
        if 1 <= p <= 65535:
            ports.add(p)
    # 选中条目地址时, 该地址的 80 也由项目 nginx 监听
    if _page_80_enabled():
        ports.add(80)
    # 端口转发映射端口
    ports |= _portmap_ports()
    # 过滤掉保留端口（避免误放行系统端口; 本项目动态端口都应 >= 1024, 但保留宽松）
    return {p for p in ports if 1 <= p <= 65535}


# ==================== 防火墙规则查找 ====================

def _find_rule_index(name):
    """返回 UCI 中名为 name 的 rule 索引；不存在返回 -1"""
    ok, out = _cmd(["uci", "show", "firewall"])
    if not ok:
        return -1
    for line in out.splitlines():
        line = line.strip()
        m = _re.match(r"firewall\.@rule\[(\d+)\]\.name='([^']+)'", line)
        if m and m.group(2) == name:
            return int(m.group(1))
    return -1


def _rule_indexes():
    """返回当前 firewall.@rule 的所有索引集合。"""
    ok, out = _cmd(["uci", "show", "firewall"])
    idxs = set()
    if ok:
        for line in out.splitlines():
            m = _re.match(r"firewall\.@rule\[(\d+)\]", line.strip())
            if m:
                idxs.add(int(m.group(1)))
    return idxs


def _add_rule(rule_name, src, target, proto=None, dest=None, family=None):
    """新增一条 rule，返回其索引；失败返回 -1（不再盲目用 [-1] 污染旧规则）"""
    before = _rule_indexes()
    ok, _ = _cmd(["uci", "add", "firewall", "rule"])
    if not ok:
        return -1
    new_idx = _rule_indexes() - before
    if not new_idx:
        return -1
    idx = min(new_idx)
    _cmd(["uci", "set", f"firewall.@rule[{idx}].name={rule_name}"])
    _cmd(["uci", "set", f"firewall.@rule[{idx}].src={src}"])
    _cmd(["uci", "set", f"firewall.@rule[{idx}].target={target}"])
    if dest:
        _cmd(["uci", "set", f"firewall.@rule[{idx}].dest={dest}"])
    if proto:
        _cmd(["uci", "set", f"firewall.@rule[{idx}].proto={proto}"])
    if family:
        _cmd(["uci", "set", f"firewall.@rule[{idx}].family={family}"])
    return idx


def _reorder_rule(rule_idx, new_pos=0):
    """uci reorder：把 @rule[rule_idx] 移动到 new_pos（默认0=最前）
    注意: uci reorder 语法是 <config>.<section>=<position>(等号), 不是空格。
    用空格 `uci reorder cfg.section idx` 会报 Usage 错误且不生效。
    """
    _cmd(["uci", "reorder", f"firewall.@rule[{rule_idx}]={new_pos}"])


# ==================== 同步主逻辑 ====================

def ensure_fwd_rule():
    """确保 IP 分流转发放行规则存在并置顶（新增/增减IP分流规则时调用）。
    全新 OpenWrt 默认 forward=REJECT，分流(lan→wan2)需要这条规则才能通。
    """
    fidx = _find_rule_index(_FWD_RULE_NAME)
    if fidx < 0:
        fidx = _add_rule(_FWD_RULE_NAME, "lan", "ACCEPT", dest="wan")
    else:
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].src=lan"])
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].dest=wan"])
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].target=ACCEPT"])
        _cmd(["uci", "delete", f"firewall.@rule[{fidx}].dest_port"])
    _reorder_rule(fidx, 0)
    _uci_commit("firewall")
    _cmd(["fw4", "reload"], timeout=15)
    return True


def _ensure_multicast_rule():
    """确保放行组播 UDP 入站规则存在(wan→本机, 目的 224.0.0.0/4, udp)。
    关键: fw4 input 链 policy drop, 若不放行组播 UDP, udpxy 收到的组播数据会被防火墙丢弃,
    导致组播转播完全失效(VLC/客户端收不到)。用 uci rule 持久化(fw4 reload 不清)。"""
    idx = _find_rule_index(_MCAST_RULE_NAME)
    if idx >= 0:
        return True
    idx = _add_rule(_MCAST_RULE_NAME, "wan", "ACCEPT", proto="udp", family="ipv4")
    if idx < 0:
        return False
    _cmd(["uci", "set", f"firewall.@rule[{idx}].dest_ip=224.0.0.0/4"])
    _uci_commit("firewall")
    return True


def _migrate_legacy_rules():
    """把旧版本无标签规则名(iptv-server/iptv-server-fwd)迁移到新标签名(-owned-)。
    若新标签规则已存在，则删除旧条目去重（避免新旧同名并存产生重复规则）。只动项目自己的旧名。"""
    ok, out = _cmd(["uci", "show", "firewall"])
    if not ok:
        return
    name_map = {"iptv-server": _MAIN_RULE_NAME, "iptv-server-fwd": _FWD_RULE_NAME}
    existing_new = set()
    legacy = []
    for line in out.splitlines():
        m = _re.match(r"firewall\.@rule\[(\d+)\]\.name='([^']+)'", line.strip())
        if not m:
            continue
        idx, cur = int(m.group(1)), m.group(2)
        if cur in name_map.values():
            existing_new.add(cur)
        elif cur in name_map:
            legacy.append((idx, cur))
    to_delete = []
    for idx, cur in legacy:
        new_name = name_map[cur]
        if new_name in existing_new:
            to_delete.append(idx)  # 新标签已存在 → 删旧条目
        else:
            _cmd(["uci", "set", f"firewall.@rule[{idx}].name={new_name}"])
            existing_new.add(new_name)
    # 从大到小删，避免删除后索引前移导致删错
    for idx in sorted(to_delete, reverse=True):
        _cmd(["uci", "delete", f"firewall.@rule[{idx}]"])
    _uci_commit("firewall")


_sync_lock = _threading.Lock()


def sync_firewall():
    """全量同步防火墙规则（加锁，避免多个后台线程并发改 UCI 规则）。"""
    if not _sync_lock.acquire(blocking=False):
        log.warning("防火墙同步正在进行，跳过本次并发调用")
        return False
    try:
        return _sync_firewall_impl()
    finally:
        _sync_lock.release()


def _sync_firewall_impl():
    """
    全量同步防火墙规则（核心入口）。
    1. 收集全部活跃端口
    2. 更新/创建 iptv-server 输入规则（wan→本机, tcp+udp, 全部端口）并置顶
    3. 确保 iptv-server-fwd 转发放行规则（lan→wan）存在并置顶
    4. 移除不再使用的旧端口
    5. fw4 reload 生效
    """
    # 先迁移旧版无标签规则名到新标签(-owned-), 避免升级后孤儿/重复规则
    try:
        _migrate_legacy_rules()
    except Exception:
        pass
    # 确保放行组播 UDP 入站(否则 udpxy 收不到组播数据)
    try:
        _ensure_multicast_rule()
    except Exception:
        pass
    ports = collect_active_ports()
    ports_sorted = sorted(ports)

    # ---- 1. 主输入规则 iptv-server (wan→本机) ----
    idx = _find_rule_index(_MAIN_RULE_NAME)
    if idx < 0:
        idx = _add_rule(_MAIN_RULE_NAME, "wan", "ACCEPT")
        # 清空可能存在的默认 dest_port
        _cmd(["uci", "delete", f"firewall.@rule[{idx}].dest_port"])
        _cmd(["uci", "set", f"firewall.@rule[{idx}].proto=tcp udp"])
    else:
        _cmd(["uci", "set", f"firewall.@rule[{idx}].src=wan"])
        _cmd(["uci", "set", f"firewall.@rule[{idx}].target=ACCEPT"])
        _cmd(["uci", "set", f"firewall.@rule[{idx}].proto=tcp udp"])

    # 清空旧 dest_port 列表，重写
    _cmd(["uci", "delete", f"firewall.@rule[{idx}].dest_port"])
    for p in ports_sorted:
        _uci_add_list(f"firewall.@rule[{idx}].dest_port", str(p))

    # 置顶
    _reorder_rule(idx, 0)

    # ---- 2. 转发放行规则 iptv-server-fwd (lan→wan 保 IP 分流) ----
    fidx = _find_rule_index(_FWD_RULE_NAME)
    if fidx < 0:
        fidx = _add_rule(_FWD_RULE_NAME, "lan", "ACCEPT", dest="wan")
    else:
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].src=lan"])
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].dest=wan"])
        _cmd(["uci", "set", f"firewall.@rule[{fidx}].target=ACCEPT"])
        # 转发规则不需要 dest_port/proto 限制
        _cmd(["uci", "delete", f"firewall.@rule[{fidx}].dest_port"])

    # 置顶（fwd 放最前，输入规则其次）
    _reorder_rule(fidx, 0)

    # 提交
    _uci_commit("firewall")

    # 生效
    _cmd(["fw4", "reload"], timeout=15)

    return {
        "success": True,
        "ports": ports_sorted,
        "main_rule": _MAIN_RULE_NAME,
        "fwd_rule": _FWD_RULE_NAME,
    }
