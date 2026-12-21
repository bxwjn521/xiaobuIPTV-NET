"""项目1 自带的 IPv6 辅助逻辑（与项目2 解耦）。

用途：
- 读取 WAN 公网 IPv6（自主识别 pppoe/wan 网卡）
- 读取 LAN 的 PD 前缀（自主识别，支持项目2 的 iface_override）
- 读取项目2 的多IPv6条目（数据可选联动：仅当 /app/data/xiaobu-net 存在）
- 由 PD 前缀 + 条目 rand 构造完整 IPv6

本模块不 import 项目2 的任何 Python 代码。
项目2 卸载/改名后，wan/all/none 仍可用；item 模式在无项目2 数据时自动返回空。
"""
import ipaddress
import json
import os
import re
import subprocess
import time
from pathlib import Path

# 项目2 的多IPv6数据（可选：不存在则 item 模式为空，不影响 wan/all/none）
XB_MULTIIPV6_DIR = Path("/app/data/xiaobu-net/multiipv6")
XB_ENTRIES_FILE = XB_MULTIIPV6_DIR / "entries.json"
XB_CONFIG_FILE = XB_MULTIIPV6_DIR / "config.json"

LAN_FALLBACK = "eth3"

_PD_CACHE = {}
# PD 前缀缓存有效期: 仅用于同一次请求内多次构造条目地址; 不能永久缓存,
# 否则 PPPoE 重拨/前缀变化后 watchdog 仍按旧前缀算地址, 会无限刷新 nginx + fw4 reload。
_PD_CACHE_TTL = 3.0
_XB_CONFIG_CACHE = None


def _run(args, timeout=5):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout or "").strip()
    except Exception:
        return False, ""


def _safe_iface(iface):
    """校验接口名，防注入。"""
    if not iface:
        return ""
    iface = str(iface).strip()
    return iface if re.fullmatch(r"[a-zA-Z0-9_.-]{1,20}", iface) else ""


def is_public_ipv6(ip):
    """是否公网 IPv6（排除链路本地/ULA/回环/多播/未指定）。"""
    ip = (ip or "").strip()
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_link_local or a.is_private or a.is_loopback
                or a.is_multicast or a.is_unspecified)


def _load_xb_config():
    """读取项目2 的多IPv6全局配置（只读，不创建/不写）。"""
    global _XB_CONFIG_CACHE
    if _XB_CONFIG_CACHE is not None:
        return _XB_CONFIG_CACHE
    cfg = {}
    try:
        if XB_CONFIG_FILE.exists():
            d = json.loads(XB_CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                cfg = d
    except Exception:
        cfg = {}
    _XB_CONFIG_CACHE = cfg
    return cfg


def _get_xb_token():
    """项目2 的自建标记段（存在才用于排除自建地址；不存在返回空）。"""
    tok = str(_load_xb_config().get("token", "") or "").strip()
    return tok if re.fullmatch(r"[0-9a-fA-F]{1,4}", tok) else ""


def _iface_exists(iface):
    return bool(_safe_iface(iface)) and os.path.exists("/sys/class/net/" + iface)


def _iface_has_global_v6(iface):
    iface = _safe_iface(iface)
    if not iface:
        return False
    ok, out = _run(["ip", "-6", "addr", "show", "dev", iface])
    if not ok:
        return False
    for line in out.splitlines():
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/", line)
        if m and is_public_ipv6(m.group(1)):
            return True
    return False


def _lan_device():
    """智能识别 LAN 物理设备。"""
    ok, out = _run(["uci", "get", "network.lan.device"])
    if ok and out.strip():
        dev = out.strip().strip("'\"")
        if dev:
            first = dev.split()[0]
            if _safe_iface(first):
                return first
    ok, out = _run(["sh", "-c", "ls /sys/class/net/ | grep -E '^(eth|br-lan)' 2>/dev/null"])
    if ok:
        for n in out.splitlines():
            if _iface_has_global_v6(n):
                return n
    return LAN_FALLBACK


def _wan_device():
    """智能识别 WAN 物理/PPP 接口（优先有公网 IPv6 的 pppoe-*）。"""
    cands = []
    ok, out = _run(["uci", "show", "network"])
    if ok:
        for line in out.splitlines():
            m = re.match(r"network\.(wan\d*|wan6\d*|pppoe\S*|PPPOE\S*)+\.device='?([^'\s]+)'?", line.strip())
            if m:
                iface_name, dev = m.group(1), m.group(2)
                cands.append(dev)
                cands.append("pppoe-" + iface_name)
    for c in cands:
        if c.startswith("pppoe-") and _iface_has_global_v6(c):
            return c
    for c in cands:
        if _iface_has_global_v6(c):
            return c
    for c in ["pppoe-wan", "wan", "wan6", "eth0", "eth1"]:
        if _iface_has_global_v6(c):
            return c
    # 最终兜底：扫描所有有公网 IPv6 的接口（优先 pppoe-，排除 lan/docker）
    ok, out = _run(["ip", "-o", "addr", "show"])
    if ok:
        names = []
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+(\S+)\s+.*\sinet6\s+([0-9a-fA-F:]+)/", line)
            if m and is_public_ipv6(m.group(2)):
                names.append(m.group(1))
        for n in names:
            if n.startswith("pppoe-"):
                return n
        for n in names:
            if n in ("lan", "eth3", "br-lan") or n.startswith("docker"):
                continue
            return n
    return None


def _prefix_of(ipv6):
    """从 PD 地址提取前缀（形如 240e:318:5f89:5900::）。"""
    ipv6 = (ipv6 or "").strip().rstrip("/")
    if not ipv6:
        return ""
    if "::" in ipv6:
        head = ipv6.split("::", 1)[0]
        return (head + "::") if head else "::"
    parts = ipv6.split(":")
    if len(parts) <= 1:
        return ""
    prefix_parts = parts[:-1]
    while len(prefix_parts) > 1 and prefix_parts[-1] == "0":
        prefix_parts.pop()
    if prefix_parts and all(p == "0" for p in prefix_parts):
        return "::"
    return ":".join(prefix_parts) + "::"


def _get_pd_prefix(iface=None):
    """读取 LAN 当前 PD 前缀，返回 {iface, full, prefix} 或 None。"""
    iface = _safe_iface(iface or "") or _lan_device()
    cached = _PD_CACHE.get(iface)
    if cached and (time.time() - cached[0]) < _PD_CACHE_TTL:
        return cached[1]
    ok, out = _run(["ip", "-6", "addr", "show", "dev", iface])
    if not ok:
        return None
    tok = _get_xb_token()
    for line in out.splitlines():
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/\d+", line)
        if not m:
            continue
        ip = m.group(1)
        if not is_public_ipv6(ip):
            continue
        if tok and (":" + tok) in ip:
            continue
        base = _prefix_of(ip)
        if base:
            res = {"iface": iface, "full": ip, "prefix": base}
            _PD_CACHE[iface] = (time.time(), res)
            return res
    return None


def _effective_iface():
    """手动 override 优先，否则智能识别 LAN。"""
    override = _safe_iface(_load_xb_config().get("iface_override", ""))
    if override and _iface_exists(override):
        return override
    return _lan_device()


def _build_ipv6(pd, rand):
    """由 PD 前缀 + 条目 rand 生成恰好 8 段的全随机 IPv6。"""
    raw = (pd.get("prefix") or "").strip() if isinstance(pd, dict) else ""
    if not raw:
        return ""
    head = raw.split("::", 1)[0].rstrip(":")
    net4 = (head.split(":")[:4] + ["0", "0", "0", "0"])[:4]
    r = (rand or "").strip().lstrip(":").lower()
    r = r.replace(":", "")[-16:].rjust(16, "0") if r else "0000000000000000"
    segs = [r[i:i + 4] for i in range(0, 16, 4)]
    addr_str = ":".join(net4 + segs)
    try:
        return ipaddress.IPv6Address(addr_str).compressed
    except ValueError:
        return ""


def multiipv6_entries():
    """读取项目2 的多IPv6条目（不存在返回空列表）。"""
    try:
        if XB_ENTRIES_FILE.exists():
            data = json.loads(XB_ENTRIES_FILE.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return data
    except Exception:
        pass
    return []


def build_ipv6_from_entry(e):
    """根据条目 rand + 当前 PD 前缀构造 IPv6；无项目2 数据/无前缀返回空串。
    默认 iStoreOS 条目(453c0321)与项目2一致, 使用系统 WAN 口下发地址, 不用自定义后缀。"""
    if not isinstance(e, dict):
        return ""
    if (str(e.get("id") or "") == "453c0321"
            or str(e.get("source") or "").strip().lower() == "wan"):
        return get_wan_ipv6()
    rand = str(e.get("rand", "") or "")
    if not rand:
        return ""
    pd = _get_pd_prefix(_effective_iface())
    if not pd:
        return ""
    return _build_ipv6(pd, rand)


def get_wan_ipv6():
    """读取 WAN 当前公网 IPv6（读不到返回空串）。"""
    wan = _wan_device()
    if not wan:
        return ""
    wan = _safe_iface(wan)
    if not wan:
        return ""
    ok, out = _run(["ip", "-6", "addr", "show", "dev", wan])
    if not ok:
        return ""
    for line in out.splitlines():
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/", line)
        if m and is_public_ipv6(m.group(1)):
            return m.group(1)
    return ""


def list_options():
    """返回下拉候选：[{group,key,label,ipv6}, ...]，只含公网 IPv6。"""
    out = []
    for e in multiipv6_entries():
        ip = build_ipv6_from_entry(e) or ""
        if not is_public_ipv6(ip):
            continue
        out.append({
            "group": "item",
            "key": str(e.get("id", "") or ""),
            "label": str(e.get("name") or e.get("id") or ""),
            "ipv6": ip,
        })
    w = get_wan_ipv6()
    if is_public_ipv6(w):
        out.append({"group": "wan", "key": "wan", "label": "wan口地址", "ipv6": w})
    return out
