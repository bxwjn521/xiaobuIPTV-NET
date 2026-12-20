"""小布的网络设置 - 纯标准库 IPv6 地址解析/校验

供 init.d(生成 nginx 配置)、watchdog(10s 跟随)、保存校验 调用。
**故意不导入 fastapi/pydantic**：导入一次约 4.2s，会拖慢启动和 watchdog。

用法:
  python3 app/ipv6_addr.py resolve <none|wan|item:<id>|具体IPv6>
  python3 app/ipv6_addr.py check <same>      # 输出 JSON: addr/iptv/xb/ui
"""
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

DATA_DIR = Path("/app/data/xiaobu-net")
ENTRIES_FILE = DATA_DIR / "multiipv6" / "entries.json"
GLOBAL_CFG = DATA_DIR / "config.json"
UI_ACCESS_FILE = DATA_DIR / "multiipv6" / "ui_access.json"

ISTOREOS_ENTRY_ID = "453c0321"
DEFAULT_ISTOREOS_ENTRY = {
    "id": ISTOREOS_ENTRY_ID,
    "name": "iStoreOS",
    "enabled": True,
    "source": "wan",
}


def _run(cmd, timeout=5):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout or "").strip()
    except Exception:
        return False, ""


def _uci_get(path):
    ok, out = _run(["uci", "get", path])
    return out if ok else ""


def _is_public(ip):
    ip = (ip or "").strip().lower()
    if not ip:
        return False
    if ip == "::1" or ip.startswith(("fe80", "fd", "fc", "::", "ff")):
        return False
    return True


def load_entries():
    """读多IPv6条目；文件不存在/为空时返回默认 iStoreOS 条目（只读，不落盘）。"""
    try:
        if ENTRIES_FILE.exists():
            entries = json.loads(ENTRIES_FILE.read_text()) or []
            if isinstance(entries, list) and entries:
                return entries
    except Exception:
        return []
    return [dict(DEFAULT_ISTOREOS_ENTRY)]


def _lan_dev():
    dev = _uci_get("network.lan.device")
    if dev:
        return dev
    ok, out = _run(["sh", "-c", "ls /sys/class/net/ 2>/dev/null"])
    for n in out.splitlines():
        if re.match(r"^(eth|br-lan)", n):
            return n
    return "eth3"


def _prefix_of(ipv6):
    ipv6 = (ipv6 or "").rstrip("/")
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


def get_pd_prefix(iface=None):
    iface = iface or _lan_dev()
    ok, out = _run(["ip", "-6", "addr", "show", "dev", iface])
    if not ok:
        return ""
    try:
        token = (json.loads(GLOBAL_CFG.read_text()) or {}).get("token", "") or ""
    except Exception:
        token = ""
    for line in out.splitlines():
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/(\d+)", line)
        if not m:
            continue
        ip, plen = m.group(1), m.group(2)
        if not _is_public(ip):
            continue
        # 跳过本项目挂在 lan 口的自建 /128 地址, 只取系统下发的 LAN 前缀
        if plen == "128":
            continue
        if token and (":" + token) in ip:
            continue
        try:
            base = str(ipaddress.IPv6Interface(f"{ip}/{plen}").network.network_address)
        except Exception:
            base = _prefix_of(ip)
        if base:
            return base
    return ""


def build_ipv6(prefix, rand):
    """PD 前4段 + rand 的16位hex -> 完整 IPv6（与 virt_mac._build_ipv6 一致）"""
    head = (prefix or "").split("::", 1)[0].rstrip(":")
    net4 = (head.split(":")[:4] + ["0", "0", "0", "0"])[:4]
    r = (rand or "").strip().lstrip(":").lower()
    r = r.replace(":", "")[-16:].rjust(16, "0") if r else "0000000000000000"
    segs = [r[i:i + 4] for i in range(0, 16, 4)]
    try:
        return ipaddress.IPv6Address(":".join(net4 + segs)).compressed
    except Exception:
        return ""


def entry_addr(e):
    if not e:
        return ""
    # 默认 iStoreOS 条目: 使用系统下发的 WAN 口公网 IPv6, 不用自定义后缀
    if (str(e.get("id") or "") == ISTOREOS_ENTRY_ID
            or str(e.get("source") or "").strip().lower() == "wan"):
        ip = wan_ipv6()
        return ip if _is_public(ip) else ""
    prefix = get_pd_prefix()
    rand = e.get("rand") or ""
    if not prefix or not rand:
        return ""
    ip = build_ipv6(prefix, rand)
    return ip if _is_public(ip) else ""


def wan_ipv6():
    """读 WAN 口当前公网 IPv6（排除 lan/lo/fe80/ULA/多播）。"""
    lan = _lan_dev()
    ok, out = _run(["ip", "-6", "-o", "addr", "show"])
    if not ok:
        return ""
    first = ""
    for line in out.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet6\s+([0-9a-fA-F:]+)/", line)
        if not m:
            continue
        dev, ip = m.group(1), m.group(2)
        if dev == "lo" or dev == lan or not _is_public(ip):
            continue
        if dev.startswith("pppoe") or dev.startswith("wan"):
            return ip
        if not first:
            first = ip
    return first


def resolve(value):
    """把 ipv6_listen 的取值解析成当前 IPv6（无方括号）；无效/未就绪返回空串。"""
    v = (value or "").strip()
    if v in ("", "none", "all"):
        return ""
    if v == "wan":
        return wan_ipv6()
    if v.startswith("item:"):
        eid = v[5:]
        for e in load_entries():
            if str(e.get("id", "")) == eid:
                return entry_addr(e)
        return ""
    return v.strip("[]")


def ui_access_addr():
    try:
        cfg = json.loads(UI_ACCESS_FILE.read_text()) or {}
    except Exception:
        return ""
    mode = cfg.get("mode")
    if mode == "wan":
        return wan_ipv6()
    if mode == "item":
        iid = str(cfg.get("item_id", ""))
        for e in load_entries():
            if str(e.get("id", "")) == iid:
                return entry_addr(e)
    return ""


def check(value):
    return {
        "addr": resolve(value),
        "iptv": resolve(_uci_get("iptvserver.config.ipv6_listen")),
        "xb": resolve(_uci_get("xiaobunet.config.ipv6_listen")),
        "ui": ui_access_addr(),
    }


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    val = sys.argv[2] if len(sys.argv) > 2 else ""
    if cmd == "resolve":
        print(resolve(val))
    elif cmd == "check":
        print(json.dumps(check(val), ensure_ascii=False))
    else:
        print("")
