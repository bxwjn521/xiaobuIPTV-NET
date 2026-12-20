"""小布的网络设置 - WireGuard 双栈打洞/直连(独立功能模块)

功能:
- 顶部设置: 生成配置用的入口域名、IPv6 直连绑定地址、双栈绑定 IPv6 地址、
  监听端口、MTU、IPv4/IPv6 隧道 CIDR、DNS、AllowedIPs、保活间隔
- 每条客户端配置独立密钥/隧道地址, 统一生成一份配置:
  * 标准 Endpoint = 单栈(直连 IPv6)配置网址:端口, 原版 WireGuard 可直接扫码/导入
    (客户端网络需支持 IPv6)
  * 顶部注释 `# xiaobu-dual = <双栈入口域名>`: 原版忽略注释仍走 IPv6 直连;
    专用版识别后忽略标准 Endpoint 地址端口, 向 Cloudflare Worker `/resolve`
    查询当前端点, IPv6 直连优先, 失败回退 IPv4 打洞端口
- 服务端: 管理 WireGuard 接口/peer, 自动放行 UDP 端口并配置转发/NAT,
  通过项目内置 natmap -u 完成 IPv4 UDP 打洞, 映射变化自动写 Cloudflare KV
- 监控: 流量统计/实时速率/最近握手时间; 全部只更新 state.json, 不写活动日志
"""
import copy
import hashlib
import ipaddress
import json
import os
import platform
import random
import re
import socket
import subprocess
import threading
import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from . import config as app_config
from . import firewall_auto
from . import stun as stun_mod
from . import stun_cf as cf
from .logger import get_logger

log = get_logger("wg")
router = APIRouter()

APP_DIR = Path(__file__).resolve().parent.parent
WG_DIR = app_config.DATA_DIR / "wireguard"
CONFIG_FILE = WG_DIR / "config.json"
STATE_FILE = WG_DIR / "state.json"
LOG_FILE = WG_DIR / "activity.log"
NOTIFY_SCRIPT = WG_DIR / "notify.sh"
EVENTS_DIR = WG_DIR / "events"
RUNTIME_WG_CONF = WG_DIR / "wg.conf"
NATMAP_LOG = WG_DIR / "natmap.log"
CLIENT_DIR = APP_DIR / "static" / "wg"

WG_IFACE = "xiaobu_wg"
DEFAULT_PORT = 51820
DEFAULT_MTU = 1420
DEFAULT_IPV4_CIDR = "10.66.66.0/24"
DEFAULT_IPV6_CIDR = "fd66:66:66::/64"
DEFAULT_DNS = ""  # 空值表示自动使用 IPv4 隧道网段的 .1 地址
DEFAULT_ALLOWED_IPS = "0.0.0.0/0, ::/0"
DEFAULT_KEEPALIVE = 25
# 在线判定窗口: 最近握手或最近一次实际收到客户端数据(含 keepalive)在窗口内即在线
PEER_ONLINE_WINDOW = 60

FW_PREFIX_WG = "xiaobunet-wg-"
FW_PREFIX_NAT = "xiaobunet-wgnat-"
ZONE_NAME = "xiaobu_wg"
KV_WG_KEY = "wg:dual:current"
LOG_MAX_BYTES = 2 * 1024 * 1024
CLIENT_FILES = {
    "apk": "xiaobu-wireguard.apk",
    "exe": "xiaobu-wireguard.exe",
    "exe_arm64": "xiaobu-wireguard-arm64.exe",
    "exe_x86": "xiaobu-wireguard-x86.exe",
    "official_apk": "wireguard-official.apk",
    "official_msi_amd64": "wireguard-official-amd64.msi",
    "official_msi_arm64": "wireguard-official-arm64.msi",
    "official_msi_x86": "wireguard-official-x86.msi",
}

DEFAULT_CFG = {
    "settings": {
        "enabled": False,
        "dual_domain": "",
        "v6_domain": "",
        "direct_ipv6": "",
        "dual_ipv6": "",
        "direct_ipv6_item": "",
        "dual_ipv6_item": "",
        "port": DEFAULT_PORT,
        "mtu": DEFAULT_MTU,
        "ipv4_cidr": DEFAULT_IPV4_CIDR,
        "ipv6_cidr": DEFAULT_IPV6_CIDR,
        "dns": DEFAULT_DNS,
        "allowed_ips": DEFAULT_ALLOWED_IPS,
        "keepalive": DEFAULT_KEEPALIVE,
        "preshared_key_enabled": True,
    },
    "server": {
        "private_key": "",
        "public_key": "",
    },
    "peers": [],
}

_NOTIFY_SH = '''#!/bin/sh
# WireGuard natmap notify: argv = public_addr public_port ip4p private_port protocol private_addr
D="$(dirname "$0")/events"
mkdir -p "$D" 2>/dev/null
TMP="$D/${4}.tmp.$$"
printf '%s\\n' "$@" > "$TMP" 2>/dev/null || exit 0
mv "$TMP" "$D/${4}.event" 2>/dev/null || true
exit 0
'''

_lock = threading.RLock()
_cf_sync_lock = threading.Lock()
_natmap_lock = threading.RLock()
_kv_publish_lock = threading.Lock()
_manual_refresh_active = False
_monitor_started = False
_monitor_thread = None
_cfg = None
_rt = {}
_last_traffic_save = 0.0


def _default_state():
    return {
        "status": "未启用",
        "last_error": "",
        "iface_exists": False,
        "iface_v4": "",
        "iface_v6": "",
        "iface_port": 0,
        "fw_wg_port": 0,
        "wan_ipv4": "",
        "public_ipv4": "",
        "public_port": 0,
        "bind_port": 0,
        "pid": 0,
        "natmap_status": "已停止",
        "natmap_started_at": 0,
        "next_natmap_at": 0,
        "fw_nat_port": 0,
        "last_change": 0,
        "resolved_direct_ipv6": "",
        "resolved_dual_ipv6": "",
        "cf_entry_ready": False,
        "cf_entry_domain": "",
        "v6_dns_domain": "",
        "v6_dns_ip": "",
        "cf_sync_error": "",
        "kv_error": "",
        "cf_last_sync": 0,
        "cf_last_try": 0,
        "kv_last_try": 0,
        "worker_hash": "",
        "published_sig": "",
        "peers": {},
    }


# ==================================================================
# 日志 / 配置 / 状态
# ==================================================================
def _log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        WG_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        try:
            if LOG_FILE.stat().st_size > LOG_MAX_BYTES:
                lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                keep = lines[-(len(lines) // 2):]
                LOG_FILE.write_text("\n".join(keep) + "\n", encoding="utf-8")
        except Exception:
            pass
    except Exception as e:
        log.warning(f"写 WireGuard 日志失败: {e}")
    log.info(msg)


def _read_logs(n=500):
    try:
        if not LOG_FILE.exists():
            return []
        return LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except Exception:
        return []


def _tunnel_server_ipv4(cidr):
    """由 IPv4 隧道 CIDR 推导服务端隧道地址(网段 .1), 同时作为默认客户端 DNS"""
    try:
        net = ipaddress.ip_network((cidr or "").strip(), strict=False)
        if net.version == 4 and net.num_addresses >= 4:
            return str(net.network_address + 1)
    except Exception:
        pass
    return str(ipaddress.ip_network(DEFAULT_IPV4_CIDR).network_address + 1)


def _merge_cfg(raw):
    cfg = copy.deepcopy(DEFAULT_CFG)
    if not isinstance(raw, dict):
        return cfg
    s = raw.get("settings")
    if isinstance(s, dict):
        cfg["settings"].update(s)
        # 兼容旧配置: 原 entry_domain 迁移为双栈配置网址
        if not cfg["settings"].get("dual_domain") and s.get("entry_domain"):
            cfg["settings"]["dual_domain"] = s.get("entry_domain") or ""
        cfg["settings"].pop("entry_domain", None)
    # 未指定客户端 DNS 时, 默认使用隧道 CIDR 对应的 .1(服务端隧道地址)
    if not (cfg["settings"].get("dns") or "").strip():
        cfg["settings"]["dns"] = _tunnel_server_ipv4(cfg["settings"].get("ipv4_cidr") or DEFAULT_IPV4_CIDR)
    srv = raw.get("server")
    if isinstance(srv, dict):
        cfg["server"].update(srv)
    peers = raw.get("peers")
    if isinstance(peers, list):
        cfg["peers"] = [p for p in peers if isinstance(p, dict)]
        for p in cfg["peers"]:
            # 配置已统一为一份(原版走 IPv6 直连, 专用版识别注释走双栈查询), 清理旧 mode 字段
            p.pop("mode", None)
    return cfg


def _load_cfg():
    global _cfg
    with _lock:
        if _cfg is not None:
            return copy.deepcopy(_cfg)
        if CONFIG_FILE.exists():
            try:
                _cfg = _merge_cfg(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
            except Exception as e:
                log.warning(f"读取 WireGuard 配置失败, 使用默认: {e}")
                _cfg = copy.deepcopy(DEFAULT_CFG)
        else:
            _cfg = copy.deepcopy(DEFAULT_CFG)
        return copy.deepcopy(_cfg)


def _save_cfg(cfg):
    global _cfg
    with _lock:
        _cfg = _merge_cfg(cfg)
        WG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = str(CONFIG_FILE) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_cfg, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, CONFIG_FILE)
        return copy.deepcopy(_cfg)


def _load_state():
    global _rt
    with _lock:
        if _rt:
            return
        base = _default_state()
        if STATE_FILE.exists():
            try:
                d = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    for k, v in d.items():
                        if k == "peers" and isinstance(v, dict):
                            base["peers"] = v
                        elif k in base:
                            base[k] = v
            except Exception:
                pass
        _rt = base


def _save_state():
    with _lock:
        WG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = str(STATE_FILE) + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(_rt, f, ensure_ascii=False, indent=2)
            try:
                os.chmod(tmp, 0o600)
            except Exception:
                pass
            os.replace(tmp, STATE_FILE)
        except Exception as e:
            log.warning(f"写 WireGuard 状态失败: {e}")


def _rt_update(**kw):
    with _lock:
        _rt.update(kw)


def _rt_get(k=None, default=None):
    with _lock:
        if k is None:
            return _rt
        return _rt.get(k, default)


def _ensure_dirs():
    WG_DIR.mkdir(parents=True, exist_ok=True)
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    _load_cfg()
    _load_state()


# ==================================================================
# 基础工具
# ==================================================================
def _run(cmd, timeout=10, input_text=None):
    try:
        r = subprocess.run(cmd, input=input_text, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout or "").strip(), (r.stderr or "").strip()
    except Exception as e:
        return False, "", str(e)


def _norm_domain(v):
    v = (v or "").strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = v.split("/")[0].split(":")[0].strip(".")
    return v


def _valid_domain(v):
    if not v or len(v) > 253:
        return False
    return bool(re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$", v))


def _norm_ipv6(v, field="IPv6"):
    raw = (v or "").strip().strip("[]")
    if not raw:
        return ""
    try:
        ip = ipaddress.ip_address(raw)
    except Exception:
        raise ValueError(f"{field}格式无效")
    if ip.version != 6:
        raise ValueError(f"{field}需为 IPv6 地址")
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        raise ValueError(f"{field}不能是本机回环/链路本地/未指定地址")
    if not ip.is_global:
        raise ValueError(f"{field}需为公网 IPv6 地址")
    return str(ip)


def _parse_cidrs(cfg):
    s = cfg.get("settings") or {}
    try:
        net4 = ipaddress.ip_network((s.get("ipv4_cidr") or "").strip(), strict=False)
        if net4.version != 4:
            raise ValueError("IPv4 CIDR 格式无效")
        if net4.prefixlen > 30:
            raise ValueError("IPv4 CIDR 掩码不能大于 /30")
    except ValueError as e:
        raise ValueError(str(e) if "CIDR" in str(e) else "IPv4 CIDR 格式无效")
    try:
        net6 = ipaddress.ip_network((s.get("ipv6_cidr") or "").strip(), strict=False)
        if net6.version != 6:
            raise ValueError("IPv6 CIDR 格式无效")
        if net6.prefixlen > 126:
            raise ValueError("IPv6 CIDR 掩码不能大于 /126")
    except ValueError as e:
        raise ValueError(str(e) if "CIDR" in str(e) else "IPv6 CIDR 格式无效")
    return net4, net6


def _server_addresses(cfg):
    net4, net6 = _parse_cidrs(cfg)
    return str(net4.network_address + 1), str(net6.network_address + 1), net4.prefixlen, net6.prefixlen


def _peer_address_at(net4, net6, idx):
    return str(net4.network_address + idx), str(net6.network_address + idx)


def _reassign_peer_addresses(cfg):
    net4, net6 = _parse_cidrs(cfg)
    for i, p in enumerate(cfg.get("peers") or []):
        v4, v6 = _peer_address_at(net4, net6, i + 2)
        p["address_v4"] = v4
        p["address_v6"] = v6


def _allocate_peer_addresses(cfg):
    net4, net6 = _parse_cidrs(cfg)
    used_v4 = {p.get("address_v4") for p in (cfg.get("peers") or [])}
    used_v6 = {p.get("address_v6") for p in (cfg.get("peers") or [])}
    limit = min(int(net4.num_addresses) - 2, 4096)
    for idx in range(2, 2 + limit):
        if idx >= net4.num_addresses - 1 or idx >= net6.num_addresses - 1:
            break
        v4, v6 = _peer_address_at(net4, net6, idx)
        if v4 not in used_v4 and v6 not in used_v6:
            return v4, v6
    raise ValueError("隧道地址池不足, 请调整 CIDR")


def _parse_csv_list(v, kind="allowed"):
    toks = [x.strip() for x in re.split(r"[,\s]+", (v or "").strip()) if x.strip()]
    if kind == "dns":
        for t in toks:
            try:
                ipaddress.ip_address(t)
            except Exception:
                raise ValueError(f"DNS 地址无效: {t}")
        return ", ".join(toks)
    if kind == "allowed":
        if not toks:
            raise ValueError("允许的 IP 不能为空")
        for t in toks:
            try:
                ipaddress.ip_network(t, strict=False)
            except Exception:
                raise ValueError(f"允许的 IP 格式无效: {t}")
        return ", ".join(toks)
    return ", ".join(toks)


def _local_global_ipv6():
    """读取本机当前所有 scope=global 的 IPv6 地址"""
    out = []
    try:
        with open("/proc/net/if_inet6", "r", encoding="ascii", errors="ignore") as f:
            for line in f:
                cols = line.split()
                if len(cols) < 6:
                    continue
                addr_hex, scope, dev = cols[0], cols[3].lower(), cols[5]
                if scope != "00" or dev == "lo":
                    continue
                try:
                    ip = ipaddress.IPv6Address(int(addr_hex, 16))
                except Exception:
                    continue
                if ip.is_link_local or ip.is_loopback:
                    continue
                try:
                    if not ip.is_global:
                        continue
                except Exception:
                    pass
                out.append(str(ip))
    except Exception:
        pass
    return sorted(set(out))


def _ipv6_suffix64(ip):
    try:
        return ipaddress.IPv6Address(str(ip or "").strip().strip("[]")).exploded.split(":")[-4:]
    except Exception:
        return []


def _multiipv6_ipv6_by_id(item_id):
    """按多IPv6条目 id 实时构造当前地址(与 DDNS 跟随逻辑一致)."""
    item_id = str(item_id or "").strip()
    if not item_id:
        return ""
    try:
        from . import ddns as ddns_mod
        for e in ddns_mod._multiipv6_entries() or []:
            if str(e.get("id") or "") != item_id:
                continue
            if not e.get("enabled"):
                return ""
            ip = ddns_mod._build_ipv6_from_entry(e) or ""
            try:
                return _norm_ipv6(ip)
            except Exception:
                return ""
    except Exception as ex:
        log.warning(f"解析多IPv6条目失败 {item_id}: {ex}")
    return ""


def _find_multiipv6_item_for_ip(addr):
    """兼容旧配置: 未保存条目 id 时, 按当前地址或后64位后缀反查多IPv6条目."""
    try:
        target = _norm_ipv6(addr)
    except Exception:
        return ""
    if not target:
        return ""
    try:
        from . import ddns as ddns_mod
        entries = ddns_mod._multiipv6_entries() or []
    except Exception as e:
        log.warning(f"读取多IPv6条目失败: {e}")
        return ""
    tsuf = _ipv6_suffix64(target)
    suffix_hits = []
    for e in entries:
        if not e.get("enabled"):
            continue
        eid = str(e.get("id") or "")
        if not eid:
            continue
        ip = ddns_mod._build_ipv6_from_entry(e) or ""
        try:
            nip = _norm_ipv6(ip)
        except Exception:
            nip = ""
        if not nip:
            continue
        if nip == target:
            return eid
        if tsuf and _ipv6_suffix64(nip) == tsuf:
            suffix_hits.append(eid)
    if len(suffix_hits) == 1:
        return suffix_hits[0]
    return ""


def _resolve_bound_ipv6(addr, item_id=""):
    """绑定地址解析(参考 DDNS 跟随):
    1) 绑定了多IPv6条目 id 时, 每次按条目+当前 PD 前缀实时构造最新地址;
    2) 旧配置未存 id 时, 按当前地址/后64位后缀自动识别多IPv6条目并跟随;
    3) 其它来源: 精确地址优先, 前缀变化时按后64位后缀匹配当前全局地址."""
    item_id = str(item_id or "").strip()
    if not item_id and addr:
        item_id = _find_multiipv6_item_for_ip(addr)
    if item_id:
        cur = _multiipv6_ipv6_by_id(item_id)
        if cur:
            return cur
    try:
        target = _norm_ipv6(addr)
    except Exception:
        return (addr or "").strip().strip("[]")
    if not target:
        return ""
    cands = _local_global_ipv6()
    if target in cands:
        return target
    try:
        suffix = _ipv6_suffix64(target)
        matches = [
            c for c in cands
            if _ipv6_suffix64(c) == suffix
        ]
        if len(matches) == 1:
            return matches[0]
    except Exception:
        pass
    return target


def _valid_ipv6_global(v, field="IPv6"):
    return _norm_ipv6(v, field)


def _refresh_resolved_ipv6(cfg=None, save=False):
    cfg = cfg or _load_cfg()
    s = cfg.get("settings") or {}
    direct = _resolve_bound_ipv6(s.get("direct_ipv6") or "", s.get("direct_ipv6_item") or "")
    dual = _resolve_bound_ipv6(s.get("dual_ipv6") or "", s.get("dual_ipv6_item") or "")
    rt = _rt_get()
    old_d, old_u = rt.get("resolved_direct_ipv6") or "", rt.get("resolved_dual_ipv6") or ""
    changed = (direct != old_d or dual != old_u)
    if changed:
        _rt_update(resolved_direct_ipv6=direct, resolved_dual_ipv6=dual)
        if save:
            _save_state()
    return direct, dual, changed


# ==================================================================
# WireGuard 密钥 / 配置生成
# ==================================================================
def _wg_genkey():
    ok, out, err = _run(["wg", "genkey"], timeout=8)
    if not ok or not out:
        raise RuntimeError("wg genkey 失败: " + (err or "未安装 WireGuard 工具"))
    return out.strip()


def _wg_pubkey(priv):
    ok, out, err = _run(["wg", "pubkey"], timeout=8, input_text=(priv or "").strip() + "\n")
    if not ok or not out:
        raise RuntimeError("wg pubkey 失败: " + (err or "未安装 WireGuard 工具"))
    return out.strip()


def _wg_genpsk():
    ok, out, err = _run(["wg", "genpsk"], timeout=8)
    if not ok or not out:
        raise RuntimeError("wg genpsk 失败: " + (err or "未安装 WireGuard 工具"))
    return out.strip()


def _ensure_server_keys(cfg):
    srv = cfg.setdefault("server", {})
    changed = False
    if not srv.get("private_key"):
        priv = _wg_genkey()
        srv["private_key"] = priv
        srv["public_key"] = _wg_pubkey(priv)
        changed = True
    elif not srv.get("public_key"):
        srv["public_key"] = _wg_pubkey(srv["private_key"])
        changed = True
    return changed


def _build_wg_conf(cfg):
    s = cfg.get("settings") or {}
    srv = cfg.get("server") or {}
    psk_enabled = bool(s.get("preshared_key_enabled", True))
    lines = [
        "[Interface]",
        f"ListenPort = {int(s.get('port') or DEFAULT_PORT)}",
        f"PrivateKey = {srv.get('private_key') or ''}",
    ]
    for p in cfg.get("peers") or []:
        if not p.get("enabled", True):
            continue
        pub = p.get("public_key") or ""
        if not pub:
            continue
        lines += ["", "[Peer]", f"PublicKey = {pub}"]
        if psk_enabled and p.get("preshared_key"):
            lines.append(f"PresharedKey = {p['preshared_key']}")
        lines.append(f"AllowedIPs = {p.get('address_v4')}/32, {p.get('address_v6')}/128")
    return "\n".join(lines) + "\n"


def _build_client_conf(cfg, peer, mode=None):
    """生成统一的客户端配置(同一份配置兼容原版 WireGuard 与专用版):
    - 标准 Endpoint 使用直连 IPv6 的单栈配置网址, 原版直接按它连接;
    - 顶部 `# xiaobu-dual = <双栈入口域名>` 只有专用版识别, 无该注释时按原版单栈逻辑;
    - `mode` 参数仅为兼容旧调用, 已忽略。
    """
    s = cfg.get("settings") or {}
    srv = cfg.get("server") or {}
    if not srv.get("public_key") or not srv.get("private_key"):
        raise ValueError("服务端密钥尚未生成")
    if not peer.get("private_key") or not peer.get("public_key"):
        raise ValueError("客户端密钥尚未生成")
    port = int(s.get("port") or DEFAULT_PORT)
    v6_domain = _norm_domain(s.get("v6_domain") or "")
    if not v6_domain:
        raise ValueError("未配置 IPv6 单栈配置网址")
    endpoint = f"{v6_domain}:{port}"
    dual_domain = _norm_domain(s.get("dual_domain") or "")
    lines = []
    if dual_domain:
        lines.append(f"# xiaobu-dual = {dual_domain}")
    lines += [
        "[Interface]",
        f"PrivateKey = {peer['private_key']}",
        f"Address = {peer['address_v4']}/32, {peer['address_v6']}/128",
    ]
    dns = (s.get("dns") or "").strip() or _tunnel_server_ipv4(s.get("ipv4_cidr") or DEFAULT_IPV4_CIDR)
    if dns:
        lines.append(f"DNS = {dns}")
    try:
        mtu = int(s.get("mtu") or DEFAULT_MTU)
        if mtu > 0:
            lines.append(f"MTU = {mtu}")
    except Exception:
        pass
    lines += [
        "",
        "[Peer]",
        f"PublicKey = {srv['public_key']}",
    ]
    if bool(s.get("preshared_key_enabled", True)) and peer.get("preshared_key"):
        lines.append(f"PresharedKey = {peer['preshared_key']}")
    lines.append(f"AllowedIPs = {(s.get('allowed_ips') or DEFAULT_ALLOWED_IPS)}")
    lines.append(f"Endpoint = {endpoint}")
    try:
        ka = int(s.get("keepalive") or 0)
        if ka > 0:
            lines.append(f"PersistentKeepalive = {ka}")
    except Exception:
        pass
    return "\n".join(lines) + "\n"


# ==================================================================
# 本地接口 / 防火墙 / 转发
# ==================================================================
def _iface_exists():
    ok, _, _ = _run(["ip", "link", "show", WG_IFACE], timeout=5)
    return ok


def _pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        cmd = Path(f"/proc/{int(pid)}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        return "natmap" in cmd
    except Exception:
        return False


def _kill_pid(pid, timeout=3.0):
    if not pid:
        return
    try:
        os.kill(int(pid), 15)
    except Exception:
        return
    end = time.time() + timeout
    while time.time() < end:
        if not _pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(int(pid), 9)
    except Exception:
        pass


def _fw_rule_exists(port, proto, prefix):
    if not port:
        return False
    name = f"{prefix}{int(port)}-{proto}"
    try:
        return any(r.get("name") == name for r in firewall_auto._list_rules())
    except Exception:
        return False


def _open_fw_rule(port, proto, prefix):
    if not port:
        return False
    if _fw_rule_exists(port, proto, prefix):
        return False
    ok = firewall_auto.auto_open_port(int(port), proto, prefix=prefix)
    return bool(ok)


def _close_fw_rule(port, proto, prefix):
    if not port:
        return False
    if not _fw_rule_exists(port, proto, prefix):
        return False
    try:
        firewall_auto.auto_close_port(int(port), proto, prefix=prefix)
        return True
    except Exception:
        return False


def _reload_firewall():
    _run(["/etc/init.d/firewall", "reload"], timeout=20)


def _uci_get(path):
    ok, out, _ = _run(["uci", "-q", "get", path], timeout=6)
    return out.strip() if ok else ""


def _zone_setup():
    desired = [
        ("xiaobu_wg", "zone", {
            "name": ZONE_NAME,
            "device": WG_IFACE,
            "input": "ACCEPT",
            "output": "ACCEPT",
            "forward": "ACCEPT",
            "masq": "1",
            "masq6": "1",
            "mtu_fix": "1",
        }),
        ("xiaobu_wg_wan", "forwarding", {"src": ZONE_NAME, "dest": "wan"}),
        ("xiaobu_wg_lan", "forwarding", {"src": ZONE_NAME, "dest": "lan"}),
    ]
    changed = False
    for sec, typ, vals in desired:
        if _uci_get(f"firewall.{sec}") != typ:
            _run(["uci", "set", f"firewall.{sec}={typ}"], timeout=6)
            changed = True
        for k, v in vals.items():
            if _uci_get(f"firewall.{sec}.{k}") != v:
                _run(["uci", "set", f"firewall.{sec}.{k}={v}"], timeout=6)
                changed = True
    if changed:
        _run(["uci", "commit", "firewall"], timeout=8)
    return changed


def _zone_cleanup():
    changed = False
    for sec in ("xiaobu_wg_wan", "xiaobu_wg_lan", "xiaobu_wg"):
        if _uci_get(f"firewall.{sec}"):
            _run(["uci", "-q", "delete", f"firewall.{sec}"], timeout=6)
            changed = True
    if changed:
        _run(["uci", "commit", "firewall"], timeout=8)
    return changed


def _ensure_forwarding():
    for path, key in (
        ("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward=1"),
        ("/proc/sys/net/ipv6/conf/all/forwarding", "net.ipv6.conf.all.forwarding=1"),
    ):
        try:
            val = Path(path).read_text(encoding="ascii").strip()
            if val != "1":
                _run(["sysctl", "-w", key], timeout=5)
        except Exception:
            pass


def _sync_firewall(cfg):
    s = cfg.get("settings") or {}
    port = int(s.get("port") or DEFAULT_PORT)
    rt = _rt_get()
    changed = False
    old_wg = int(rt.get("fw_wg_port") or 0)
    if old_wg and old_wg != port:
        if _close_fw_rule(old_wg, "udp", FW_PREFIX_WG):
            changed = True
    if _open_fw_rule(port, "udp", FW_PREFIX_WG):
        changed = True
    if _zone_setup():
        changed = True
    if changed:
        _reload_firewall()
    _rt_update(fw_wg_port=port)


def _cleanup_firewall(cfg):
    rt = _rt_get()
    s = cfg.get("settings") or {}
    changed = False
    ports = {int(rt.get("fw_wg_port") or 0), int(s.get("port") or DEFAULT_PORT)}
    for p in ports:
        if p and _close_fw_rule(p, "udp", FW_PREFIX_WG):
            changed = True
    fw_nat = int(rt.get("fw_nat_port") or 0)
    if fw_nat and _close_fw_rule(fw_nat, "udp", FW_PREFIX_NAT):
        changed = True
    if _zone_cleanup():
        changed = True
    if changed:
        _reload_firewall()
    _rt_update(fw_wg_port=0, fw_nat_port=0)


def _reset_natmap_state():
    _rt_update(
        pid=0,
        bind_port=0,
        fw_nat_port=0,
        natmap_status="已停止",
        natmap_started_at=0,
        next_natmap_at=0,
        public_ipv4="",
        public_port=0,
    )


def _apply_interface(cfg):
    """创建/更新 WireGuard 接口、地址、peer 和防火墙(幂等)"""
    s = cfg.get("settings") or {}
    if not s.get("enabled"):
        _teardown_interface(cfg)
        return
    if _ensure_server_keys(cfg):
        _save_cfg(cfg)
        cfg = _load_cfg()
    port = int(s.get("port") or DEFAULT_PORT)
    mtu = int(s.get("mtu") or DEFAULT_MTU)
    existed = _iface_exists()
    if not existed:
        ok, _, err = _run(["ip", "link", "add", WG_IFACE, "type", "wireguard"], timeout=8)
        if not ok:
            raise RuntimeError("创建 WireGuard 接口失败: " + (err or "未知错误"))
    try:
        WG_DIR.mkdir(parents=True, exist_ok=True)
        RUNTIME_WG_CONF.write_text(_build_wg_conf(cfg), encoding="utf-8")
        try:
            os.chmod(RUNTIME_WG_CONF, 0o600)
        except Exception:
            pass
        ok, _, err = _run(["wg", "syncconf", WG_IFACE, str(RUNTIME_WG_CONF)], timeout=12)
        if not ok:
            # 新接口首次可能尚不能 syncconf private-key; 先 wg set 再 syncconf
            tmp_key = WG_DIR / "server.key"
            tmp_key.write_text((cfg.get("server") or {}).get("private_key") or "", encoding="utf-8")
            try:
                os.chmod(tmp_key, 0o600)
            except Exception:
                pass
            ok2, _, err2 = _run(
                ["wg", "set", WG_IFACE, "private-key", str(tmp_key), "listen-port", str(port)],
                timeout=8,
            )
            if not ok2:
                raise RuntimeError("wg syncconf 失败: " + (err or err2 or "未知错误"))
            ok3, _, err3 = _run(["wg", "syncconf", WG_IFACE, str(RUNTIME_WG_CONF)], timeout=12)
            if not ok3:
                raise RuntimeError("wg syncconf 失败: " + (err3 or "未知错误"))
        srv_v4, srv_v6, p4, p6 = _server_addresses(cfg)
        cur_v4 = f"{srv_v4}/{p4}"
        cur_v6 = f"{srv_v6}/{p6}"
        rt = _rt_get()
        if (not existed) or rt.get("iface_v4") != cur_v4 or rt.get("iface_v6") != cur_v6:
            _run(["ip", "-4", "addr", "flush", "dev", WG_IFACE, "scope", "global"], timeout=6)
            _run(["ip", "-6", "addr", "flush", "dev", WG_IFACE, "scope", "global"], timeout=6)
            ok, _, err = _run(["ip", "addr", "add", cur_v4, "dev", WG_IFACE], timeout=6)
            if not ok:
                raise RuntimeError("配置 WireGuard IPv4 地址失败: " + (err or "未知错误"))
            ok, _, err = _run(["ip", "addr", "add", cur_v6, "dev", WG_IFACE], timeout=6)
            if not ok:
                raise RuntimeError("配置 WireGuard IPv6 地址失败: " + (err or "未知错误"))
            _rt_update(iface_v4=cur_v4, iface_v6=cur_v6)
        _run(["ip", "link", "set", "dev", WG_IFACE, "mtu", str(mtu)], timeout=6)
        ok, _, err = _run(["ip", "link", "set", "dev", WG_IFACE, "up"], timeout=6)
        if not ok:
            raise RuntimeError("启动 WireGuard 接口失败: " + (err or "未知错误"))
    except Exception:
        if not existed:
            _run(["ip", "link", "del", WG_IFACE], timeout=6)
        raise
    _ensure_forwarding()
    _sync_firewall(cfg)
    _rt_update(iface_exists=True, iface_port=port, status="运行中", last_error="")


def _teardown_interface(cfg):
    _stop_natmap(close_fw=False, save=False)
    if _iface_exists():
        _run(["ip", "link", "del", WG_IFACE], timeout=8)
    _cleanup_firewall(cfg)
    with _lock:
        _rt["iface_exists"] = False
        _rt["iface_v4"] = ""
        _rt["iface_v6"] = ""
        _rt["iface_port"] = 0
        for r in (_rt.get("peers") or {}).values():
            if isinstance(r, dict):
                r["online"] = False
                r["rx_rate"] = 0
                r["tx_rate"] = 0
    _reset_natmap_state()
    _save_state()


# ==================================================================
# IPv4 UDP 打洞(natmap -u 转发到本机 WireGuard 端口)
# ==================================================================
def _ensure_notify_script():
    WG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        need = True
        if NOTIFY_SCRIPT.exists():
            need = NOTIFY_SCRIPT.read_text(encoding="utf-8") != _NOTIFY_SH
        if need:
            NOTIFY_SCRIPT.write_text(_NOTIFY_SH, encoding="utf-8")
        os.chmod(NOTIFY_SCRIPT, 0o755)
    except Exception as e:
        log.warning(f"写 WireGuard notify 脚本失败: {e}")


def _wan_ipv4():
    try:
        stun_cfg = stun_mod._load_cfg()
        iface = stun_mod._wan_iface(stun_cfg)
        ip = stun_mod._wan_ipv4(iface)
        if ip:
            return ip
    except Exception:
        pass
    try:
        ok, out, _ = _run(["ip", "-4", "route", "get", "223.6.6.6"], timeout=5)
        if ok:
            m = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return ""


def _pick_udp_stun():
    try:
        stun_cfg = stun_mod._load_cfg()
        st = stun_cfg.get("settings") or {}
        cands = [{"host": st.get("stun_host") or "stun.nextcloud.com", "port": int(st.get("stun_port") or 3478)}]
        for x in st.get("stun_fallbacks") or []:
            if isinstance(x, dict) and x.get("host"):
                cands.append({"host": x["host"], "port": int(x.get("port") or 3478)})
        for c in cands:
            ips = stun_mod._resolve_a_dns(c["host"])
            if ips:
                return ips[0], c["port"]
    except Exception as e:
        log.warning(f"解析 UDP STUN 服务器失败: {e}")
    return "", 0


def _allocate_udp_port(cfg):
    used = {int((cfg.get("settings") or {}).get("port") or DEFAULT_PORT)}
    rt = _rt_get()
    for k in ("bind_port", "fw_nat_port"):
        try:
            if int(rt.get(k) or 0):
                used.add(int(rt.get(k)))
        except Exception:
            pass
    try:
        stun_cfg = stun_mod._load_cfg()
        for t in stun_cfg.get("tunnels") or []:
            if t.get("bind_port"):
                used.add(int(t.get("bind_port")))
            if t.get("ipv6_ext_port"):
                used.add(int(t.get("ipv6_ext_port")))
    except Exception:
        pass
    for _ in range(400):
        p = random.randint(40000, 59999)
        if p in used:
            continue
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("0.0.0.0", p))
            return p
        except Exception:
            continue
        finally:
            s.close()
    raise RuntimeError("没有可用的 UDP 打洞绑定端口")


def _start_natmap_unlocked(cfg):
    _ensure_notify_script()
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    s = cfg.get("settings") or {}
    wg_port = int(s.get("port") or DEFAULT_PORT)
    if not s.get("enabled"):
        return False
    wan_ip = _rt_get("wan_ipv4") or _wan_ipv4()
    if not wan_ip:
        _rt_update(natmap_status="等待网络", next_natmap_at=int(time.time()) + 10)
        _save_state()
        return False
    stun_ip, stun_port = _pick_udp_stun()
    if not stun_ip:
        _rt_update(natmap_status="等待 STUN", last_error="无法解析 UDP STUN 服务器", next_natmap_at=int(time.time()) + 20)
        _save_state()
        return False
    try:
        bind_port = _allocate_udp_port(cfg)
    except Exception as e:
        _rt_update(natmap_status="异常", last_error=str(e), next_natmap_at=int(time.time()) + 20)
        _save_state()
        return False
    bin_path = stun_mod._stun_bin()
    if not Path(bin_path).exists():
        _rt_update(natmap_status="异常", last_error=f"natmap 程序不存在: {bin_path}", next_natmap_at=int(time.time()) + 30)
        _save_state()
        return False
    # 关闭上一次的打洞端口规则 + 放行新端口, 合并为一次防火墙 reload
    old_fw = int(_rt_get("fw_nat_port") or 0)
    fw_changed = _open_fw_rule(bind_port, "udp", FW_PREFIX_NAT)
    if old_fw and old_fw != bind_port:
        if _close_fw_rule(old_fw, "udp", FW_PREFIX_NAT):
            fw_changed = True
    if fw_changed:
        _reload_firewall()
    try:
        if NATMAP_LOG.exists() and NATMAP_LOG.stat().st_size > 1024 * 1024:
            NATMAP_LOG.write_bytes(b"")
    except Exception:
        pass
    cmd = [
        bin_path, "-u", "-4", "-i", wan_ip,
        "-s", f"{stun_ip}:{stun_port}",
        "-k", "10", "-c", "3",
        "-b", str(bind_port),
        "-t", "127.0.0.1",
        "-p", str(wg_port),
        "-e", str(NOTIFY_SCRIPT),
    ]
    try:
        out = open(NATMAP_LOG, "ab", buffering=0)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            preexec_fn=stun_mod._drop_socket_gid,
            start_new_session=True,
        )
        out.close()
    except Exception as e:
        cleanup = False
        if _close_fw_rule(bind_port, "udp", FW_PREFIX_NAT):
            cleanup = True
        if old_fw and old_fw != bind_port and _close_fw_rule(old_fw, "udp", FW_PREFIX_NAT):
            cleanup = True
        if cleanup:
            _reload_firewall()
        _rt_update(natmap_status="异常", last_error=f"启动 UDP 打洞失败: {e}", next_natmap_at=int(time.time()) + 20)
        _save_state()
        return False
    now = int(time.time())
    _rt_update(
        pid=proc.pid,
        bind_port=bind_port,
        fw_nat_port=bind_port,
        natmap_status="打孔中",
        natmap_started_at=now,
        next_natmap_at=0,
        public_ipv4="",
        public_port=0,
        last_change=now,
        wan_ipv4=wan_ip,
    )
    _save_state()
    _log(f"[WireGuard] 启动 IPv4 UDP 打洞: 绑定端口={bind_port} 转发=127.0.0.1:{wg_port} STUN={stun_ip}:{stun_port}")
    return True


def _replace_natmap_locked(cfg, clear_next=False):
    """替换当前打洞进程(调用方需持有 _natmap_lock):
    先停旧进程但保留旧防火墙规则记录, 新端口就绪时一次性替换规则并 reload"""
    rt = _rt_get()
    old_fw = int(rt.get("fw_nat_port") or 0)
    _stop_natmap_unlocked(close_fw=False, save=False)
    if clear_next:
        _rt_update(next_natmap_at=0, last_error="")
    ok = _start_natmap_unlocked(cfg)
    if not ok:
        changed = False
        if old_fw and _close_fw_rule(old_fw, "udp", FW_PREFIX_NAT):
            changed = True
        if changed:
            _reload_firewall()
        _rt_update(pid=0, bind_port=0, fw_nat_port=0, public_ipv4="", public_port=0)
        _save_state()
    return ok


def _stop_natmap_unlocked(close_fw=True, save=True):
    rt = _rt_get()
    pid = rt.get("pid")
    if pid and _pid_alive(pid):
        _kill_pid(pid)
    old_port = int(rt.get("bind_port") or 0)
    old_fw = int(rt.get("fw_nat_port") or 0)
    if old_port:
        try:
            (EVENTS_DIR / f"{old_port}.event").unlink()
        except Exception:
            pass
    fw_changed = False
    if close_fw and old_fw:
        if _close_fw_rule(old_fw, "udp", FW_PREFIX_NAT):
            fw_changed = True
    if fw_changed:
        _reload_firewall()
    if save:
        _rt_update(
            pid=0,
            bind_port=0,
            fw_nat_port=0 if close_fw else old_fw,
            natmap_status="已停止",
            natmap_started_at=0,
            next_natmap_at=0,
            public_ipv4="",
            public_port=0,
        )
        _save_state()


def _start_natmap(cfg):
    with _natmap_lock:
        return _start_natmap_unlocked(cfg)


def _stop_natmap(close_fw=True, save=True):
    with _natmap_lock:
        return _stop_natmap_unlocked(close_fw=close_fw, save=save)


def _restart_natmap(cfg):
    with _natmap_lock:
        return _replace_natmap_locked(cfg, clear_next=True)


def _ensure_natmap(cfg):
    with _natmap_lock:
        s = cfg.get("settings") or {}
        if not s.get("enabled"):
            return False
        rt = _rt_get()
        pid = rt.get("pid")
        if pid and _pid_alive(pid):
            return True
        if int(rt.get("next_natmap_at") or 0) > int(time.time()):
            return False
        _rt_update(next_natmap_at=int(time.time()) + 10)
        return _replace_natmap_locked(cfg, clear_next=False)


def _process_natmap_events():
    if not EVENTS_DIR.exists():
        return False
    rt = _rt_get()
    cur_port = int(rt.get("bind_port") or 0)
    changed = False
    for f in list(EVENTS_DIR.glob("*.event")):
        try:
            raw = f.read_text(encoding="utf-8", errors="replace").splitlines()
            try:
                f.unlink()
            except Exception:
                pass
            if not raw:
                continue
            try:
                fport = int(f.stem)
            except Exception:
                continue
            if cur_port and fport != cur_port:
                continue
            pub_ip = raw[0].strip() if len(raw) > 0 else ""
            try:
                pub_port = int(raw[1].strip()) if len(raw) > 1 else 0
            except Exception:
                pub_port = 0
            try:
                ipaddress.IPv4Address(pub_ip)
            except Exception:
                continue
            if not (1 <= pub_port <= 65535):
                continue
            old_ip, old_port = rt.get("public_ipv4") or "", int(rt.get("public_port") or 0)
            if old_ip != pub_ip or old_port != pub_port:
                _rt_update(
                    public_ipv4=pub_ip,
                    public_port=pub_port,
                    last_change=int(time.time()),
                    natmap_status="已映射",
                )
                _log(f"[WireGuard] IPv4 公网映射: {pub_ip}:{pub_port}" + (f" (原 {old_ip}:{old_port})" if old_ip or old_port else ""))
                changed = True
        except Exception as e:
            log.warning(f"处理 WireGuard 打洞事件失败 {f}: {e}")
    return changed


# ==================================================================
# Cloudflare Worker 发现 / KV 发布
# ==================================================================
def _domain_used_by_stun(domain):
    d = _norm_domain(domain)
    if not d:
        return False
    try:
        stun_cfg = stun_mod._load_cfg()
        zone = ((stun_cfg.get("cloudflare") or {}).get("zone_name") or "")
        for t in stun_cfg.get("tunnels") or []:
            td = _norm_domain(t.get("domain"))
            if td == d:
                return True
            v4, v6 = stun_mod._relay_domains(td, zone)
            if d in (v4, v6):
                return True
    except Exception:
        pass
    return False


def _validate_entry_domain(domain, label="配置网址"):
    if not domain:
        return ""
    if not _valid_domain(domain):
        return f"{label}格式无效"
    try:
        stun_cfg = stun_mod._load_cfg()
    except Exception:
        stun_cfg = {}
    zone = ((stun_cfg.get("cloudflare") or {}).get("zone_name") or "").strip().lower().strip(".")
    if zone and domain == zone:
        return f"{label}需为 {zone} 下的子域名（不能直接使用主域名）"
    if zone and not domain.endswith("." + zone):
        return f"{label}需为 {zone} 下的子域名"
    try:
        if zone and stun_mod._reserved_stun_domain(domain, zone):
            return "stun/ipv6 子域保留给直连入口，不能用作 WireGuard 配置网址"
        if stun_mod._stun_domain_in_use(domain):
            return f"{label}已被公网穿透规则使用，请换一个子域名"
        other = stun_mod._other_source_domain_conflict(domain)
        if other:
            return f"{label}已在{other}中使用，请换一个子域名"
        if stun_mod._relay_domain_conflict(domain, stun_cfg):
            return f"{label}与公网穿透规则的中转域名冲突，请换一个子域名"
    except Exception as e:
        log.warning(f"检查 WireGuard 配置域名冲突失败: {e}")
    return ""


def wg_domain_in_use(domain):
    """域名是否已被 WireGuard 双栈/单栈配置网址占用(供 DDNS 互斥检查调用)"""
    d = _norm_domain(domain)
    if not d:
        return False
    cfg = _load_cfg()
    s = cfg.get("settings") or {}
    for key in ("dual_domain", "v6_domain"):
        if _norm_domain(s.get(key) or "") == d:
            return True
    return False


def _discovery_payload(cfg):
    s = cfg.get("settings") or {}
    rt = _rt_get()
    direct, dual, _ch = _refresh_resolved_ipv6(cfg)
    active = bool(s.get("enabled") and rt.get("iface_exists"))
    return {
        "active": active,
        "port": int(s.get("port") or DEFAULT_PORT),
        "ipv6": dual if active else "",
        "ipv6_port": int(s.get("port") or DEFAULT_PORT),
        "ipv4": (rt.get("public_ipv4") or "") if active else "",
        "ipv4_port": int(rt.get("public_port") or 0) if active else 0,
        "updated_at": int(time.time()),
    }


def _publish_discovery(force=False):
    with _kv_publish_lock:
        return _publish_discovery_unlocked(force=force)


def _publish_discovery_unlocked(force=False):
    cfg = _load_cfg()
    rt = _rt_get()
    domain = _norm_domain((cfg.get("settings") or {}).get("dual_domain") or "")
    if not domain:
        return False
    try:
        stun_cfg = stun_mod._load_cfg()
        if not stun_mod._cf_ready(stun_cfg):
            return False
        token, zone_id, acct, ns_id, _go = stun_mod._cf_ctx(stun_cfg)
    except Exception as e:
        log.warning(f"读取 Cloudflare 配置失败: {e}")
        return False
    payload = _discovery_payload(cfg)
    sig = json.dumps({k: v for k, v in payload.items() if k != "updated_at"}, sort_keys=True, ensure_ascii=False)
    if not force and rt.get("published_sig") == sig and not rt.get("kv_error"):
        return True
    _rt_update(kv_last_try=int(time.time()))
    try:
        cf.kv_put(token, acct, ns_id, KV_WG_KEY, payload)
        _rt_update(published_sig=sig, kv_error="", cf_last_sync=int(time.time()))
        _save_state()
        return True
    except Exception as e:
        err = str(e) or "写入 Cloudflare KV 失败"
        if rt.get("kv_error") != err:
            _log(f"WireGuard 写入 Cloudflare KV 失败: {err}")
        _rt_update(kv_error=err)
        _save_state()
        return False


def _ensure_dual_entry_dns(token, zone_id, domain):
    """双栈域名清理托管 AAAA(避免客户端绕过 Worker 直连家宽), 再强制覆盖为橙云入口 A 记录"""
    try:
        recs = cf.list_dns_records(token, zone_id, name=domain)
        if any(cf._is_managed_record(r) and r.get("type") == "AAAA" for r in recs):
            cf.delete_managed_record(token, zone_id, domain, "AAAA")
    except Exception as e:
        log.warning(f"清理双栈域名旧 AAAA 失败 {domain}: {e}")
    return cf.ensure_entry_dns(token, zone_id, domain, overwrite=True)


def _ensure_v6_dns_record(token, zone_id, domain, ipv6):
    """IPv6 单栈域名: 强制覆盖为灰云 AAAA 指向直连 IPv6, 便于原版 WireGuard 直接扫码使用"""
    if not ipv6:
        raise RuntimeError("未解析到 IPv6 直连绑定地址")
    # 清理同域名 Worker 路由, 确保只走灰云 AAAA 直连
    try:
        cf.delete_worker_route(token, zone_id, domain)
    except Exception as e:
        log.warning(f"清理单栈域名旧入口记录失败 {domain}: {e}")
    return cf.ensure_ipv6_record(token, zone_id, ipv6, domain, overwrite=True)


def _sync_discovery_worker(old_domains=None, force_deploy=True):
    """确保双栈 Worker/DNS 与单栈 AAAA 记录就绪, 清理旧域名并发布当前端点"""
    global _cf_sync_lock
    cfg = _load_cfg()
    s = cfg.get("settings") or {}
    dual_domain = _norm_domain(s.get("dual_domain") or "")
    v6_domain = _norm_domain(s.get("v6_domain") or "")
    if not dual_domain and not v6_domain:
        return False
    with _cf_sync_lock:
        rt = _rt_get()
        _rt_update(cf_last_try=int(time.time()))
        try:
            stun_cfg = stun_mod._load_cfg()
            if not stun_mod._cf_ready(stun_cfg):
                raise RuntimeError("Cloudflare 未配置（请先在 IPV4公网穿透 完成接入）")
            token, zone_id, acct, ns_id, _go = stun_mod._cf_ctx(stun_cfg)
            direct, _dual, _ch = _refresh_resolved_ipv6(cfg)
            wjs = cf._worker_js()
            whash = hashlib.sha256(wjs.encode("utf-8")).hexdigest()
            ready_dual = (not dual_domain) or (
                rt.get("cf_entry_ready")
                and rt.get("cf_entry_domain") == dual_domain
                and rt.get("worker_hash") == whash
            )
            ready_v6 = (not v6_domain) or (
                rt.get("v6_dns_domain") == v6_domain
                and rt.get("v6_dns_ip") == direct
            )
            if (
                not force_deploy
                and ready_dual
                and ready_v6
                and not rt.get("cf_sync_error")
            ):
                if dual_domain:
                    _publish_discovery(force=False)
                return True
            if dual_domain:
                if force_deploy or rt.get("worker_hash") != whash:
                    cf.deploy_worker(token, acct, ns_id)
                    _rt_update(worker_hash=whash)
                _ensure_dual_entry_dns(token, zone_id, dual_domain)
                cf.ensure_worker_route(token, zone_id, dual_domain)
                _rt_update(cf_entry_ready=True, cf_entry_domain=dual_domain)
            else:
                _rt_update(cf_entry_ready=False, cf_entry_domain="")
            if v6_domain:
                _ensure_v6_dns_record(token, zone_id, v6_domain, direct)
                _rt_update(v6_dns_domain=v6_domain, v6_dns_ip=direct)
            else:
                _rt_update(v6_dns_domain="", v6_dns_ip="")
            for old in (old_domains or []):
                od = _norm_domain(old)
                if od and od not in (dual_domain, v6_domain) and not _domain_used_by_stun(od):
                    try:
                        cf.delete_worker_route(token, zone_id, od)
                        cf.delete_entry_dns(token, zone_id, od)
                        _log(f"[WireGuard] 已清理旧域名: {od}")
                    except Exception as e:
                        log.warning(f"清理旧 WireGuard 域名失败 {od}: {e}")
            _rt_update(cf_sync_error="", cf_last_sync=int(time.time()))
            _save_state()
            labels = []
            if dual_domain:
                labels.append(f"双栈入口 https://{dual_domain}/resolve")
            if v6_domain:
                labels.append(f"单栈入口 {v6_domain} -> {direct}")
            _log("[WireGuard] Cloudflare 配置已就绪: " + "，".join(labels))
            if dual_domain:
                _publish_discovery(force=True)
            return True
        except Exception as e:
            err = str(e) or "Cloudflare 同步失败"
            _rt_update(cf_sync_error=err)
            _save_state()
            _log(f"[WireGuard] Cloudflare 同步失败: {err}")
            return False


def _cleanup_old_domains(old_domains):
    cfg = _load_cfg()
    s = cfg.get("settings") or {}
    cur = {
        _norm_domain(s.get("dual_domain") or ""),
        _norm_domain(s.get("v6_domain") or ""),
    }
    olds = []
    for x in (old_domains or []):
        od = _norm_domain(x)
        if od and od not in cur and od not in olds and not _domain_used_by_stun(od):
            olds.append(od)
    if not olds:
        return
    try:
        stun_cfg = stun_mod._load_cfg()
        if not stun_mod._cf_ready(stun_cfg):
            return
        token, zone_id, acct, ns_id, _go = stun_mod._cf_ctx(stun_cfg)
        with _cf_sync_lock:
            for od in olds:
                try:
                    cf.delete_worker_route(token, zone_id, od)
                    cf.delete_entry_dns(token, zone_id, od)
                    _log(f"[WireGuard] 已清理旧域名: {od}")
                except Exception as e:
                    log.warning(f"清理旧 WireGuard 域名失败 {od}: {e}")
    except Exception as e:
        log.warning(f"清理旧 WireGuard 域名异常: {e}")


# ==================================================================
# 流量监控
# ==================================================================
def _endpoint_family(endpoint):
    """由 wg dump 的 endpoint 判断客户端当前连接使用的地址族: 'v4'/'v6'/''"""
    ep = (endpoint or "").strip()
    if not ep or ep == "(none)":
        return ""
    if ep.startswith("["):
        return "v6"
    host = ep.rsplit(":", 1)[0] if ":" in ep else ep
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        return "v6" if ip.version == 6 else "v4"
    except Exception:
        if ":" in host:
            return "v6"
        return "v4" if "." in host else ""


def _wg_dump_peers():
    ok, out, _err = _run(["wg", "show", WG_IFACE, "dump"], timeout=6)
    if not ok:
        return None
    lines = [x for x in out.splitlines() if x.strip()]
    peers = {}
    for line in lines[1:]:
        cols = line.split("\t")
        if len(cols) < 8:
            cols = line.split()
        if len(cols) < 8:
            continue
        pub = cols[0].strip()
        try:
            hs = int(cols[4] or 0)
            rx = int(cols[5] or 0)
            tx = int(cols[6] or 0)
        except Exception:
            continue
        peers[pub] = {
            "handshake": hs,
            "rx": rx,
            "tx": tx,
            "conn_family": _endpoint_family(cols[2] if len(cols) > 2 else ""),
        }
    return peers


def _peer_online(r, now=None):
    """在线判定: 最近握手或最近实际收到客户端数据(含 keepalive)在窗口内."""
    r = r or {}
    now = float(now or time.time())
    hs = int(r.get("last_handshake") or 0)
    if hs > 0 and (now - hs) < PEER_ONLINE_WINDOW:
        return True
    last_rx = float(r.get("last_rx_ts") or 0)
    if last_rx > 0 and (now - last_rx) < PEER_ONLINE_WINDOW:
        return True
    return False


def _update_traffic(cfg, now=None):
    """采样 WireGuard peer 流量; 仅更新状态, 不写日志"""
    now = float(now or time.time())
    peers = _wg_dump_peers()
    rt = _rt_get()
    with _lock:
        st_peers = rt.setdefault("peers", {})
        if not isinstance(st_peers, dict):
            st_peers = {}
            rt["peers"] = st_peers
        for p in cfg.get("peers") or []:
            pid = p.get("id")
            if not pid:
                continue
            r = st_peers.get(pid)
            if not isinstance(r, dict):
                r = {}
                st_peers[pid] = r
            d = (peers or {}).get(p.get("public_key"))
            if not p.get("enabled", True) or not d:
                r["online"] = False
                r["rx_rate"] = 0
                r["tx_rate"] = 0
                r["conn_family"] = ""
                r["last_rx_ts"] = 0
                r["sample_ts"] = now
                continue
            raw_rx, raw_tx, hs = int(d.get("rx") or 0), int(d.get("tx") or 0), int(d.get("handshake") or 0)
            prev_rx = r.get("prev_rx")
            prev_tx = r.get("prev_tx")
            last_ts = float(r.get("sample_ts") or 0)
            if prev_rx is not None and raw_rx > prev_rx:
                r["last_rx_ts"] = now
            if prev_rx is None:
                r["rx_total"] = int(r.get("rx_total") or 0) + raw_rx
                r["tx_total"] = int(r.get("tx_total") or 0) + raw_tx
            else:
                if raw_rx >= prev_rx:
                    r["rx_total"] = int(r.get("rx_total") or 0) + (raw_rx - prev_rx)
                else:
                    r["rx_total"] = int(r.get("rx_total") or 0) + raw_rx
                if raw_tx >= prev_tx:
                    r["tx_total"] = int(r.get("tx_total") or 0) + (raw_tx - prev_tx)
                else:
                    r["tx_total"] = int(r.get("tx_total") or 0) + raw_tx
            dt = now - last_ts if last_ts > 0 else 0
            if dt > 0 and prev_rx is not None and raw_rx >= prev_rx:
                r["rx_rate"] = max(0, int((raw_rx - prev_rx) / dt))
            else:
                r["rx_rate"] = 0
            if dt > 0 and prev_tx is not None and raw_tx >= prev_tx:
                r["tx_rate"] = max(0, int((raw_tx - prev_tx) / dt))
            else:
                r["tx_rate"] = 0
            r["prev_rx"] = raw_rx
            r["prev_tx"] = raw_tx
            r["rx"] = raw_rx
            r["tx"] = raw_tx
            r["last_handshake"] = hs
            online_now = _peer_online(r, now)
            if not online_now:
                r["rx_rate"] = 0
                r["tx_rate"] = 0
            fam = d.get("conn_family") or _endpoint_family(d.get("endpoint") or "")
            r["online"] = online_now
            r["conn_family"] = fam if online_now else ""
            r["sample_ts"] = now
            r["updated_at"] = int(now)
        # 清理已删除的 peer 运行态
        valid = {p.get("id") for p in (cfg.get("peers") or [])}
        for k in list(st_peers.keys()):
            if k not in valid:
                st_peers.pop(k, None)


def _prune_events():
    try:
        now = time.time()
        for f in EVENTS_DIR.glob("*.event"):
            if now - f.stat().st_mtime > 600:
                f.unlink()
    except Exception:
        pass


# ==================================================================
# 后台监控
# ==================================================================
def _monitor_tick():
    global _last_traffic_save
    if _manual_refresh_active:
        return
    _ensure_dirs()
    cfg = _load_cfg()
    rt = _rt_get()
    s = cfg.get("settings") or {}
    now = time.time()
    enabled = bool(s.get("enabled"))
    if enabled:
        # 1. 接口守护 / 自动恢复
        if not rt.get("iface_exists") or not _iface_exists():
            try:
                _apply_interface(cfg)
                _log("[WireGuard] 接口已启动/恢复")
            except Exception as e:
                err = str(e) or "启动 WireGuard 接口失败"
                if rt.get("last_error") != err:
                    _log(f"[WireGuard] 启动接口失败: {err}")
                _rt_update(status="异常", last_error=err, iface_exists=False)
                _save_state()
        # 2. IPv4 UDP 打洞守护 + 事件处理
        try:
            _ensure_natmap(cfg)
        except Exception as e:
            log.warning(f"WireGuard 打洞守护异常: {e}")
        if _process_natmap_events():
            _save_state()
            try:
                _publish_discovery(force=True)
            except Exception as e:
                log.warning(f"WireGuard 发布发现信息失败: {e}")
        # 3. 流量/握手采样(每 1 秒; 状态文件每 5 秒落盘一次, 降低闪存写入)
        last_traffic = float(rt.get("last_traffic_sample") or 0)
        if now - last_traffic >= 1:
            try:
                _update_traffic(cfg, now)
                _rt_update(last_traffic_sample=now)
                if now - _last_traffic_save >= 5:
                    _save_state()
                    _last_traffic_save = now
            except Exception as e:
                log.warning(f"WireGuard 流量采样异常: {e}")
        # 4. IPv6 绑定地址随前缀变化自动跟随(每 30 秒)
        last_v6 = float(rt.get("last_ipv6_check") or 0)
        if now - last_v6 >= 30:
            direct, dual, changed = _refresh_resolved_ipv6(cfg, save=False)
            _rt_update(last_ipv6_check=now)
            if changed:
                _save_state()
                _log(f"[WireGuard] IPv6 绑定地址更新: 直连={direct or '-'} 双栈={dual or '-'}")
                d_dual = _norm_domain(s.get("dual_domain") or "")
                d_v6 = _norm_domain(s.get("v6_domain") or "")
                if s.get("enabled") and (d_dual or d_v6):
                    threading.Thread(
                        target=_sync_discovery_worker,
                        args=(None, False),
                        daemon=True,
                        name="wg-cf-sync",
                    ).start()
                try:
                    _publish_discovery(force=True)
                except Exception as e:
                    log.warning(f"WireGuard 发布 IPv6 变更失败: {e}")
        # 5. Cloudflare 双栈/单栈入口与发布失败时后台重试
        dual_domain = _norm_domain(s.get("dual_domain") or "")
        v6_domain = _norm_domain(s.get("v6_domain") or "")
        direct_res = _resolve_bound_ipv6(s.get("direct_ipv6") or "", s.get("direct_ipv6_item") or "")
        if s.get("enabled") and (dual_domain or v6_domain):
            need_sync = bool(rt.get("cf_sync_error"))
            if dual_domain:
                need_sync = need_sync or (not rt.get("cf_entry_ready")) or rt.get("cf_entry_domain") != dual_domain
            if v6_domain:
                need_sync = need_sync or rt.get("v6_dns_domain") != v6_domain or rt.get("v6_dns_ip") != direct_res
            if need_sync:
                last_try = float(rt.get("cf_last_try") or 0)
                if now - last_try >= 30:
                    threading.Thread(
                        target=_sync_discovery_worker,
                        args=(None, False),
                        daemon=True,
                        name="wg-cf-sync",
                    ).start()
            elif dual_domain and (
                rt.get("published_sig") != json.dumps(
                    {k: v for k, v in _discovery_payload(cfg).items() if k != "updated_at"},
                    sort_keys=True, ensure_ascii=False)
                or rt.get("kv_error")
            ):
                last_kv = float(rt.get("kv_last_try") or 0)
                if now - last_kv >= 10:
                    try:
                        _publish_discovery(force=False)
                    except Exception as e:
                        log.warning(f"WireGuard 发布发现信息失败: {e}")
        _prune_events()
    else:
        if rt.get("iface_exists") or rt.get("pid"):
            try:
                _teardown_interface(cfg)
                _rt_update(status="已停止", last_error="", natmap_status="已停止")
                _save_state()
            except Exception as e:
                log.warning(f"WireGuard 停用清理异常: {e}")
        elif rt.get("status") != "未启用" and rt.get("status") != "已停止":
            _rt_update(status="未启用", last_error="")
            _save_state()


def _monitor_loop():
    while True:
        try:
            _monitor_tick()
        except Exception as e:
            log.warning(f"WireGuard 监控循环异常: {e}")
        time.sleep(1)


def start_monitor():
    global _monitor_started, _monitor_thread
    if _monitor_started:
        return
    _ensure_dirs()
    _monitor_started = True
    _monitor_thread = threading.Thread(target=_monitor_loop, name="xiaobu-wg-monitor", daemon=True)
    _monitor_thread.start()
    _log("WireGuard 后台监控已启动")


# ==================================================================
# 状态输出
# ==================================================================
def _safe_settings(cfg):
    s = cfg.get("settings") or {}
    return {
        "enabled": bool(s.get("enabled")),
        "dual_domain": s.get("dual_domain") or "",
        "v6_domain": s.get("v6_domain") or "",
        "direct_ipv6": s.get("direct_ipv6") or "",
        "dual_ipv6": s.get("dual_ipv6") or "",
        "direct_ipv6_item": s.get("direct_ipv6_item") or "",
        "dual_ipv6_item": s.get("dual_ipv6_item") or "",
        "port": int(s.get("port") or DEFAULT_PORT),
        "mtu": int(s.get("mtu") or DEFAULT_MTU),
        "ipv4_cidr": s.get("ipv4_cidr") or DEFAULT_IPV4_CIDR,
        "ipv6_cidr": s.get("ipv6_cidr") or DEFAULT_IPV6_CIDR,
        "dns": s.get("dns") or "",
        "allowed_ips": s.get("allowed_ips") or DEFAULT_ALLOWED_IPS,
        "keepalive": int(s.get("keepalive") or 0),
        "preshared_key_enabled": bool(s.get("preshared_key_enabled", True)),
    }


def _public_peer(cfg, p, now=None):
    now = float(now or time.time())
    rt = _rt_get()
    r = (rt.get("peers") or {}).get(p.get("id")) or {}
    hs = int(r.get("last_handshake") or 0)
    online = bool(p.get("enabled", True)) and _peer_online(r, now)
    return {
        "id": p.get("id"),
        "name": p.get("name") or "",
        "note": p.get("note") or "",
        "enabled": bool(p.get("enabled", True)),
        "address_v4": p.get("address_v4") or "",
        "address_v6": p.get("address_v6") or "",
        "created_at": p.get("created_at") or 0,
        "rx": int(r.get("rx") or 0),
        "tx": int(r.get("tx") or 0),
        "rx_total": int(r.get("rx_total") or 0),
        "tx_total": int(r.get("tx_total") or 0),
        "rx_rate": int(r.get("rx_rate") or 0) if online else 0,
        "tx_rate": int(r.get("tx_rate") or 0) if online else 0,
        "last_handshake": hs,
        "online": online,
        "conn_family": (r.get("conn_family") or "") if online else "",
    }


def _client_downloads():
    out = {}
    for kind, fname in CLIENT_FILES.items():
        p = CLIENT_DIR / fname
        try:
            st = p.stat()
            out[kind] = {
                "available": True,
                "url": f"/static/wg/{fname}",
                "name": fname,
                "size": int(st.st_size),
                "mtime": int(st.st_mtime),
            }
        except Exception:
            out[kind] = {
                "available": False,
                "url": f"/static/wg/{fname}",
                "name": fname,
                "size": 0,
                "mtime": 0,
            }
    return out


def _status_data():
    _ensure_dirs()
    cfg = _load_cfg()
    rt = _rt_get()
    now = time.time()
    s = cfg.get("settings") or {}
    direct, dual, _ch = _refresh_resolved_ipv6(cfg)
    srv_v4, srv_v6, p4, p6 = ("", "", 0, 0)
    try:
        srv_v4, srv_v6, p4, p6 = _server_addresses(cfg)
    except Exception:
        pass
    worker_name = cf.WORKER_NAME
    try:
        stun_cfg = stun_mod._load_cfg()
        cf_configured = bool(stun_mod._cf_ready(stun_cfg))
        cf_cfg = stun_cfg.get("cloudflare") or {}
        zone_name = cf_cfg.get("zone_name") or ""
        worker_name = cf_cfg.get("worker_name") or cf.WORKER_NAME
    except Exception:
        cf_configured = False
        zone_name = ""
    peers = [_public_peer(cfg, p, now) for p in (cfg.get("peers") or [])]
    runtime = {
        "status": rt.get("status") or ("运行中" if s.get("enabled") else "未启用"),
        "last_error": rt.get("last_error") or "",
        "iface_exists": bool(rt.get("iface_exists")),
        "wan_ipv4": rt.get("wan_ipv4") or "",
        "public_ipv4": rt.get("public_ipv4") or "",
        "public_port": int(rt.get("public_port") or 0),
        "bind_port": int(rt.get("bind_port") or 0),
        "natmap_status": rt.get("natmap_status") or "已停止",
        "natmap_started_at": int(rt.get("natmap_started_at") or 0),
        "last_change": int(rt.get("last_change") or 0),
        "resolved_direct_ipv6": direct,
        "resolved_dual_ipv6": dual,
        "cf_entry_ready": bool(rt.get("cf_entry_ready")),
        "cf_entry_domain": rt.get("cf_entry_domain") or "",
        "v6_dns_domain": rt.get("v6_dns_domain") or "",
        "v6_dns_ip": rt.get("v6_dns_ip") or "",
        "v6_dns_ready": bool(s.get("v6_domain") and rt.get("v6_dns_domain") == _norm_domain(s.get("v6_domain") or "") and rt.get("v6_dns_ip") == direct),
        "cf_sync_error": "；".join([x for x in (rt.get("cf_sync_error"), rt.get("kv_error")) if x]),
        "cf_error": rt.get("cf_sync_error") or "",
        "kv_error": rt.get("kv_error") or "",
        "kv_ready": bool(rt.get("published_sig") and not rt.get("kv_error")),
        "cf_last_sync": int(rt.get("cf_last_sync") or 0),
        "last_traffic_sample": float(rt.get("last_traffic_sample") or 0),
    }
    return {
        "settings": _safe_settings(cfg),
        "server": {
            "public_key": (cfg.get("server") or {}).get("public_key") or "",
            "address_v4": srv_v4,
            "address_v6": srv_v6,
            "ipv4_prefix": p4,
            "ipv6_prefix": p6,
            "iface": WG_IFACE,
        },
        "runtime": runtime,
        "peers": peers,
        "ipv6_candidates": _local_global_ipv6(),
        "client_downloads": _client_downloads(),
        "cloudflare_configured": cf_configured,
        "zone_name": zone_name,
        "worker_name": worker_name,
    }


# ==================================================================
# HTTP API
# ==================================================================
class SettingsIn(BaseModel):
    enabled: bool = False
    dual_domain: str = ""
    v6_domain: str = ""
    entry_domain: str = ""  # 兼容旧配置/旧客户端: 作为双栈配置网址别名
    direct_ipv6: str = ""
    dual_ipv6: str = ""
    direct_ipv6_item: str = ""
    dual_ipv6_item: str = ""
    port: int = DEFAULT_PORT
    mtu: int = DEFAULT_MTU
    ipv4_cidr: str = DEFAULT_IPV4_CIDR
    ipv6_cidr: str = DEFAULT_IPV6_CIDR
    dns: str = ""
    allowed_ips: str = DEFAULT_ALLOWED_IPS
    keepalive: int = DEFAULT_KEEPALIVE
    preshared_key_enabled: bool = True


class PeerIn(BaseModel):
    name: str = ""
    note: str = ""
    enabled: bool = True
    mode: str = ""  # 兼容旧客户端: 已忽略, 客户端配置统一生成一份


class PeerUpdateIn(BaseModel):
    name: str = None
    note: str = None
    enabled: bool = None


@router.get("/status")
def wg_status():
    try:
        return {"success": True, "data": _status_data()}
    except Exception as e:
        return {"success": False, "message": str(e)}


@router.post("/settings")
def wg_save_settings(body: SettingsIn):
    _ensure_dirs()
    cfg = _load_cfg()
    s = cfg["settings"]
    try:
        port = int(body.port)
        if not (1 <= port <= 65535):
            raise ValueError("端口需为 1-65535")
        mtu = int(body.mtu)
        if not (576 <= mtu <= 9000):
            raise ValueError("MTU 建议在 576-9000 之间")
        keepalive = int(body.keepalive)
        if not (0 <= keepalive <= 65535):
            raise ValueError("保活间隔需为 0-65535 秒")
        try:
            net4 = ipaddress.ip_network((body.ipv4_cidr or "").strip(), strict=False)
            if net4.version != 4 or net4.prefixlen > 30:
                raise ValueError
        except Exception:
            raise ValueError("IPv4 CIDR 格式无效或掩码大于 /30")
        try:
            net6 = ipaddress.ip_network((body.ipv6_cidr or "").strip(), strict=False)
            if net6.version != 6 or net6.prefixlen > 126:
                raise ValueError
        except Exception:
            raise ValueError("IPv6 CIDR 格式无效或掩码大于 /126")
        direct_v6 = _valid_ipv6_global(body.direct_ipv6, "IPv6 直连绑定地址")
        dual_v6 = _valid_ipv6_global(body.dual_ipv6, "双栈绑定 IPv6 地址")
        direct_item = (body.direct_ipv6_item or "").strip()
        dual_item = (body.dual_ipv6_item or "").strip()
        if direct_item:
            cur = _multiipv6_ipv6_by_id(direct_item)
            if cur:
                direct_v6 = _valid_ipv6_global(cur, "IPv6 直连绑定地址")
            else:
                direct_item = ""
        if not direct_item and direct_v6:
            direct_item = _find_multiipv6_item_for_ip(direct_v6)
        if dual_item:
            cur = _multiipv6_ipv6_by_id(dual_item)
            if cur:
                dual_v6 = _valid_ipv6_global(cur, "双栈绑定 IPv6 地址")
            else:
                dual_item = ""
        if not dual_item and dual_v6:
            dual_item = _find_multiipv6_item_for_ip(dual_v6)
        dns = _parse_csv_list(body.dns, "dns")
        allowed = _parse_csv_list(body.allowed_ips, "allowed")
        dual_domain = _norm_domain(body.dual_domain or body.entry_domain)
        v6_domain = _norm_domain(body.v6_domain)
        if dual_domain:
            emsg = _validate_entry_domain(dual_domain, "双栈配置网址")
            if emsg:
                raise ValueError(emsg)
        if v6_domain:
            emsg = _validate_entry_domain(v6_domain, "IPv6 单栈配置网址")
            if emsg:
                raise ValueError(emsg)
        if dual_domain and v6_domain and dual_domain == v6_domain:
            raise ValueError("双栈配置网址和 IPv6 单栈配置网址不能相同")
    except ValueError as e:
        return {"success": False, "message": str(e)}
    enabled = bool(body.enabled)
    try:
        stun_cfg = stun_mod._load_cfg()
        cf_ready = bool(stun_mod._cf_ready(stun_cfg))
    except Exception:
        cf_ready = False
    if enabled:
        if not dual_domain:
            return {"success": False, "message": "启用 WireGuard 前请填写双栈配置网址"}
        if not v6_domain:
            return {"success": False, "message": "启用 WireGuard 前请填写 IPv6 单栈配置网址"}
        if not direct_v6 or not dual_v6:
            return {"success": False, "message": "启用 WireGuard 前请选择 IPv6 直连绑定地址和双栈绑定 IPv6 地址"}
        if not cf_ready:
            return {"success": False, "message": "请先在 IPV4公网穿透 完成 Cloudflare 接入配置"}
    old_dual = _norm_domain(s.get("dual_domain") or s.get("entry_domain") or "")
    old_v6 = _norm_domain(s.get("v6_domain") or "")
    old_domains = [d for d in (old_dual, old_v6) if d and d not in (dual_domain, v6_domain)]
    old_cidr = ((s.get("ipv4_cidr") or ""), (s.get("ipv6_cidr") or ""))
    old_port = int(s.get("port") or DEFAULT_PORT)
    old_auto_dns = _tunnel_server_ipv4(s.get("ipv4_cidr") or DEFAULT_IPV4_CIDR)
    new_auto_dns = _tunnel_server_ipv4(str(net4))
    cidr_changed = old_cidr != (str(net4), str(net6))
    # 留空默认用新隧道 .1; 修改 CIDR 时, 原本跟随默认 .1 的 DNS 自动跟着变
    if not dns:
        dns = new_auto_dns
    elif cidr_changed and dns == old_auto_dns:
        dns = new_auto_dns
    psk_enabled = bool(body.preshared_key_enabled)
    try:
        keys_changed = _ensure_server_keys(cfg)
        # 预共享密钥开关: 开启时补齐缺失 PSK, 关闭时清空所有 peer 的 PSK
        for p in cfg.get("peers") or []:
            if psk_enabled:
                if not p.get("preshared_key"):
                    p["preshared_key"] = _wg_genpsk()
            elif p.get("preshared_key"):
                p["preshared_key"] = ""
    except Exception as e:
        return {"success": False, "message": str(e)}
    s.update({
        "enabled": enabled,
        "dual_domain": dual_domain,
        "v6_domain": v6_domain,
        "direct_ipv6": direct_v6,
        "dual_ipv6": dual_v6,
        "direct_ipv6_item": direct_item,
        "dual_ipv6_item": dual_item,
        "port": port,
        "mtu": mtu,
        "ipv4_cidr": str(net4),
        "ipv6_cidr": str(net6),
        "dns": dns,
        "allowed_ips": allowed,
        "keepalive": keepalive,
        "preshared_key_enabled": psk_enabled,
    })
    if old_cidr != (str(net4), str(net6)):
        try:
            _reassign_peer_addresses(cfg)
        except Exception as e:
            return {"success": False, "message": str(e)}
    _save_cfg(cfg)
    cfg = _load_cfg()
    # 标记同步尝试时间, 避免本地应用阻塞期间后台监控重复启动 Cloudflare 同步线程
    _rt_update(cf_last_try=int(time.time()))
    err = ""
    try:
        if enabled:
            _apply_interface(cfg)
            if old_port != port or not (_rt_get("pid") and _pid_alive(_rt_get("pid"))):
                _restart_natmap(cfg)
            else:
                _ensure_natmap(cfg)
            _rt_update(status="运行中", last_error="")
            _refresh_resolved_ipv6(cfg, save=False)
        else:
            _teardown_interface(cfg)
            _rt_update(status="已停止", last_error="", natmap_status="已停止")
            _refresh_resolved_ipv6(cfg, save=False)
    except Exception as e:
        err = str(e) or "应用失败"
        _rt_update(status="异常", last_error=err)
        _log(f"[WireGuard] 保存设置应用失败: {err}")
    _save_state()
    if enabled:
        threading.Thread(
            target=_sync_discovery_worker,
            args=(old_domains, True),
            daemon=True,
            name="wg-cf-sync",
        ).start()
    else:
        if old_domains:
            threading.Thread(target=_cleanup_old_domains, args=(old_domains,), daemon=True, name="wg-cf-clean").start()
        threading.Thread(
            target=_publish_discovery,
            args=(True,),
            daemon=True,
            name="wg-kv-publish",
        ).start()
    if err:
        return {"success": False, "message": f"已保存，但应用失败: {err}"}
    if enabled:
        _log(f"[WireGuard] 保存设置: 端口={port} 双栈网址={dual_domain} 单栈网址={v6_domain} 直连IPv6={direct_v6} 双栈IPv6={dual_v6}")
        return {"success": True, "message": "已保存，正在后台同步 WireGuard 与 Cloudflare（约几秒生效）"}
    _log("[WireGuard] 已停用并停止接口/打洞")
    return {"success": True, "message": "已保存，WireGuard 已停用"}


@router.post("/sync")
def wg_sync():
    _ensure_dirs()
    cfg = _load_cfg()
    s = cfg.get("settings") or {}
    dual_domain = _norm_domain(s.get("dual_domain") or "")
    v6_domain = _norm_domain(s.get("v6_domain") or "")
    try:
        if s.get("enabled"):
            _apply_interface(cfg)
            _restart_natmap(cfg)
            _rt_update(status="运行中", last_error="")
        else:
            _teardown_interface(cfg)
            _rt_update(status="已停止", last_error="")
    except Exception as e:
        _rt_update(status="异常", last_error=str(e))
        _save_state()
        return {"success": False, "message": str(e)}
    _save_state()
    if (dual_domain or v6_domain) and s.get("enabled"):
        threading.Thread(target=_sync_discovery_worker, args=(None, True), daemon=True, name="wg-cf-sync").start()
    else:
        threading.Thread(target=_publish_discovery, args=(True,), daemon=True, name="wg-kv-publish").start()
    return {"success": True, "message": "已触发重新同步"}


@router.post("/refresh")
def wg_refresh():
    global _manual_refresh_active
    _manual_refresh_active = True
    try:
        return _wg_refresh_impl()
    finally:
        _manual_refresh_active = False


def _wg_refresh_impl():
    """刷新状态按钮: 重新读取最新参数, 单栈 IPv6 DDNS 绑定, 双栈重新打洞并推送 Cloudflare"""
    _ensure_dirs()
    cfg = _load_cfg()
    s = cfg.get("settings") or {}
    if not s.get("enabled"):
        _refresh_resolved_ipv6(cfg, save=False)
        _save_state()
        return {"success": False, "message": "WireGuard 未启用"}
    errors = []
    cf_errors = []
    direct, _dual, _ch = _refresh_resolved_ipv6(cfg, save=False)
    # 1. 重新应用接口/防火墙(保持配置最新)
    try:
        _apply_interface(cfg)
        _rt_update(status="运行中", last_error="")
    except Exception as e:
        err = str(e) or "应用接口失败"
        errors.append(err)
        _rt_update(status="异常", last_error=err)
    # 2. 单栈 IPv6 DDNS 绑定 + 双栈入口刷新
    token = zone_id = acct = ns_id = None
    v6_domain = _norm_domain(s.get("v6_domain") or "")
    dual_domain = _norm_domain(s.get("dual_domain") or "")
    try:
        stun_cfg = stun_mod._load_cfg()
        if not stun_mod._cf_ready(stun_cfg):
            raise RuntimeError("Cloudflare 未配置（请先在 IPV4公网穿透 完成接入）")
        token, zone_id, acct, ns_id, _go = stun_mod._cf_ctx(stun_cfg)
        if v6_domain:
            if not direct:
                cf_errors.append("未解析到 IPv6 直连绑定地址")
            else:
                try:
                    _ensure_v6_dns_record(token, zone_id, v6_domain, direct)
                    _rt_update(v6_dns_domain=v6_domain, v6_dns_ip=direct)
                    _log(f"[WireGuard] 刷新单栈 IPv6 DDNS: {v6_domain} -> {direct}")
                except Exception as e:
                    cf_errors.append(f"单栈 IPv6 DDNS 绑定失败: {e}")
        else:
            _rt_update(v6_dns_domain="", v6_dns_ip="")
        if dual_domain:
            try:
                wjs = cf._worker_js()
                whash = hashlib.sha256(wjs.encode("utf-8")).hexdigest()
                rt_cf = _rt_get()
                dual_ready = bool(
                    rt_cf.get("cf_entry_ready")
                    and rt_cf.get("cf_entry_domain") == dual_domain
                    and rt_cf.get("worker_hash") == whash
                )
                if not dual_ready:
                    if rt_cf.get("worker_hash") != whash:
                        cf.deploy_worker(token, acct, ns_id)
                        _rt_update(worker_hash=whash)
                    _ensure_dual_entry_dns(token, zone_id, dual_domain)
                    cf.ensure_worker_route(token, zone_id, dual_domain)
                    _rt_update(cf_entry_ready=True, cf_entry_domain=dual_domain)
            except Exception as e:
                cf_errors.append(f"双栈 Cloudflare 入口刷新失败: {e}")
    except Exception as e:
        cf_errors.append(str(e) or "Cloudflare 刷新失败")
    # 3. 双栈 IPv4 重新打洞并等待新映射
    restart_ok = False
    try:
        restart_ok = bool(_restart_natmap(cfg))
        if not restart_ok:
            errors.append("IPv4 打洞启动失败")
    except Exception as e:
        errors.append(f"IPv4 打洞重启失败: {e}")
    got_map = False
    if restart_ok:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                if _process_natmap_events():
                    _save_state()
            except Exception:
                pass
            rt = _rt_get()
            if rt.get("public_ipv4") and int(rt.get("public_port") or 0) > 0 and rt.get("natmap_status") == "已映射":
                got_map = True
                break
            time.sleep(0.5)
        if not got_map:
            errors.append("IPv4 打洞暂未获取到新映射，请稍后再试")
    # 4. 推送最新数据到 Cloudflare KV(双栈)
    if dual_domain:
        try:
            if not _publish_discovery(force=True):
                cf_errors.append("推送 Cloudflare KV 失败: " + (_rt_get("kv_error") or "未知错误"))
        except Exception as e:
            cf_errors.append(f"推送 Cloudflare KV 失败: {e}")
    # 5. 更新错误状态与保存
    if cf_errors:
        _rt_update(cf_sync_error="；".join(cf_errors))
    else:
        _rt_update(cf_sync_error="")
    if errors:
        _rt_update(last_error="；".join(errors))
    else:
        _rt_update(last_error="")
    _rt_update(cf_last_sync=int(time.time()))
    _save_state()
    all_errors = cf_errors + errors
    if all_errors:
        return {"success": False, "message": "；".join(all_errors)}
    return {"success": True, "message": "已刷新：单栈 IPv6 DDNS、双栈打洞与 Cloudflare 数据"}


@router.post("/peers")
def wg_add_peer(body: PeerIn):
    _ensure_dirs()
    cfg = _load_cfg()
    try:
        keys_changed = _ensure_server_keys(cfg)
        v4, v6 = _allocate_peer_addresses(cfg)
        priv = _wg_genkey()
        pub = _wg_pubkey(priv)
        psk_enabled = bool((cfg.get("settings") or {}).get("preshared_key_enabled", True))
        psk = _wg_genpsk() if psk_enabled else ""
    except Exception as e:
        return {"success": False, "message": str(e)}
    name = (body.name or "").strip()[:64]
    if not name:
        name = f"客户端 {len(cfg.get('peers') or []) + 1}"
    peer = {
        "id": "w" + uuid.uuid4().hex[:12],
        "name": name,
        "note": (body.note or "").strip()[:200],
        "enabled": bool(body.enabled),
        "private_key": priv,
        "public_key": pub,
        "preshared_key": psk,
        "address_v4": v4,
        "address_v6": v6,
        "created_at": int(time.time()),
    }
    cfg.setdefault("peers", []).append(peer)
    _save_cfg(cfg)
    cfg = _load_cfg()
    err = ""
    if (cfg.get("settings") or {}).get("enabled"):
        try:
            _apply_interface(cfg)
        except Exception as e:
            err = str(e)
            _rt_update(status="异常", last_error=err)
    _save_state()
    if err:
        return {"success": False, "message": f"配置已创建，但应用到 WireGuard 失败: {err}", "data": _public_peer(cfg, peer)}
    _log(f"[WireGuard] 添加客户端配置: {name} ({v4}, {v6})")
    msg = "已添加配置" + ("" if (cfg.get("settings") or {}).get("enabled") else "（WireGuard 尚未启用，启用后生效）")
    return {"success": True, "message": msg, "data": _public_peer(cfg, peer)}


@router.put("/peers/{pid}")
def wg_update_peer(pid: str, body: PeerUpdateIn):
    _ensure_dirs()
    cfg = _load_cfg()
    peer = next((p for p in (cfg.get("peers") or []) if p.get("id") == pid), None)
    if not peer:
        return {"success": False, "message": "配置不存在"}
    if body.name is not None:
        nm = (body.name or "").strip()[:64]
        if nm:
            peer["name"] = nm
    if body.note is not None:
        peer["note"] = (body.note or "").strip()[:200]
    if body.enabled is not None:
        peer["enabled"] = bool(body.enabled)
        if not peer["enabled"]:
            with _lock:
                r = (_rt.get("peers") or {}).get(pid)
                if isinstance(r, dict):
                    r["online"] = False
                    r["rx_rate"] = 0
                    r["tx_rate"] = 0
    _save_cfg(cfg)
    cfg = _load_cfg()
    err = ""
    if (cfg.get("settings") or {}).get("enabled"):
        try:
            _apply_interface(cfg)
        except Exception as e:
            err = str(e)
    _save_state()
    if err:
        return {"success": False, "message": f"已保存，但应用到 WireGuard 失败: {err}"}
    return {"success": True, "message": "已保存", "data": _public_peer(cfg, peer)}


@router.delete("/peers/{pid}")
def wg_delete_peer(pid: str):
    _ensure_dirs()
    cfg = _load_cfg()
    peer = next((p for p in (cfg.get("peers") or []) if p.get("id") == pid), None)
    if not peer:
        return {"success": False, "message": "配置不存在"}
    cfg["peers"] = [p for p in (cfg.get("peers") or []) if p.get("id") != pid]
    _save_cfg(cfg)
    with _lock:
        (_rt.get("peers") or {}).pop(pid, None)
    cfg = _load_cfg()
    err = ""
    if (cfg.get("settings") or {}).get("enabled"):
        try:
            _apply_interface(cfg)
        except Exception as e:
            err = str(e)
    _save_state()
    if err:
        return {"success": False, "message": f"已删除，但更新 WireGuard 失败: {err}"}
    _log(f"[WireGuard] 删除客户端配置: {peer.get('name') or pid}")
    return {"success": True, "message": "已删除"}


@router.get("/peers/{pid}/configs")
def wg_peer_configs(pid: str):
    _ensure_dirs()
    cfg = _load_cfg()
    peer = next((p for p in (cfg.get("peers") or []) if p.get("id") == pid), None)
    if not peer:
        return {"success": False, "message": "配置不存在"}
    try:
        text = _build_client_conf(cfg, peer)
    except Exception as e:
        return {"success": False, "message": str(e)}
    return {"success": True, "data": {"config": text}}


@router.get("/peers/{pid}/config")
def wg_peer_config_download(pid: str, mode: str = ""):
    _ensure_dirs()
    cfg = _load_cfg()
    peer = next((p for p in (cfg.get("peers") or []) if p.get("id") == pid), None)
    if not peer:
        raise HTTPException(404, "配置不存在")
    # mode 参数保留兼容旧链接/旧前端, 统一输出同一份配置
    try:
        text = _build_client_conf(cfg, peer)
    except Exception as e:
        raise HTTPException(400, str(e))
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", (peer.get("name") or "")).strip("-")
    if not safe_name:
        safe_name = pid
    fname = f"wg-{safe_name}.conf"
    return PlainTextResponse(
        text,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"},
    )


@router.get("/log")
def wg_get_log():
    return {"success": True, "data": _read_logs(500)}


# 启动时仅加载配置/状态; 后台线程由 tasks.start_all 调用 start_monitor 启动
try:
    _ensure_dirs()
except Exception as _e:
    log.warning(f"WireGuard 初始化加载失败: {_e}")
