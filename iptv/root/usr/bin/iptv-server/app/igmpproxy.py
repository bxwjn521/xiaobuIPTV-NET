"""IGMP 代理（igmpproxy）管理模块
独立文件，让局域网设备可直接播放裸组播（udp://@... / rtp://...）。
配置保存到 /etc/config/iptvserver 的 igmpproxy 节；实际运行时配置写入
/etc/config/igmpproxy 并交由系统 /etc/init.d/igmpproxy(procd) 启动，
防火墙规则由 igmpproxy 的 init 脚本自动向 fw4 注册（IGMP 放行 + wan→lan 组播放行）。
"""
import ipaddress
import os
import re
import socket
import subprocess
import time
from typing import List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .logger import logger
from .udpxy import get_interface_ip, wait_iface_ipv4, detect_lan_interface, get_interfaces

log = logger

router = APIRouter(prefix="/api/igmpproxy")

IGMPPROXY_PROG = "/usr/sbin/igmpproxy"
IGMPPROXY_INIT = "/etc/init.d/igmpproxy"
IGMPPROXY_LOG = "/var/log/igmpproxy.log"

_PROJECT_UCI = "iptvserver"
_PROJECT_SECTION = "igmpproxy"
_IGMP_UCI = "igmpproxy"
_DEFAULT_ALTNET = "0.0.0.0/0"


class IGMPProxyConfig(BaseModel):
    enabled: bool = False
    source_ifc: Optional[str] = ""
    bind_ifc: Optional[str] = ""
    altnet: Optional[str] = _DEFAULT_ALTNET


# ==================== 基础命令 ====================

def _cmd(args, timeout=10):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None


def _cmd_ok(args, timeout=10):
    r = _cmd(args, timeout)
    return bool(r is not None and r.returncode == 0)


def uci_get(section_option):
    r = _cmd(["uci", "get", section_option])
    return r.stdout.strip() if r and r.returncode == 0 and r.stdout else ""


def uci_set(section_option, value):
    return _cmd_ok(["uci", "set", f"{section_option}={value}"])


def uci_commit(config_name):
    return _cmd_ok(["uci", "commit", config_name])


def _igmpproxy_pids():
    """精确匹配真正的 igmpproxy 进程(/usr/sbin/igmpproxy)，避免误匹配。"""
    r = _cmd(["pgrep", "-f", r"^/usr/sbin/igmpproxy"])
    pids = []
    if r and r.returncode == 0 and r.stdout.strip():
        pids = [p for p in r.stdout.strip().split() if p]
    return pids


# ==================== 网络接口映射 ====================

def _strip_uci_val(v):
    v = (v or "").strip()
    return v.strip("'\"")


def _network_interfaces():
    """解析 UCI network，返回 {网络接口名: [device...]}。"""
    result = {}
    r = _cmd(["uci", "show", "network"])
    if not r or r.returncode != 0:
        return result
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        m = re.match(r"network\.([^.=]+)=interface$", line)
        if m:
            result.setdefault(m.group(1), [])
            continue
        m = re.match(r"network\.([^.]+)\.(device|ifname)=(.*)$", line)
        if m:
            name, _, raw = m.group(1), m.group(2), m.group(3)
            if name not in result:
                # 只记录已声明为 interface 的节；device 元素段(network.@device[x])排除
                if re.match(r"^[A-Za-z0-9_]+$", name):
                    result.setdefault(name, [])
            vals = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", raw)
            for a, b, c in vals:
                dev = (a or b or c).strip()
                if dev and dev not in result[name]:
                    result[name].append(dev)
    return result


def _resolve_network(device):
    """把物理设备名(eth1/br-lan)映射为 netifd 网络接口名(IPTV/lan)。"""
    if not device:
        return ""
    nets = _network_interfaces()
    # 优先精确匹配 device
    for name, devs in nets.items():
        if device in devs:
            return name
    # 如果用户选的是网络接口名本身(兼容手动填网络名)
    if device in nets:
        return device
    return ""


def _firewall_zones():
    """解析 firewall zone，返回 {zone名: [network...]}。"""
    zones = {}
    r = _cmd(["uci", "show", "firewall"])
    if not r or r.returncode != 0:
        return zones
    cur_zone = {}
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        m = re.match(r"firewall\.@zone\[(\d+)\]=zone$", line)
        if m:
            cur_zone.setdefault(m.group(1), {"name": "", "network": []})
            continue
        m = re.match(r"firewall\.@zone\[(\d+)\]\.(name|network)=(.*)$", line)
        if m:
            idx, key, raw = m.group(1), m.group(2), m.group(3)
            cur_zone.setdefault(idx, {"name": "", "network": []})
            if key == "name":
                cur_zone[idx]["name"] = _strip_uci_val(raw)
            else:
                vals = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", raw)
                for a, b, c in vals:
                    net = (a or b or c).strip()
                    if net and net not in cur_zone[idx]["network"]:
                        cur_zone[idx]["network"].append(net)
    for info in cur_zone.values():
        if info["name"]:
            zones[info["name"]] = info["network"]
    return zones


def _resolve_zone(netname, default):
    """根据 netifd 网络接口名找它所属的 firewall zone，找不到用 default。"""
    for zname, nets in _firewall_zones().items():
        if netname in nets:
            return zname
    return default


def get_interfaces_info():
    """返回给前端的接口列表: [{device, network, label}]。
    只返回能在 network 配置中找到映射的设备(igmpproxy 的 init 脚本按网络接口名工作)。"""
    res = []
    for ifc in get_interfaces():
        net = _resolve_network(ifc)
        if not net:
            continue
        res.append({"device": ifc, "network": net, "label": f"{ifc} ({net})"})
    return res


# ==================== 配置读写 ====================

def _parse_altnets(altnet):
    """把 '0.0.0.0/0' 或 '10.0.0.0/8, 10.255.0.0/16' 解析成合法 IPv4 网段列表。"""
    raw = (altnet or "").strip() or _DEFAULT_ALTNET
    parts = [p for p in re.split(r"[\s,;]+", raw) if p]
    out = []
    for p in parts:
        try:
            net = ipaddress.IPv4Network(p, strict=False)
            s = str(net)
            if s not in out:
                out.append(s)
        except Exception:
            raise ValueError(f"组播源网段格式无效: {p}（示例: 0.0.0.0/0 或 10.0.0.0/8）")
    if not out:
        out = [_DEFAULT_ALTNET]
    return out


def get_config():
    """读取项目保存的 IGMP 代理配置（无保存时给默认：取 udpxy 的接口设置）。"""
    cfg = {
        "enabled": False,
        "source_ifc": "",
        "bind_ifc": "",
        "altnet": _DEFAULT_ALTNET,
    }
    try:
        enabled = uci_get(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.enabled")
        if enabled in ("0", "1"):
            cfg["enabled"] = (enabled == "1")
        src = uci_get(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.source_ifc")
        if not src:
            src = uci_get("udpxy.@udpxy[0].source_ifc") or uci_get("network.IPTV.device") or ""
        dst = uci_get(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.bind_ifc")
        if not dst:
            dst = uci_get("udpxy.@udpxy[0].bind_ifc") or detect_lan_interface()
        alt = uci_get(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.altnet") or _DEFAULT_ALTNET
        cfg["source_ifc"] = src
        cfg["bind_ifc"] = dst
        cfg["altnet"] = alt
    except Exception:
        pass
    return cfg


def save_config(config: IGMPProxyConfig):
    """保存项目配置到 UCI iptvserver.igmpproxy（只保存项目参数，运行时配置在 apply 时生成）。"""
    try:
        altnets = _parse_altnets(config.altnet)
        altnet_str = ",".join(altnets)
        src = (config.source_ifc or "").strip()
        dst = (config.bind_ifc or "").strip()
        if not src or not dst:
            raise ValueError("请选择 IPTV 接口和局域网接口")
        if src == dst:
            raise ValueError("IPTV 接口和局域网接口不能相同")
        if not _resolve_network(src):
            raise ValueError(f"接口 {src} 未在 network 配置中找到对应的网络接口")
        if not _resolve_network(dst):
            raise ValueError(f"接口 {dst} 未在 network 配置中找到对应的网络接口")
        _cmd_ok(["uci", "set", f"{_PROJECT_UCI}.{_PROJECT_SECTION}=igmpproxy"])
        uci_set(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.enabled", "1" if config.enabled else "0")
        uci_set(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.source_ifc", (config.source_ifc or "").strip())
        uci_set(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.bind_ifc", (config.bind_ifc or "").strip())
        uci_set(f"{_PROJECT_UCI}.{_PROJECT_SECTION}.altnet", altnet_str)
        uci_commit(_PROJECT_UCI)
        return True
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"保存配置失败: {e}")


def _write_igmpproxy_runtime_uci(config: IGMPProxyConfig):
    """把配置写进 /etc/config/igmpproxy（系统 igmpproxy init 脚本要求的格式）。
    返回 (upstream_net, downstream_net, upstream_zone, downstream_zone)。
    """
    src = (config.source_ifc or "").strip()
    dst = (config.bind_ifc or "").strip()
    if not src or not dst:
        raise ValueError("请选择 IPTV 接口和局域网接口")
    if src == dst:
        raise ValueError("IPTV 接口和局域网接口不能相同")
    up_net = _resolve_network(src)
    down_net = _resolve_network(dst)
    if not up_net:
        raise ValueError(f"接口 {src} 未在 network 配置中找到对应的网络接口")
    if not down_net:
        raise ValueError(f"接口 {dst} 未在 network 配置中找到对应的网络接口")
    if up_net == down_net:
        raise ValueError("IPTV 接口和局域网接口不能对应同一个网络接口")
    up_zone = _resolve_zone(up_net, "wan")
    down_zone = _resolve_zone(down_net, "lan")
    altnets = _parse_altnets(config.altnet)

    # 系统 /etc/init.d/igmpproxy 启动时会用 UCI(config_load) 读取该文件：
    # 直接生成干净配置（避免旧匿名节残留），并清掉可能存在的 uci CLI delta。
    def _safe(v):
        return str(v).replace("'", "").replace("\n", "").strip()

    lines = [
        "config igmpproxy 'config'",
        "\toption quickleave '1'",
        "\toption verbose '1'",
        "",
        "config phyint 'upstream'",
        f"\toption network '{_safe(up_net)}'",
        f"\toption zone '{_safe(up_zone)}'",
        "\toption direction 'upstream'",
    ]
    for a in altnets:
        lines.append(f"\tlist altnet '{_safe(a)}'")
    lines += [
        "",
        "config phyint 'downstream'",
        f"\toption network '{_safe(down_net)}'",
        f"\toption zone '{_safe(down_zone)}'",
        "\toption direction 'downstream'",
        "",
    ]
    conf_path = "/etc/config/igmpproxy"
    tmp_path = conf_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, conf_path)
    try:
        if os.path.exists("/tmp/.uci/igmpproxy"):
            os.remove("/tmp/.uci/igmpproxy")
    except Exception:
        pass
    return up_net, down_net, up_zone, down_zone


# ==================== 服务控制 ====================

def _firewall_reload():
    try:
        _cmd(["fw4", "reload"], timeout=25)
    except Exception:
        pass


def _last_igmpproxy_syslog(limit=3):
    r = _cmd(["logread"], timeout=5)
    if not r or not r.stdout:
        return ""
    lines = [ln.strip() for ln in r.stdout.splitlines() if "igmpproxy" in ln.lower()]
    return " | ".join(lines[-limit:]) if lines else ""


def apply_igmpproxy_service(config: IGMPProxyConfig):
    """应用 IGMP 代理配置并启动服务。返回 (ok, message)。"""
    if not (os.path.exists(IGMPPROXY_PROG) and os.path.exists(IGMPPROXY_INIT)):
        return False, "igmpproxy 依赖未安装（请重新安装 IPTV 安装包）"
    try:
        _write_igmpproxy_runtime_uci(config)
    except ValueError as e:
        return False, str(e)
    except Exception as e:
        return False, f"写入 igmpproxy 配置失败: {e}"

    # 等待上游/下游接口拿到 IPv4（与 udpxy 同样的时序保护）
    src = (config.source_ifc or "").strip()
    dst = (config.bind_ifc or "").strip()
    if not get_interface_ip(src):
        ok, _ = wait_iface_ipv4(src, timeout=30)
        if not ok:
            return False, f"上游接口 {src} 尚无 IPv4 地址，igmpproxy 无法启动（稍后由守护重试）"
    if not get_interface_ip(dst):
        ok, _ = wait_iface_ipv4(dst, timeout=30)
        if not ok:
            return False, f"下游接口 {dst} 尚无 IPv4 地址，igmpproxy 无法启动（稍后由守护重试）"

    r = _cmd([IGMPPROXY_INIT, "restart"], timeout=20)
    time.sleep(1)
    pids = _igmpproxy_pids()
    if not pids:
        reason = _last_igmpproxy_syslog() or "请检查 /etc/config/igmpproxy 与接口配置"
        return False, f"igmpproxy 启动失败: {reason}"
    # 确保 init 脚本注册的 ubus 防火墙规则随本次变更立即生效
    time.sleep(0.5)
    _firewall_reload()
    return True, "IGMP 代理已启动"


def stop_igmpproxy_service():
    """停止 igmpproxy 并刷新防火墙（移除它注册的 ubus 规则）。"""
    if os.path.exists(IGMPPROXY_INIT):
        _cmd([IGMPPROXY_INIT, "stop"], timeout=15)
    for pid in _igmpproxy_pids():
        _cmd(["kill", "-9", pid], timeout=5)
    time.sleep(0.5)
    _firewall_reload()
    return True, "IGMP 代理已停用"


# ==================== 状态 ====================

def _read_mfc():
    """解析 /proc/net/ip_mr_cache，返回当前组播转发表(过滤掉链路本地/SSDP杂项)。"""
    rows = []
    try:
        with open("/proc/net/ip_mr_cache", "r") as f:
            lines = f.readlines()
    except Exception:
        return rows
    skip_groups = (
        ipaddress.IPv4Network("224.0.0.0/24"),
        ipaddress.IPv4Network("239.255.255.0/24"),
    )
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        try:
            grp = socket.inet_ntoa(bytes.fromhex(parts[0])[::-1])
            org = socket.inet_ntoa(bytes.fromhex(parts[1])[::-1])
            grp_obj = ipaddress.IPv4Address(grp)
            if any(grp_obj in n for n in skip_groups):
                continue
            pkts = int(parts[3])
            nbytes = int(parts[4])
            if pkts <= 0 and nbytes <= 0:
                continue
            rows.append({
                "group": grp,
                "origin": org,
                "pkts": pkts,
                "bytes": nbytes,
                "oifs": parts[6] if len(parts) > 6 else "",
            })
        except Exception:
            continue
    rows.sort(key=lambda x: x["bytes"], reverse=True)
    return rows[:30]


def get_status():
    pids = _igmpproxy_pids()
    running = len(pids) > 0
    cfg = get_config()
    src = cfg.get("source_ifc") or ""
    dst = cfg.get("bind_ifc") or ""
    pid_val = None
    if running:
        pid_val = int(pids[0]) if str(pids[0]).isdigit() else pids[0]
    return {
        "success": True,
        "running": running,
        "pid": pid_val,
        "enabled": cfg.get("enabled", False),
        "source_ifc": src,
        "bind_ifc": dst,
        "upstream_net": _resolve_network(src),
        "downstream_net": _resolve_network(dst),
        "upstream_ip": get_interface_ip(src),
        "downstream_ip": get_interface_ip(dst),
        "installed": bool(os.path.exists(IGMPPROXY_PROG) and os.path.exists(IGMPPROXY_INIT)),
        "altnet": cfg.get("altnet") or _DEFAULT_ALTNET,
        "mfc": _read_mfc(),
    }


# ==================== API ====================

@router.get("/config")
def get_igmpproxy_config():
    return {
        "success": True,
        "data": get_config(),
        "interfaces": get_interfaces_info(),
    }


@router.post("/config")
def save_igmpproxy_config(config: IGMPProxyConfig):
    save_config(config)
    restarted = True
    message = ""
    if config.enabled:
        ok, msg = apply_igmpproxy_service(config)
        restarted = ok
        message = msg
    else:
        _, message = stop_igmpproxy_service()
    try:
        log.log(f"IGMP 代理配置已保存: {'启用' if config.enabled else '停用'} "
                f"(IPTV接口={config.source_ifc}, 局域网接口={config.bind_ifc}, 网段={config.altnet})；{message}",
                category="IGMP")
    except Exception:
        pass
    return {
        "success": True,
        "restarted": restarted,
        "message": message,
        "reason": message if not restarted else "",
    }


@router.get("/status")
def get_igmpproxy_status():
    return get_status()
