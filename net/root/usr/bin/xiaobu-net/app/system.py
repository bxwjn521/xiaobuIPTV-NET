"""小布的网络设置 - 系统信息与通用 UCI 工具
提供 /api/sys/* 基础接口(状态、网络概览、接口列表、日志等)。
"""
import os
import re
import subprocess
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from . import config
from .logger import get_logger

log = get_logger("sys")
router = APIRouter()


def run(cmd, timeout=8):
    """执行系统命令,返回 (ok, stdout)"""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip()
    except Exception as e:
        return False, str(e)


def run_shell(cmd, timeout=8):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip()
    except Exception as e:
        return False, str(e)


def uci_show(pkg):
    ok, out = run(["uci", "show", pkg])
    return out


def uci_get(path):
    ok, out = run(["uci", "get", path])
    return out if ok else ""


# ==================================================================
# 系统信息接口
# ==================================================================
@router.get("/status")
async def sys_status():
    """服务状态 + 端口信息"""
    return {"success": True, "data": config.get_status()}


@router.get("/info")
async def sys_info():
    """系统/设备信息"""
    _, osr = run(["cat", "/etc/openwrt_release"])
    _, uname = run(["uname", "-m"])
    _, cpu = run_shell("cat /proc/cpuinfo | grep -m1 'model name' | cut -d: -f2")
    _, mem = run_shell("free -m | awk 'NR==2{print $2\" total, \"$7\" avail\"}'")
    _, up = run_shell("uptime")
    info = {
        "openwrt": osr,
        "arch": uname,
        "cpu": cpu.strip(),
        "memory": mem,
        "uptime": up,
        "hostname": get_hostname(),
    }
    return {"success": True, "data": info}


def get_hostname():
    ok, out = run(["uci", "get", "system.@system[0].hostname"])
    if ok and out:
        return out
    return "OpenWrt"


# ==================================================================
# 网络接口列表(供各功能复用)
# ==================================================================
@router.get("/interfaces")
async def list_interfaces():
    """列出 OpenWrt 逻辑接口(含协议/设备/IP)"""
    return {"success": True, "data": collect_interfaces()}


def collect_interfaces():
    """收集网络接口详情(逻辑接口 + 关联物理设备 + IPV4/IPV6).
    IPv4/IPv6 按「逻辑接口归属」用 ubus 读(与 LuCI 运行状态一致),
    避免多个接口共物理设备时把物理设备的全部地址聚合给每个接口.
    device 显示: 配置设备/实际拨号设备(如 eth0/pppoe-wan); 相同则只显示一个."""
    ifaces = []
    ok, out = run(["uci", "show", "network"])
    if not ok:
        return ifaces
    sections = {}
    for line in out.splitlines():
        m = re.match(r"network\.(\w+)\.(\w+)=(.*)", line)
        if m:
            name = m.group(1)
            if name in ("globals", "defaults", "loopback"):
                continue
            key, val = m.group(2), m.group(3).strip().strip("'\"")
            sections.setdefault(name, {})[key] = val

    for name, attrs in sections.items():
        cfg_dev = attrs.get("device") or attrs.get("ifname") or ""
        proto = attrs.get("proto", "")
        # 按逻辑接口归属读地址/实际设备(ubus), 失败回退按物理设备读
        st = _iface_ubus_status(name)
        real_dev = (st or {}).get("device") or cfg_dev
        ipv4 = (st or {}).get("ipv4") or []
        ipv6 = (st or {}).get("ipv6") or []
        up = (st or {}).get("up") if st is not None else (is_iface_up(cfg_dev) if cfg_dev else False)
        # PPPoE: 链路设备是自动生成的 pppoe-wan(ubus .device 只报配置的 eth0), 且公网 IPv4/IPv6
        # 实际落在该 PPP 虚拟设备上(IPv6 常由自动 wan_6 挂载) -> 合并进 wan 显示
        if proto == "pppoe":
            ppp_dev = "pppoe-wan"
            if not ipv4:
                ipv4 = get_ipv4_for(ppp_dev)
            ppp6 = get_ipv6_for(ppp_dev)
            for a in ppp6:
                if a not in ipv6:
                    ipv6.append(a)
            real_dev = ppp_dev if (os.path.isdir(f"/sys/class/net/{ppp_dev}")) else real_dev
        if not ipv4 and cfg_dev:
            ipv4 = get_ipv4_for(cfg_dev)
        if not ipv6 and cfg_dev:
            ipv6 = get_ipv6_for(cfg_dev)
        # 绑定设备显示: 配置设备/实际设备(pppoe 自动虚拟设备时)
        dev_show = cfg_dev
        if real_dev and cfg_dev and real_dev != cfg_dev:
            dev_show = f"{cfg_dev}/{real_dev}"
        elif real_dev:
            dev_show = real_dev
        iface = {
            "name": name,
            "device": dev_show,
            "proto": proto,
            "type": attrs.get("type", ""),
            "ipv4": ipv4,
            "ipv6": ipv6,
            "netmask": attrs.get("netmask", ""),
            "gateway": attrs.get("gateway", ""),
            "mac": get_mac_for(real_dev) if real_dev else "",
            "macaddr": attrs.get("macaddr", ""),
            "opt12": attrs.get("hostname", ""),
            "opt60": attrs.get("vendorid", ""),
            "opt61": attrs.get("clientid", ""),
            "up": up,
            "mtu": get_mtu_for(real_dev) if real_dev else "",
            "disabled": attrs.get("disabled", "") in ("1", "true", "yes"),
        }
        ifaces.append(iface)
    return ifaces


def _iface_ubus_status(name):
    """用 ubus 读逻辑接口运行态(实际设备/up/IPv4/IPv6). 取不到返回 None."""
    ok, out = run(["ubus", "call", f"network.interface.{name}", "status"])
    if not ok or not out:
        return None
    try:
        import json as _json
        j = _json.loads(out)
    except Exception:
        return None
    res = {"device": j.get("device", "") or "", "up": bool(j.get("up"))}
    ip4, ip6 = [], []
    for a in j.get("ipv4-address", []) or []:
        addr = a.get("address", "")
        mask = a.get("mask")
        if addr:
            ip4.append(f"{addr}/{mask}" if mask else addr)
    for a in j.get("ipv6-address", []) or []:
        addr = a.get("address", "")
        mask = a.get("mask")
        if addr and not addr.lower().startswith("fe80"):
            ip6.append(f"{addr}/{mask}" if mask else addr)
    res["ipv4"] = ip4
    res["ipv6"] = ip6
    return res


def get_ipv4_for(iface):
    if iface.startswith("@"):
        return []
    # BusyBox grep 不支持 -P, 用 grep -oE + sed/awk 提取
    ok, out = run_shell(
        f"ip -4 addr show dev {iface} 2>/dev/null | grep -oE 'inet [0-9.]+/[0-9]+' | awk '{{print $2}}'"
    )
    return out.splitlines() if ok else []


def get_ipv6_for(iface):
    if iface.startswith("@"):
        return []
    # 提取全局 IPv6(排除 fe80 链路本地); BusyBox 兼容写法
    ok, out = run_shell(
        f"ip -6 addr show dev {iface} 2>/dev/null | grep -oE 'inet6 [0-9a-f:]+/[0-9]+' | awk '{{print $2}}' | grep -v '^fe80'"
    )
    return out.splitlines() if ok else []


def get_mac_for(iface):
    if iface.startswith("@"):
        return ""
    ok, out = run_shell(f"cat /sys/class/net/{iface}/address 2>/dev/null")
    return out if ok else ""


def get_mtu_for(iface):
    if iface.startswith("@"):
        return ""
    ok, out = run_shell(f"cat /sys/class/net/{iface}/mtu 2>/dev/null")
    return out if ok else ""


def is_iface_up(iface):
    if iface.startswith("@"):
        return False
    return os.path.exists(f"/sys/class/net/{iface}")


# ==================================================================
# 日志接口
# ==================================================================
from .logger import get_global


@router.get("/logs")
async def get_logs(limit: int = 200, category: str = ""):
    return {"success": True, "data": get_global(limit=limit, category=category or None)}
