"""小布的网络设置 - MAC + DHCP IP 绑定(功能2)
对齐 OpenWrt 系统 DHCP 静态租约(/etc/config/dhcp 的 host 记录)。
增删改查 MAC↔IP 绑定,写回 dhcp 配置。
"""
import ipaddress
import json
import re
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("dhcp")
router = APIRouter()

# 自定义设备名(按 MAC -> 名称) 保存在本项目自己的数据目录, 不写入系统 DHCP 配置。
# 这样名称可以含中文/任意字符, 不会进 dnsmasq 导致崩溃。
NAMES_FILE = Path("/app/data/xiaobu-net/device_names.json")


def _load_names():
    """读取 MAC -> 自定义名 映射"""
    try:
        if NAMES_FILE.exists():
            return json.loads(NAMES_FILE.read_text(encoding="utf-8"))
    except Exception as e:
        log.error(f"读取设备名文件失败: {e}")
    return {}


def _get_name(mac: str):
    """按 MAC 取自定义名(小写标准化)"""
    return _load_names().get((mac or "").strip().lower(), "")


def _save_device_name(mac: str, name: str):
    """保存某 MAC 的自定义名(空名=删除该条)"""
    try:
        NAMES_FILE.parent.mkdir(parents=True, exist_ok=True)
        names = _load_names()
        key = (mac or "").strip().lower()
        if key:
            if name and name.strip():
                names[key] = name.strip()
            else:
                names.pop(key, None)
            NAMES_FILE.write_text(json.dumps(names, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception as e:
        log.error(f"保存设备名失败: {e}")


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


# ==================================================================
# 读取 DHCP 静态租约
# ==================================================================
@router.get("/binds")
async def list_binds():
    """列出所有 DHCP 静态绑定(host 记录)"""
    binds = []
    ok, out = system.run(["uci", "show", "dhcp"])
    if not ok:
        return {"success": True, "data": binds}
    sections = {}
    for line in out.splitlines():
        m = re.match(r"dhcp\.@host\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            idx, key, val = m.group(1), m.group(2), m.group(3).strip().strip("'\"")
            sections.setdefault(idx, {})[key] = val
    for idx, attrs in sections.items():
        # host 记录可选关联一个 tag(自定义网关); 空=使用默认网关
        tag = attrs.get("tag", "")
        tag_title = ""
        if tag:
            ok2, t2 = system.run(["uci", "get", f"dhcp.{tag}.tag_title"], timeout=5)
            if ok2:
                tag_title = t2.strip().strip("'\"")
        # 自定义名(本项目配置)优先; 无则用系统旧 name(兼容已存的)
        cust = _get_name(attrs.get("mac", ""))
        binds.append({
            "index": int(idx),
            "name": cust or attrs.get("name", ""),
            "mac": attrs.get("mac", ""),
            "ip": attrs.get("ip", ""),
            "leasetime": attrs.get("leasetime", ""),
            "duid": attrs.get("duid", ""),
            "tag": tag,
            "tag_title": tag_title,
        })
    return {"success": True, "data": binds}


def _existing_macs():
    """existing MACs -> (index, mac)"""
    result = {}
    ok, out = system.run(["uci", "show", "dhcp"])
    if not ok:
        return result
    for line in out.splitlines():
        m = re.match(r"dhcp\.@host\[(\d+)\]\.mac=(.*)", line)
        if m:
            result[m.group(2).strip().strip("'\"")] = int(m.group(1))
    return result


class BindIn(BaseModel):
    name: Optional[str] = ""
    mac: str
    ip: str
    leasetime: Optional[str] = ""
    tag: Optional[str] = ""


@router.post("/bind")
async def add_bind(body: BindIn):
    """新增 MAC↔IP 绑定"""
    mac = body.mac.strip().lower()
    ip = body.ip.strip()
    if not re.match(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", mac):
        raise HTTPException(400, "MAC 地址格式非法")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        raise HTTPException(400, "IP 地址格式非法")
    # 查重(MAC 或 IP 已绑定)
    existing = _existing_macs()
    if mac in existing:
        raise HTTPException(400, f"MAC {mac} 已绑定")
    binds = (await list_binds())["data"]
    for b in binds:
        if b["ip"] == ip:
            raise HTTPException(400, f"IP {ip} 已被绑定")

    _uci(["add", "dhcp", "host"])
    # 名称不写入系统 DHCP 配置(避免中文/特殊字符进 dnsmasq 导致崩溃), 存本项目配置
    if body.name and body.name.strip():
        _save_device_name(mac, body.name)
    _uci(["set", f"dhcp.@host[-1].mac={mac}"])
    _uci(["set", f"dhcp.@host[-1].ip={ip}"])
    if body.leasetime:
        _uci(["set", f"dhcp.@host[-1].leasetime={body.leasetime}"])
    # tag: 空=默认网关; 有值=关联自定义网关(tag段)
    if body.tag:
        _uci(["set", f"dhcp.@host[-1].tag={body.tag}"])
    else:
        _uci(["delete", f"dhcp.@host[-1].tag"])
    _uci(["commit", "dhcp"])
    log.info(f"新增绑定 MAC={mac} -> {ip}")
    return {"success": True, "message": f"已绑定 {mac} -> {ip}"}


@router.put("/bind/{index}")
async def update_bind(index: int, body: BindIn):
    """修改绑定"""
    mac = body.mac.strip().lower()
    ip = body.ip.strip()
    if not re.match(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", mac):
        raise HTTPException(400, "MAC 格式非法")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
        raise HTTPException(400, "IP 格式非法")
    # 检查该 index 存在
    ok, _ = _uci(["get", f"dhcp.@host[{index}].mac"])
    if not ok:
        raise HTTPException(404, f"绑定 {index} 不存在")
    # 名称不写入系统 DHCP 配置, 存本项目配置
    _save_device_name(mac, body.name or "")
    _uci(["set", f"dhcp.@host[{index}].mac={mac}"])
    _uci(["set", f"dhcp.@host[{index}].ip={ip}"])
    if body.leasetime:
        _uci(["set", f"dhcp.@host[{index}].leasetime={body.leasetime}"])
    if body.tag:
        _uci(["set", f"dhcp.@host[{index}].tag={body.tag}"])
    else:
        _uci(["delete", f"dhcp.@host[{index}].tag"])
    _uci(["commit", "dhcp"])
    log.info(f"修改绑定[{index}] {mac} -> {ip}")
    return {"success": True, "message": "绑定已更新"}


@router.delete("/bind/{index}")
async def delete_bind(index: int):
    """删除绑定"""
    ok, mac_out = _uci(["get", f"dhcp.@host[{index}].mac"])
    if not ok:
        raise HTTPException(404, f"绑定 {index} 不存在")
    _uci(["delete", f"dhcp.@host[{index}]"])
    _uci(["commit", "dhcp"])
    # 顺带清理本项目保存的该 MAC 自定义名
    if ok and mac_out:
        _save_device_name(mac_out.strip(), "")
    log.info(f"删除绑定[{index}]")
    return {"success": True, "message": "绑定已删除"}


@router.post("/apply")
async def apply_dhcp():
    """重启/重载 dnsmasq 生效"""
    ok, out = system.run(["/etc/init.d/dnsmasq", "restart"], timeout=15)
    log.info("应用 DHCP 配置(dnsmasq restart)")
    return {"success": True, "message": "DHCP 配置已应用", "detail": out[:200]}


@router.put("/device-name")
async def set_device_name(mac: str = "", name: str = ""):
    """行内改名: 按 MAC 保存自定义设备名(仅存本项目配置, 不写系统 DHCP)。空名=清除。
    返回 display: 保存后该设备的实际显示名(自定义名空时 fallback 系统租约/绑定主机名)。"""
    mac = (mac or "").strip().lower()
    if not re.match(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", mac):
        raise HTTPException(400, "MAC 地址格式非法")
    _save_device_name(mac, name or "")
    # 计算保存后的实际显示名: 自定义名空 -> 回退到系统租约/绑定主机名
    display = (name or "").strip()
    if not display:
        display = _sys_hostname_for_mac(mac)
    log.info(f"设备改名 {mac} -> '{name}'(显示:{display})")
    return {"success": True, "message": "名称已保存", "display": display}


def _sys_hostname_for_mac(mac: str):
    """按 MAC 取系统识别的主机名(租约优先, 其次静态绑定), 无则空"""
    mac = (mac or "").lower()
    # 1) DHCP 租约 hostname
    ok, out = system.run(["cat", "/tmp/dhcp.leases"])
    if ok:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[1].lower() == mac:
                nm = parts[3]
                if nm and nm != "*":
                    return nm
    # 2) 静态绑定 name
    ok, out = system.run(["uci", "show", "dhcp"])
    if ok:
        cursect = {}
        for line in out.splitlines():
            m = re.match(r"dhcp\.@host\[(\d+)\]\.(name|mac)=(.*)", line)
            if not m:
                continue
            idx, key, val = m.group(1), m.group(2), m.group(3).strip().strip("'\"")
            if idx != cursect.get("_idx"):
                cursect = {"_idx": idx}
            cursect[key] = val
            if key == "mac" and val.lower() == mac:
                return cursect.get("name", "")
    return ""


def _collect_ipv6_by_mac(lan_dev: str):
    """从 IPv6 邻居表收集每台设备(MAC)的全局单播 IPv6 地址(如 SLAAC 随机地址)。
    忽略 fe80 链路本地、fc00::/7 ULA 及 FAILED/INCOMPLETE 条目;
    同一 MAC 有多个全局地址时优先取 REACHABLE/DELAY/PROBE, 其次 STALE。
    """
    ok, out = False, ""
    if lan_dev:
        ok, out = system.run(["ip", "-6", "neigh", "show", "dev", lan_dev], timeout=5)
    if not ok or not out.strip():
        # 设备名不对(如 br-lan/eth0 差异)时兜底查全量邻居表
        ok, out = system.run(["ip", "-6", "neigh", "show"], timeout=5)
    if not ok:
        return {}
    rank = {"REACHABLE": 0, "DELAY": 1, "PROBE": 2, "PERMANENT": 3, "NOARP": 4, "STALE": 5}
    cand = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4 or "lladdr" not in parts:
            continue
        if "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        try:
            ip6 = parts[0]
            mac = parts[parts.index("lladdr") + 1].lower()
        except Exception:
            continue
        if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
            continue
        try:
            addr = ipaddress.ip_address(ip6)
        except Exception:
            continue
        if addr.version != 6 or not addr.is_global:
            continue
        state = next((rank[p] for p in parts if p in rank), rank["STALE"])
        cand.setdefault(mac, []).append((state, ip6))
    result = {}
    for mac, items in cand.items():
        items.sort(key=lambda x: (x[0], x[1]))
        result[mac] = items[0][1]
    return result


# ==================================================================
# 所有在线设备(拥有 IPv4 的 MAC) 全量列表
# 判定依据: 是否从 DHCP 获取 IP(存在 /tmp/dhcp.leases 租约)
#   在租约  -> DHCP
#   不在租约 -> 手动配置(有静态绑定则额外标注)
# ==================================================================
@router.get("/devices")
async def list_devices():
    # 0) LAN 网段(不写死接口名): 读 network.lan 的 IP+掩码算出网段, 只显示 LAN 内的设备,
    #    自动隐藏上联口(WAN/eth1 等)方向的设备; 换机器只要 LAN IP 段对就能用。
    lan_net = ""    # 如 192.168.1.0
    lan_mask = ""   # 如 255.255.255.0
    lan_prefix = ""  # 如 192.168.1.
    ok, lanout = system.run(["uci", "get", "network.lan.ipaddr"], timeout=5)
    ip4 = 0
    if ok:
        lip = lanout.strip().strip("'\"").split("/")[0]
        ipnums = lip.split(".")
        if len(ipnums) == 4:
            try:
                ip4 = (int(ipnums[0]) << 24) | (int(ipnums[1]) << 16) | (int(ipnums[2]) << 8) | int(ipnums[3])
                lan_prefix = ".".join(ipnums[:3]) + "."
            except Exception:
                ip4 = 0
    ok, maskout = system.run(["uci", "get", "network.lan.netmask"], timeout=5)
    mask4 = 0xFFFFFFFF if not ok else None
    if ok:
        mnums = maskout.strip().strip("'\"").split(".")
        if len(mnums) == 4:
            try:
                mask4 = (int(mnums[0]) << 24) | (int(mnums[1]) << 16) | (int(mnums[2]) << 8) | int(mnums[3])
            except Exception:
                mask4 = 0xFFFFFFFF
    if ip4 and mask4:
        lan_net = ip4 & mask4

    def _in_lan(ipstr):
        if lan_net is None or mask4 is None:
            return True  # 拿不到网段就全显示
        try:
            p = ipstr.split(".")
            if len(p) != 4:
                return False
            v = (int(p[0]) << 24) | (int(p[1]) << 16) | (int(p[2]) << 8) | int(p[3])
            return (v & mask4) == lan_net
        except Exception:
            return False

    # 2.5) DHCP 服务池范围(dhcp.lan.start ~ start+limit): 用于判断"不在租约但IP在池内"的设备是否属于DHCP分配
    dhcp_start = None
    dhcp_pool_hi = None
    ok, start_out = system.run(["uci", "get", "dhcp.lan.start"], timeout=5)
    if ok and start_out.strip().strip("'\"").isdigit():
        dhcp_start = int(start_out.strip().strip("'\""))
    if lan_prefix and dhcp_start is not None:
        # limit 默认 100 (OpenWrt 默认), 池上界 = start + limit - 1
        limit = 100
        ok, lim_out = system.run(["uci", "get", "dhcp.lan.limit"], timeout=5)
        if ok and lim_out.strip().strip("'\"").isdigit():
            limit = int(lim_out.strip().strip("'\""))
        dhcp_pool_hi = dhcp_start + limit - 1

    def _in_dhcp_pool(ipstr):
        """IP 是否落在 DHCP 服务池(start~start+limit-1)内"""
        if dhcp_start is None or dhcp_pool_hi is None:
            return False
        try:
            p = ipstr.split(".")
            if len(p) != 4:
                return False
            last = int(p[3])
            return dhcp_start <= last <= dhcp_pool_hi
        except Exception:
            return False

    # 1) ARP 表: 在线且有 IPv4 的设备(mac -> ip), 只在 LAN 网段内
    arp_map = {}   # mac(lower) -> ip
    ok, arp_out = system.run(["cat", "/proc/net/arp"])
    if ok:
        for line in arp_out.splitlines()[1:]:  # 跳过表头
            parts = line.split()
            if len(parts) >= 6 and parts[2] == "0x2":  # 仅 REACHABLE 状态
                ip, mac = parts[0], parts[3].lower()
                if mac and mac != "00:00:00:00:00:00" and _in_lan(ip):
                    arp_map[mac] = ip

    # 2) DHCP 租约: mac -> (ip, hostname)
    lease_map = {}  # mac(lower) -> {ip, name}
    ok, lease_out = system.run(["cat", "/tmp/dhcp.leases"])
    if ok:
        for line in lease_out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                ts, mac, ip, name = parts[0], parts[1].lower(), parts[2], parts[3]
                lease_map.setdefault(mac, {"ip": ip, "name": name})  # name 可能为 '*' 或空

    # 3) UCI 静态绑定: mac -> {name, ip}
    bind_map = {}  # mac(lower) -> {name, ip}
    ok, uci_out = system.run(["uci", "show", "dhcp"])
    if ok:
        cursect = {}
        for line in uci_out.splitlines():
            m = re.match(r"dhcp\.@host\[(\d+)\]\.(name|mac|ip)=(.*)", line)
            if not m:
                continue
            idx, key, val = m.group(1), m.group(2), m.group(3).strip().strip("'\"")
            if idx != cursect.get("_idx"):
                if cursect.get("mac"):
                    bind_map.setdefault(cursect["mac"], {"name": cursect.get("name", ""), "ip": cursect.get("ip", "")})
                cursect = {"_idx": idx}
            cursect[key] = val
        if cursect.get("mac"):
            bind_map.setdefault(cursect["mac"], {"name": cursect.get("name", ""), "ip": cursect.get("ip", "")})

    # 3.5) IPv6 邻居表: mac(lower) -> 当前全局单播 IPv6(随机 SLAAC 地址)
    lan_dev = ""
    ok, devout = system.run(["uci", "get", "network.lan.device"], timeout=5)
    if ok:
        lan_dev = devout.strip().strip("'\"")
    if not lan_dev:
        ok, devout = system.run(["uci", "get", "network.lan.ifname"], timeout=5)
        if ok:
            lan_dev = devout.strip().strip("'\"")
    ipv6_map = _collect_ipv6_by_mac(lan_dev or "br-lan")

    # 4) 聚合 -> 每台在线 MAC 一台
    devices = []
    for mac, arp_ip in arp_map.items():
        le = lease_map.get(mac)
        bd = bind_map.get(mac)
        bind_ip = (bd.get("ip") if bd else "")
        # 设备真实有效 IP 优先取绑定/租约里的 IP(避免 ARP 表残留旧 IP 导致显示错)
        # 有绑定用绑定IP; 有租约用租约IP; 否则回退 ARP IP
        ip = bind_ip or (le.get("ip") if le else "") or arp_ip
        # 本项目保存的自定义名优先(无论是否绑定都显示它); 无则取系统租约/绑定名
        cust_name = _get_name(mac)
        le_name = (le.get("name") if le and le.get("name") and le.get("name") != "*" else "")
        bd_name = (bd.get("name") if bd else "")
        # 静态分配: MAC 有绑定 且 当前实际 IP 与绑定 IP 完全一致
        if bd and bind_ip == ip:
            dev_type = "static"
            name = cust_name or bd_name or le_name
            lease_ip = (le.get("ip") if le else "")
        elif le:
            # 在 DHCP 租约里 但 无绑定(或绑定IP对不上) -> DHCP 分配
            dev_type = "dhcp"
            name = cust_name or le_name or bd_name
            lease_ip = le.get("ip")
        else:
            # 不在租约里: IP 落在 DHCP 服务池内 -> 仍属 DHCP 分配(租约可能暂缺/刚过期)
            # lease_ip 回退用当前实际 IP, 避免“DHCP ()”括号为空(更有意义)
            # 否则 -> 手动配置(有绑定但IP对不上则标注有静态绑定配置)
            if _in_dhcp_pool(ip):
                dev_type = "dhcp"
                name = cust_name or le_name or bd_name
                lease_ip = ip   # 租约暂缺时回退显示当前 IP
            else:
                dev_type = "bind" if bd else "manual"
                name = cust_name or bd_name
                lease_ip = ""
        devices.append({
            "mac": mac.upper(),
            "ip": ip,
            "ip6": ipv6_map.get(mac, ""),
            "name": name or "",
            "type": dev_type,       # static(实际IP=绑定IP,静态分配) / dhcp(租约无一致绑定) / bind(有绑定但IP对不上,手动) / manual(纯手动)
            "bind_ip": bind_ip,
            "lease_ip": lease_ip,
        })
    # 按 IP 排序
    def _key(d):
        try:
            return [int(x) for x in d["ip"].split(".")]
        except Exception:
            return [0, 0, 0, 0]
    devices.sort(key=_key)
    return {"success": True, "data": devices, "count": len(devices), "lan_prefix": lan_prefix}
