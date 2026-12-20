"""小布的网络设置 - DHCP 服务(地址池)管理
管理 DHCP 池参数: 名称/服务接口/客户端地址/子网掩码/网关/首选DNS/备选DNS/剩余地址
底层对应 OpenWrt /etc/config/dhcp 的 dhcp.<iface> 段(默认管理 lan)
字段映射:
  子网掩码 -> dhcp_option '1,<掩码>'(默认 network.lan.netmask)
  网关     -> dhcp_option '3,<网关>'(默认 network.lan 地址)
  首选/备选DNS -> dhcp_option '6,<DNS>'(默认 223.5.5.5 / 223.6.6.6)
  客户端地址 -> dhcp.lan.start + limit
"""
import re
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("dhcp_service")
router = APIRouter()

# 默认管理的 DHCP 服务接口
SERVICE_IFACE = "lan"

DEFAULT_DNS1 = "223.5.5.5"
DEFAULT_DNS2 = "223.6.6.6"


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


def _get_lan_phy_dev():
    """获取 lan 接口绑定的物理网卡名(如 eth0)。优先 network.lan.device, 其次 ifname。"""
    for key in ("device", "ifname"):
        ok, out = _uci(["get", f"network.{SERVICE_IFACE}.{key}"])
        v = (out or "").strip()
        if v:
            # 可能有多个(空格分隔)或有 @ 前缀, 取第一个真实设备
            first = v.split()[0].lstrip("@")
            if first:
                return first
    return ""


# 新装首次启动时强制 DHCP 地址池默认 100-254(start=100, limit=155)
# 仅在首次启动做一次(用标记文件判断), 之后完全双向自由同步, 不再强制
_DEFAULT_START = 100
_DEFAULT_LIMIT = 155   # 100 + 155 - 1 = 254
_DHCP_POOL_INIT_MARK = "/app/data/xiaobu-net/.dhcp-pool-init"


def init_default_dhcp_pool_if_new():
    """新装(首次启动)时: 若系统 DHCP 池范围不是 100-254, 强制改为 100-254。
    仅当标记文件不存在时执行一次; 执行后写标记, 之后不再强制(双向自由同步)。
    """
    import os
    mark = _DHCP_POOL_INIT_MARK
    if os.path.exists(mark):
        # 已初始化过, 不强制, 保持双向自由同步
        return
    try:
        os.makedirs(os.path.dirname(mark), exist_ok=True)
        cur_start = _uci(["get", f"dhcp.{SERVICE_IFACE}.start"])[1].strip()
        cur_limit = _uci(["get", f"dhcp.{SERVICE_IFACE}.limit"])[1].strip()

        # 目标固定 100-254
        target_start = str(_DEFAULT_START)
        target_limit = str(_DEFAULT_LIMIT)

        changed = False
        if cur_start != target_start:
            _uci(["set", f"dhcp.{SERVICE_IFACE}.start={target_start}"])
            log.info(f"新装首次: 校准 DHCP 起始地址 {cur_start or '(空)'} -> {target_start}")
            changed = True
        if cur_limit != target_limit:
            _uci(["set", f"dhcp.{SERVICE_IFACE}.limit={target_limit}"])
            log.info(f"新装首次: 校准 DHCP 数量(结束254) {cur_limit or '(空)'} -> {target_limit}")
            changed = True
        if changed:
            _uci(["commit", "dhcp"])
            # 重启 dnsmasq 使新池生效(不阻塞, 后台)
            system.run_shell("/etc/init.d/dnsmasq restart >/dev/null 2>&1 &")
            log.info("新装首次: DHCP 地址池已强制为 100-254, dnsmasq 已重启")
        # 无论是否变化都写标记, 保证只执行一次
        open(mark, "w").close()
        log.info("新装首次: DHCP 池初始化完成(已写标记, 之后双向自由同步)")
    except Exception as e:
        log.error(f"新装首次初始化 DHCP 池失败: {e}")


def _ipv4_to_int(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    try:
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except ValueError:
        return None


def _int_to_ipv4(n):
    return f"{(n >> 24) & 255}.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}"


def _get_section_attrs(section):
    """读取一个命名段的全部属性"""
    attrs = {}
    ok, out = system.run(["uci", "show", section], timeout=5)
    if not ok:
        return attrs
    for line in out.splitlines():
        m = re.match(rf"{re.escape(section)}\.(\w+)=(.*)", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            parts = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", val)
            vals = [p[0] or p[1] or p[2] for p in parts if any(p)]
            if len(vals) == 1:
                attrs[key] = vals[0]
            elif len(vals) > 1:
                attrs[key] = vals
    return attrs


def _get_dhcp_options(attrs):
    """解析 dhcp_option list -> {1:掩码, 3:网关, 6:[dns...]}"""
    res = {"1": "", "3": "", "6": []}
    opts = attrs.get("dhcp_option", [])
    if isinstance(opts, str):
        opts = [opts]
    for o in opts:
        o = str(o).strip()
        if o.startswith("1,"):
            res["1"] = o[2:].strip()
        elif o.startswith("3,"):
            res["3"] = o[2:].strip()
        elif o.startswith("6,"):
            res["6"].append(o[2:].strip())
    return res


# 前缀 -> 掩码
_PREFIX_MASK = {
    "8": "255.0.0.0",
    "16": "255.255.0.0",
    "24": "255.255.255.0",
    "32": "255.255.255.255",
}

def _prefix_to_mask(prefix):
    """CIDR 前缀(/8 /16 /24) -> 点分掩码"""
    if not prefix:
        return ""
    try:
        p = int(prefix)
    except (ValueError, TypeError):
        return _PREFIX_MASK.get(str(prefix), "")
    if p <= 0:
        return ""
    # 通用计算: 前 p 位为1
    mask = 0xFFFFFFFF << (32 - p) & 0xFFFFFFFF
    return f"{(mask>>24)&255}.{(mask>>16)&255}.{(mask>>8)&255}.{mask&255}"


def _parse_ipaddr(raw, explicit_mask=""):
    """解析 network.<iface>.ipaddr: 返回 (纯IP, 默认掩码)
    支持 '192.168.100.1/24' '10.0.0.1/16' '10.0.0.1'(用显式netmask/默认)
    """
    raw = (raw or "").strip()
    ip = raw
    mask = explicit_mask or ""
    if "/" in raw:
        ip, prefix = raw.split("/", 1)
        mask = _prefix_to_mask(prefix)
    if not mask:
        mask = explicit_mask or "255.255.255.0"
    # 去掉多余 0 (如 10.0.0.1 保持; 但可能带 /24 已去掉)
    return ip, mask


def _list_dhcp_ifaces():
    """列出所有 dhcp 服务接口段 (dhcp.<name>=dhcp)"""
    ifaces = []
    ok, out = system.run(["uci", "show", "dhcp"], timeout=5)
    if not ok:
        return ifaces
    for line in out.splitlines():
        m = re.match(r"dhcp\.([\w\-]+)=dhcp", line)
        if m:
            ifaces.append(m.group(1))
    return ifaces


@router.get("/service")
async def get_dhcp_service():
    """读取 DHCP 池配置(lan)"""
    dattrs = _get_section_attrs(f"dhcp.{SERVICE_IFACE}")
    nattrs = _get_section_attrs(f"network.{SERVICE_IFACE}")
    options = _get_dhcp_options(dattrs)

    ipaddr_raw = nattrs.get("ipaddr") or ""
    explicit_mask = nattrs.get("netmask") or ""
    # 解析 ipaddr: 可能是 192.168.100.1/24 或 10.0.0.1/16 或 10.0.0.1(结合显式netmask)
    ipaddr, defmask = _parse_ipaddr(ipaddr_raw, explicit_mask)

    start = int(dattrs.get("start", "100") or 100)
    limit = int(dattrs.get("limit", "150") or 150)

    # 网关/掩码: 优先用显式 dhcp_option, 否则用 network 默认(跟随 lan)
    gateway = options["3"] or ipaddr
    netmask = options["1"] or defmask
    dns_list = options["6"]
    dns1 = dns_list[0] if dns_list else ""
    dns2 = dns_list[1] if len(dns_list) > 1 else ""

    # 池地址
    mask = _ipv4_to_int(netmask) or 0xFFFFFF00
    start_ip = end_ip = ""
    total = limit if limit else 0
    if ipaddr:
        base = _ipv4_to_int(ipaddr)
        if base is not None:
            net_base = base & mask
            start_ip = _int_to_ipv4(net_base + start)
            end_ip = _int_to_ipv4(net_base + start + limit - 1)
            total = limit

    # 已分配: 静态绑定 host 段数 + 当前租约数
    host_cnt = 0
    ok, out = system.run(["uci", "show", "dhcp"], timeout=5)
    if ok:
        host_cnt = len(re.findall(r"dhcp\.@host\[\d+\]=host", out))
    lease_cnt = 0
    ok, ls = system.run(["cat", "/tmp/dhcp.leases"], timeout=5)
    if ok:
        lease_cnt = len([l for l in ls.splitlines() if l.strip()])
    allocated = host_cnt + lease_cnt

    return {
        "success": True,
        "iface": SERVICE_IFACE,
        "name": SERVICE_IFACE,
        "interface": SERVICE_IFACE,
        "ifaces": _list_dhcp_ifaces(),
        "start": str(start),
        "limit": str(limit),
        "start_ip": start_ip,
        "end_ip": end_ip,
        "netmask": netmask,
        "gateway": gateway,
        "dns1": dns1,
        "dns2": dns2,
        "total": total,
        "host_cnt": host_cnt,
        "lease_cnt": lease_cnt,
        "allocated": allocated,
        "remaining": max(0, total - allocated),
    }


class ServiceIn(BaseModel):
    start: Optional[str] = ""
    end: Optional[str] = ""
    limit: Optional[str] = ""
    dns1: Optional[str] = ""
    dns2: Optional[str] = ""
    gateway: Optional[str] = ""
    netmask: Optional[str] = ""


@router.post("/service")
async def save_dhcp_service(body: ServiceIn):
    """保存 DHCP 池配置: 客户端地址(起始/结束)、网关、掩码、DNS; 改后自动生效"""
    # 客户端地址: 起始 + (结束 或 limit)
    if body.start is not None and body.start != "":
        start = body.start.strip()
        if not start.isdigit():
            raise HTTPException(400, "起始偏移必须是数字")
        if not (1 <= int(start) <= 253):
            raise HTTPException(400, "起始偏移需在 1~253 之间")
        _uci(["set", f"dhcp.{SERVICE_IFACE}.start={start}"])

    limit = None
    if body.limit is not None and body.limit.strip():
        limit = int(body.limit.strip())
    elif body.end is not None and body.end.strip() and body.start is not None and body.start.strip():
        em = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", body.end.strip())
        sm = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", body.start.strip())
        if em and sm and _ipv4_to_int(body.end.strip()) and _ipv4_to_int(body.start.strip()):
            diff = _ipv4_to_int(body.end.strip()) - _ipv4_to_int(body.start.strip()) + 1
            if 1 <= diff <= 254:
                limit = diff
    if limit is not None:
        if not (1 <= limit <= 254):
            raise HTTPException(400, "地址数量需在 1~254 之间")
        _uci(["set", f"dhcp.{SERVICE_IFACE}.limit={limit}"])

    dns1 = (body.dns1 or "").strip() or DEFAULT_DNS1
    dns2 = (body.dns2 or "").strip() or DEFAULT_DNS2
    gateway = (body.gateway or "").strip()
    netmask = (body.netmask or "").strip() or "255.255.255.0"

    # 校验 IP 格式
    for label, v in (("网关", gateway), ("首选DNS", dns1), ("备选DNS", dns2)):
        if v and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v):
            raise HTTPException(400, f"{label} 格式非法")
    if netmask and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", netmask):
        raise HTTPException(400, "子网掩码格式非法")

    _rewrite_options(gateway, netmask, dns1, dns2)

    _uci(["commit", "dhcp"])
    try:
        system.run(["/etc/init.d/dnsmasq", "restart"], timeout=15)
    except Exception as e:
        log.warning(f"dnsmasq restart 失败: {e}")
    log.info(f"保存 DHCP 服务(lan): start={body.start} limit={limit} gw={gateway} mask={netmask} dns={dns1},{dns2}")
    return {"success": True, "message": "DHCP 服务配置已保存并生效"}


def _rewrite_options(gateway, netmask, dns1, dns2):
    """重写 dhcp.lan.dhcp_option: option 1(掩码) / 3(网关) / 6(DNS)"""
    _uci(["delete", f"dhcp.{SERVICE_IFACE}.dhcp_option"])
    if netmask:
        _uci(["add_list", f"dhcp.{SERVICE_IFACE}.dhcp_option=1,{netmask}"])
    if gateway:
        _uci(["add_list", f"dhcp.{SERVICE_IFACE}.dhcp_option=3,{gateway}"])
    if dns1:
        _uci(["add_list", f"dhcp.{SERVICE_IFACE}.dhcp_option=6,{dns1}"])
    if dns2:
        _uci(["add_list", f"dhcp.{SERVICE_IFACE}.dhcp_option=6,{dns2}"])


@router.post("/service/restart")
async def restart_dhcp_service():
    """强制刷新 DHCP: 清空租约 + 彻底重启网络(netifd), 让所有客户端重新发起 DHCP(会短暂断网)"""
    try:
        # 1. 停 dnsmasq(避免刷新接口时继续服务旧租约)
        system.run(["/etc/init.d/dnsmasq", "stop"], timeout=10)
        # 2. 清空租约文件, 让服务端忘掉旧租约
        system.run(["rm", "-f", "/tmp/dhcp.leases"], timeout=5)
        # 3. 彻底重启网络(netifd): 重建 lan/wan 所有接口, 设备感知网关失联+链路变化,
        #    效果接近路由器重启 -> 所有客户端重新发起 DHCP
        system.run(["/etc/init.d/network", "restart"], timeout=60)
        # 等待网络接口恢复后 dnsmasq 也随之起(由 network 触发)
        import time as _t
        _t.sleep(5)
        # 3.5 清空邻居/ARP 缓存(旧 IP 记录全部失效), 让设备重新 DHCP 后只保留新 IP 的 ARP
        #    避免“所有在线设备”列表残留设备的旧 IP/过期条目
        lan_dev = _get_lan_phy_dev() or "lan"
        # ip neigh flush all 需要 dev; 分 dev 清空(忽略报错)
        for c in (
            ["ip", "neigh", "flush", "all"],
            ["ip", "neigh", "flush", "dev", lan_dev],
        ):
            try:
                system.run(c, timeout=8)
            except Exception:
                pass
        try:
            system.run(["ip", "route", "flush", "cache"], timeout=8)
        except Exception:
            pass
        # 4. 重新启动 dnsmasq
        system.run(["/etc/init.d/dnsmasq", "start"], timeout=15)
        log.info("强制刷新 DHCP: 已清租约+重启网络+清ARP, 客户端将重新获取IP(仅新IP)")
        return {"success": True, "message": "已强制刷新: 所有客户端将重新获取 IP(短暂断网)", "detail": ""}
    except Exception as e:
        log.error(f"强制刷新 DHCP 失败: {e}")
        # 兜底: 确保 dnsmasq 恢复运行
        system.run(["/etc/init.d/dnsmasq", "start"], timeout=15)
        return {"success": False, "message": f"强制刷新失败: {e}", "detail": ""}
