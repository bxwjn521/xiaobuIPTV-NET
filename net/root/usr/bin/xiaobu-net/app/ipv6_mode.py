"""小布的网络设置 - IPv6 模式切换(移植自 iStoreOS luci-app-systools 的 ipv6.run)

提供 5 档 IPv6 模式一键切换(pd / nat / relay / half / off), 逻辑忠实移植自
/usr/share/systools/ipv6.run (Copyright (C) 2025 iStoreOS, jjm2473@gmail.com),
改以 Python + uci 命令实现, 便于本项目后端调用。

模式说明:
  pd    : PD 模式 (从 WAN 的 PD 前缀划 /60 给 LAN, odhcpd 下发, 推荐)
  nat   : NAT6 模式 (ULA + ip6tables masquerading 伪装上网, 适合运营商无 PD)
  relay : 中继模式 (odhcpd 透传上游 RA, 局域网直接拿运营商前缀)
  half  : 半 IPv6 (仅路由器本身有 IPv6, 不下发给内网)
  off   : 关闭 IPv6

依赖:
  nat 模式需要 kmod-ipt-nat6 + firewall.nat6 脚本(随本项目安装, 路径见 NAT6_PATH);
  pd/relay/half 仅依赖 odhcpd + dnsmasq(OpenWrt 自带)。
"""
import re
import os
from fastapi import APIRouter, Body
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("ipv6_mode")
router = APIRouter()

# ==================================================================
# 常量
# ==================================================================
LEVEL_PD = "pd"
LEVEL_RELAY = "relay"
LEVEL_NAT = "nat"
LEVEL_HALF = "half"
LEVEL_OFF = "off"

MODE_SERVER = "server"
MODE_RELAY = "relay"
MODE_CLIENT = "client"
MODE_DISABLE = "disable"

FROM_PD = "pd"
FROM_ULA = "ula"
FROM_NONE = "none"

# firewall.nat6 脚本路径(随本项目打包安装到 /usr/share/xiaobu-net/, 不依赖 systools)
NAT6_PATH = "/usr/share/xiaobu-net/firewall.nat6"
KMOD_NAT6 = "kmod-ipt-nat6"

# 5 档模式的前端展示(名称 + 说明), 前端据此渲染选项容器
MODES = [
    {
        "key": LEVEL_PD,
        "name": "PD 模式",
        "desc": "启用 IPv6: 从 WAN 的 PD 前缀划 /60 给局域网, odhcpd 下发全局地址(推荐)",
        "need_kmod": False,
    },
    {
        "key": LEVEL_NAT,
        "name": "NAT6 模式",
        "desc": "启用 IPv6: 用 ULA 前缀 + ip6tables masquerading 伪装上网, 适合运营商不分配 PD 前缀",
        "need_kmod": True,
    },
    {
        "key": LEVEL_RELAY,
        "name": "中继模式",
        "desc": "启用 IPv6: odhcpd 透传上游 RA, 局域网直接获取运营商前缀地址",
        "need_kmod": False,
    },
    {
        "key": LEVEL_HALF,
        "name": "半 IPv6",
        "desc": "仅路由器本身启用 IPv6, 不下发给内网设备",
        "need_kmod": False,
    },
    {
        "key": LEVEL_OFF,
        "name": "关闭 IPv6",
        "desc": "关闭 IPv6: 同时勾选 DNS 的『过滤 IPv6 AAAA 记录』",
        "need_kmod": False,
    },
]


def _run(args, timeout=10):
    return system.run(args, timeout=timeout)


def _run_sh(cmd, timeout=10):
    return system.run_shell(cmd, timeout=timeout)


# ==================================================================
# IPv6 NAT 开关 (firewall.nat6 脚本)
# ==================================================================
def ipv6_enable_nat():
    """启用 NAT6: 加载 firewall.nat6 include 脚本 + 打开 lan 区 masq6."""
    _run(["uci", "-q", "set", "network.wan6.sourcefilter=0"])
    _run(["uci", "-q", "delete", "firewall.nat6"])
    _run(["uci", "-q", "set", "firewall.nat6=include"])
    _run(["uci", "-q", "set", "firewall.nat6.path", NAT6_PATH])
    _run(["uci", "-q", "set", "firewall.nat6.reload", "1"])
    _run(["uci", "-q", "set", "firewall.nat6.fw4_compatible", "0"])
    _run(["uci", "-q", "set", "firewall.@zone[1].masq6", "1"])
    _run(["uci", "-q", "set", "firewall.@zone[1].masq6_privacy", "0"])
    _run(["uci", "commit", "firewall"])
    _run(["/etc/init.d/firewall", "reload"])


def ipv6_disable_nat():
    """关闭 NAT6(仅在之前由本项目开启过时才清理)."""
    ok, out = _run(["uci", "-q", "get", "firewall.nat6.reload"])
    if ok and out == "1":
        _run(["uci", "-q", "delete", "network.wan6.sourcefilter"])
        _run(["uci", "-q", "delete", "firewall.@zone[1].masq6"])
        _run(["uci", "-q", "delete", "firewall.nat6"])
        _run(["uci", "commit", "firewall"])
        _run(["/etc/init.d/firewall", "reload"])


# ==================================================================
# LAN 侧地址来源 (pd / ula / none)
# ==================================================================
def ipv6_set_lan_addr(addr, ndp_bug=False):
    _run(["uci", "-q", "del", "network.lan.delegate"])
    _run(["uci", "-q", "del", "network.lan.ip6class"])
    if addr == FROM_PD:
        _run(["uci", "-q", "set", "network.lan.ip6assign=60"])
        if ndp_bug:
            for c in ("wan6", "wan_6", "wan"):
                _run(["uci", "-q", "add_list", f"network.lan.ip6class={c}"])
    elif addr == FROM_ULA:
        _run(["uci", "-q", "set", "network.lan.ip6assign=60"])
        if ndp_bug:
            _run(["uci", "-q", "add_list", "network.lan.ip6class=local"])
    elif addr == FROM_NONE:
        _run(["uci", "-q", "del", "network.lan.ip6assign"])


# ==================================================================
# LAN 侧下发模式 (server / relay / disable)
# ==================================================================
def ipv6_set_lan_mode(mode):
    if mode == MODE_CLIENT:
        # 原 shell: uci batch 设置 lan6 为 dhcpv6 客户端(逐条执行, 避开 heredoc)
        _run(["uci", "-q", "set", "network.lan6=interface"])
        _run(["uci", "-q", "del", "network.lan6.auto"])
        _run(["uci", "-q", "set", "network.lan6.proto=dhcpv6"])
        _run(["uci", "-q", "set", "network.lan6.device=@lan"])
    else:
        _run(["uci", "-q", "set", "network.lan6.auto=0"])

    if mode == MODE_SERVER:
        _run(["uci", "-q", "set", "dhcp.lan.dhcpv6=server"])
        _run(["uci", "-q", "set", "dhcp.lan.ra=server"])
        _run(["uci", "-q", "del", "dhcp.lan.ra_slaac"])
        _run(["uci", "-q", "del", "dhcp.lan.ra_flags"])
        _run(["uci", "-q", "add_list", "dhcp.lan.ra_flags=managed-config"])
        _run(["uci", "-q", "add_list", "dhcp.lan.ra_flags=other-config"])
        _run(["uci", "-q", "del", "dhcp.lan.ndp"])
    elif mode == MODE_RELAY:
        _run(["uci", "-q", "set", "dhcp.lan.ra=relay"])
        _run(["uci", "-q", "del", "dhcp.lan.ra_slaac"])
        _run(["uci", "-q", "del", "dhcp.lan.ra_flags"])
        _run(["uci", "-q", "set", "dhcp.lan.dhcpv6=relay"])
        _run(["uci", "-q", "set", "dhcp.lan.ndp=relay"])
    else:
        for k in ("ra", "ra_slaac", "ra_flags", "dhcpv6", "ndp"):
            _run(["uci", "-q", "del", f"dhcp.lan.{k}"])


# ==================================================================
# WAN 侧 relay (PPPoE→wan, DHCP→wan6)
# ==================================================================
def ipv6_set_wan_relay(relay_src):
    for iface in ("wan", "wan6"):
        if iface == relay_src:
            _run(["uci", "-q", "set", f"dhcp.{iface}=dhcp"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.interface={iface}"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.ignore=1"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.master=1"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.ra=relay"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.dhcpv6=relay"])
            _run(["uci", "-q", "set", f"dhcp.{iface}.ndp=relay"])
        else:
            for k in ("master", "ra", "dhcpv6", "ndp"):
                _run(["uci", "-q", "del", f"dhcp.{iface}.{k}"])


# ==================================================================
# 探测
# ==================================================================
def is_lan_gateway():
    """LAN 直连运营商上行(非标准出口) -> 走 lan6=dhcpv6 客户端."""
    ok, out = _run(["uci", "-q", "get", "network.lan.defaultroute"])
    if ok and out == "0":
        return False
    ok, proto = _run(["uci", "-q", "get", "network.lan.proto"])
    if not ok:
        return False
    if proto == "dhcp":
        return True
    if proto != "static":
        return False
    ok, gw = _run(["uci", "-q", "get", "network.lan.gateway"])
    return bool(ok and gw)


def is_wan_pppoe():
    ok, proto = _run(["uci", "-q", "get", "network.wan.proto"])
    return bool(ok and proto == "pppoe")


def _odhcpd_ndp_bug():
    """odhcpd 版本 <2025 需 NDP 补丁(ip6class)."""
    try:
        ctrl = "/usr/lib/opkg/info/odhcpd-ipv6only.control"
        if not os.path.exists(ctrl):
            return False
        with open(ctrl) as f:
            m = re.search(r"Version:\s*(\d+)", f.read())
        if not m:
            return False
        return int(m.group(1)) < 2025
    except Exception:
        return False


# ==================================================================
# 核心: 应用指定模式 (忠实移植 ipv6.run 的 level 分支)
# ==================================================================
def apply_mode(level):
    if level not in (LEVEL_PD, LEVEL_NAT, LEVEL_RELAY, LEVEL_HALF, LEVEL_OFF):
        return {"success": False, "message": f"未知模式: {level}"}

    log.info(f"应用 IPv6 模式: {level}")
    ndp_bug = _odhcpd_ndp_bug()

    # ---- nat 依赖检查(缺 kmod 不自动装, 提示先安装, 守铁律) ----
    if level == LEVEL_NAT and not _kmod_nat6_installed():
        return {
            "success": False,
            "message": f"NAT6 模式需要内核模块 {KMOD_NAT6}, 尚未安装。"
                       f"请在终端执行: opkg install {KMOD_NAT6} 后重试(本项目安装脚本会自动安装)。",
        }

    # ---- NAT 开关 ----
    if level == LEVEL_NAT:
        ipv6_enable_nat()
    else:
        ipv6_disable_nat()

    # ---- DNS: off -> 过滤AAAA; 其他 -> 取消过滤 ----
    if level == LEVEL_OFF:
        _run(["uci", "-q", "set", "dhcp.@dnsmasq[0].filter_aaaa=1"])
    else:
        _run(["uci", "-q", "del", "dhcp.@dnsmasq[0].filter_aaaa"])

    # ---- 地址服务(核心分支) ----
    if level == LEVEL_OFF:
        ipv6_set_lan_mode(MODE_DISABLE)
        ipv6_set_lan_addr(FROM_NONE, ndp_bug)
        ipv6_set_wan_relay("none")
        _run(["uci", "-q", "set", "network.wan.ipv6=0"])
        _run(["uci", "-q", "set", "network.wan6.auto=0"])
    else:
        if is_lan_gateway():
            log.info("Single-Port Router (LAN Gateway) mode")
            ipv6_set_lan_mode(MODE_CLIENT)
            ipv6_set_lan_addr(FROM_NONE, ndp_bug)
        else:
            if is_wan_pppoe():
                log.info("PPPoE mode")
                _run(["uci", "-q", "del", "network.wan.ipv6"])
                ipv6_set_wan_relay("wan")
            else:
                log.info("DHCP-Client mode")
                _run(["uci", "-q", "del", "network.wan6.auto"])
                ipv6_set_wan_relay("wan6")

            if level in (LEVEL_PD, LEVEL_NAT):
                ipv6_set_lan_mode(MODE_SERVER)
            elif level == LEVEL_RELAY:
                ipv6_set_lan_mode(MODE_RELAY)
            else:  # half
                ipv6_set_lan_mode(MODE_DISABLE)

            if level == LEVEL_PD:
                ipv6_set_lan_addr(FROM_PD, ndp_bug)
            elif level == LEVEL_NAT:
                ipv6_set_lan_addr(FROM_ULA, ndp_bug)
            else:
                ipv6_set_lan_addr(FROM_NONE, ndp_bug)

            if level == LEVEL_NAT:
                _run(["uci", "-q", "set", "dhcp.lan.ra_default=2"])
            else:
                _run(["uci", "-q", "del", "dhcp.lan.ra_default"])

    # ---- 提交 + 重载 ----
    _run(["uci", "commit", "dhcp"])
    _run(["uci", "commit", "network"])
    _run(["/etc/init.d/odhcpd", "reload"])
    _run(["/etc/init.d/dnsmasq", "reload"])
    _run(["/etc/init.d/network", "reload"])

    log.info("IPv6 模式应用完成")
    return {"success": True, "message": f"已应用 IPv6 模式: {_display_name(level)}"}


def _kmod_nat6_installed():
    ok, out = _run(["opkg", "list-installed"])
    return ok and KMOD_NAT6 in out


def _display_name(level):
    for m in MODES:
        if m["key"] == level:
            return m["name"]
    return level


# ==================================================================
# 当前模式检测(依据 uci 状态反推, 供前端展示当前档位)
# ==================================================================
def detect_current_mode():
    """读 uci 推断当前 IPv6 模式, 返回 key 或 None(无法确定).

    规则(与 ipv6.run 写入状态对应):
      off : wan.ipv6=0 且 filter_aaaa=1
      nat : firewall.nat6.reload=1 且 lan ra_default=2
      pd  : lan ip6assign=60 且 dhcp.lan.ra=server
      relay: dhcp.lan.ra=relay
      half: wan 启用但 lan 无 ra(不下发)
    """
    _, f_aaaa = _run(["uci", "-q", "get", "dhcp.@dnsmasq[0].filter_aaaa"])
    _, wan6 = _run(["uci", "-q", "get", "network.wan.ipv6"])
    _, nat6 = _run(["uci", "-q", "get", "firewall.nat6.reload"])
    _, ra_default = _run(["uci", "-q", "get", "dhcp.lan.ra_default"])
    _, ra = _run(["uci", "-q", "get", "dhcp.lan.ra"])
    _, assign = _run(["uci", "-q", "get", "network.lan.ip6assign"])

    if f_aaaa == "1" and wan6 == "0":
        return LEVEL_OFF
    if nat6 == "1" and ra_default == "2":
        return LEVEL_NAT
    if ra == "relay":
        return LEVEL_RELAY
    if ra == "server" and assign == "60":
        return LEVEL_PD
    if ra in ("", None) and assign in ("", None):
        # 无法精确区分 half/未配置; 若 wan 仍开 IPv6 则视为 half
        if wan6 in ("", None):
            return None
    return None


# ==================================================================
# 路由
# ==================================================================
@router.get("/options")
async def ipv6_options():
    """返回 5 档模式选项(供前端渲染)."""
    return {"success": True, "data": MODES}


@router.get("/status")
async def ipv6_status():
    """当前生效模式."""
    return {"success": True, "data": {"mode": detect_current_mode()}}


class ModeIn(BaseModel):
    mode: str


@router.post("/mode")
async def ipv6_apply(body: ModeIn):
    """应用指定 IPv6 模式. body: {"mode": "pd|nat|relay|half|off"}"""
    return apply_mode(body.mode)
