"""小布的网络设置 - 访问光猫
功能: 让 LAN 侧客户端能访问光猫管理网段(如 192.168.0.1)。
方案: 在光猫网段所在物理口上安排一个同网段地址作伪装源, 加 SNAT(源伪装) + 转发放行。
- 生效: 加地址 + SNAT + fw4 forward 放行, 并持久化记录(active=true)
- 恢复: 按记录精确删除规则, 清除 active(不再自动注入)
- 重启: 启动时若 active=true 自动重放; 周期 auto_heal 防丢
"""
import json
import os
import re
import threading
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .config import DATA_DIR
from .logger import get_logger

log = get_logger("lanmodem")
router = APIRouter()

RECORD_FILE = Path(DATA_DIR) / "lan_modem.json"
_inject_lock = threading.Lock()


# ==================================================================
# 工具
# ==================================================================
def _run(args, timeout=8):
    ok, out = system.run(args, timeout=timeout)
    return ok, (out or "")


def _run_shell(cmd, timeout=8):
    ok, out = system.run_shell(cmd, timeout=timeout)
    return ok, (out or "")


def _ip_to_cidr(ip, prefix=24):
    """IP + 前缀 -> 网段CIDR. 192.168.0.1/24 -> 192.168.0.0/24"""
    try:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return ""
    except (ValueError, AttributeError):
        return ""
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    n = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    net = n & mask
    return ".".join(str((net >> (8 * (3 - i))) & 0xFF) for i in range(4)) + f"/{prefix}"


def _normalize_ip(s):
    s = (s or "").strip().rstrip("/\d+" if False else "")
    s = re.sub(r"/\d+$", "", s.strip())
    return s if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s) else None


def _iface_ipv4(name):
    ok, out = _run_shell(f"ip -4 addr show dev {name} 2>/dev/null | grep -oE 'inet [0-9.]+/'")
    return [l.split()[1].rstrip("/") for l in out.splitlines() if l.strip()] if ok else []


def _addr_on_iface(iface, ip):
    return ip in _iface_ipv4(iface)


def _iface_exists(name):
    ok, out = _run_shell(f"ls /sys/class/net/{name} 2>/dev/null")
    return ok and bool(out.strip())


def _lan_device():
    ok, o = _run(["uci", "get", "network.lan.device"])
    if ok and o.strip():
        return o.strip()
    ok, out = _run_shell("ip -4 addr show 2>/dev/null | grep -oE 'inet [0-9.]+/'")
    if ok:
        for line in out.splitlines():
            a = line.split()[1].rstrip("/")
            if a.endswith(".1"):
                d = _run_shell(f"ip -4 addr show 2>/dev/null | grep -B3 '{a}/' | grep -oE '^[0-9]+: [a-z0-9]' | head -1")
                if d[0] and d[1].strip():
                    return d[1].strip().split(": ")[1].split()[0]
    return None


def _lan_fw_if():
    return _lan_device() or "eth"


def _is_virtual_device(name):
    return name.startswith(("docker", "br-", "dummy", "gre", "tunl", "sit", "erspan",
                            "ip6", "siit", "teql", "tun", "tap", "veth", "lo", "bonding",
                            "ppp", "dheth", "wlan", "phy"))


def _main_wan_device():
    ok, out = _run_shell("ip route show default 2>/dev/null | grep -oE 'dev \\S+' | head -1")
    if ok and out.strip():
        return out.strip().split()[1]
    for ifname in ("wan", "wan1", "wan2", "PPPOE", "pppoe"):
        ok, o = _run(["uci", "get", f"network.{ifname}.device"])
        if ok and o.strip():
            return o.strip()
    return None


def _resolve_phys(dev):
    """把 PPPoE / DHCP 等虚接口解析到底层物理口(便于加地址/放行).

    旧实现调用的是 `ubus call network.interface status`(缺少接口名), 该命令必然
    报 Invalid argument, 导致 PPPoE 永远解析失败, 伪装地址被加到 pppoe-PPPOE
    (点对点隧道)上, 光猫永远不可达。
    现在:
      1) pppoe-<uci名> -> uci get network.<uci名>.device
      2) 通用回退: ubus call network.interface dump, 按 l3_device 反查 device
    """
    if not dev:
        return dev
    if not dev.startswith(("ppp", "dheth")):
        return dev

    # 1) PPPoE: pppoe-PPPOE -> network.PPPOE.device (本机为 eth2)
    name = ""
    if dev.startswith("pppoe-"):
        name = dev[len("pppoe-"):]
    if name:
        ok, o = _run(["uci", "get", f"network.{name}.device"])
        if ok and o.strip() and _iface_exists(o.strip()):
            return o.strip()
        ok, o = _run(["uci", "get", f"network.{name}.ifname"])
        if ok and o.strip():
            cand = o.strip().split()[0]
            if _iface_exists(cand):
                return cand

    # 2) 通用回退: ubus dump, 找 l3_device == dev 的接口, 取其 device
    ok, out = _run_shell("ubus call network.interface dump 2>/dev/null")
    if ok and out.strip():
        try:
            data = json.loads(out)
            for it in data.get("interface", []) or []:
                l3 = (it.get("l3_device") or "").strip()
                phys = (it.get("device") or "").strip()
                if l3 == dev and phys and _iface_exists(phys):
                    return phys
        except Exception:
            pass
    return dev


def _iface_role(name, default):
    """接口角色: main=主上网(默认路由出口/可外网访问), iptv=IPTV专用(不可上网+运营商IPTV格式DHCP地址), other=其他."""
    if name == default:
        return "main"
    ipv4 = _iface_ipv4(name)
    if not ipv4:
        return "other"
    # 非默认路由口: 试外网连通(从该接口 ping 公网DNS)
    ok, _ = _run_shell(f"ping -I {name} -c 1 -W 1 -q 223.5.5.5 >/dev/null 2>&1")
    if ok:
        return "main"
    # 不可上网 + 运营商IPTV格式DHCP地址(10.x 大内网段) → IPTV专用口
    for ip in ipv4:
        if ip.startswith("10."):
            return "iptv"
    return "other"


# ==================================================================
# 记录 (持久化 active / 参数)
# ==================================================================
def _record():
    try:
        if RECORD_FILE.exists():
            return json.loads(RECORD_FILE.read_text())
    except Exception:
        pass
    return {}


def _save_record(rec):
    RECORD_FILE.parent.mkdir(parents=True, exist_ok=True)
    RECORD_FILE.write_text(json.dumps(rec, ensure_ascii=False, indent=2))
    return rec


# ==================================================================
# 规则: SNAT 表 (xiaobu_snat, fw4 reload 不清) + fw4 forward 放行
# ==================================================================
def _ensure_snat_table():
    _run_shell("nft add table inet xiaobu_snat 2>/dev/null")
    _run_shell('nft add chain inet xiaobu_snat post "{ type nat hook postrouting priority srcnat; policy accept; }" 2>/dev/null')
    ok, _ = _run_shell("nft list table inet xiaobu_snat 2>/dev/null")
    return ok


def _lan_ipaddr():
    """读取 LAN 接口主地址(不含掩码). 用于防止误删 LAN 地址。"""
    ok, o = _run(["uci", "get", "network.lan.ipaddr"])
    return (o or "").strip().split("/")[0] if ok else ""


def _cleanup_stray_src_ip(iface, src_ip):
    """清理非目标接口上残留的同名 src_ip.

    背景: 用户把访问光猫接口从 A 改到 B 后, 旧接口上的地址不会被删除,
    残留的同一 IP 会导致内核把组播加入(IGMP join)等请求路由到错误接口
    (实测: eth1 残留 192.168.0.54 导致 udpxy 的 IGMP 从 pppoe 发出, 组播收不到).
    应用规则时先清掉非目标接口上的同名地址, 保证只有目标接口持有该 IP.
    iface 为空字符串时表示"清理所有接口"(用于停用时彻底清除).

    安全保护(重大事故): 如果 src_ip 恰好等于 LAN 主地址(network.lan.ipaddr),
    绝不执行 ip addr del —— 那会把 br-lan 的地址删掉, 整个 LAN 失去 IP,
    表现为 DHCP 拿不到地址、静态 IP 也进不去, 只能重置系统。
    """
    try:
        lan_ip = _lan_ipaddr()
        if lan_ip and src_ip == lan_ip:
            log.error(f"访问光猫: 伪装地址 {src_ip} 等于 LAN 主地址, 拒绝清理(避免删掉 LAN IP)")
            return
        ok, out = _run_shell("ip -4 addr show 2>/dev/null")
        if not ok or not out:
            return
        for line in out.splitlines():
            m = re.match(r"^\d+:\s+([A-Za-z0-9_.\-]+):", line)
            if not m:
                continue
            dev = m.group(1)
            if dev == "lo" or (iface and dev == iface):
                continue
            if _addr_on_iface(dev, src_ip):
                ok2, _ = _run_shell(f"ip addr del {src_ip}/24 dev {dev}")
                if ok2:
                    log.info(f"访问光猫: 清理残留地址 {src_ip}/24 dev {dev}")
    except Exception as e:
        log.error(f"访问光猫: 清理残留地址异常: {e}")


def _ensure_src_ip(iface, src_ip):
    """确保伪装源地址加到接口(幂等)."""
    if _addr_on_iface(iface, src_ip):
        return True
    return _run_shell(f"ip addr add {src_ip}/24 dev {iface}")[0]


def _remove_src_ip(iface, src_ip):
    if _addr_on_iface(iface, src_ip):
        _run_shell(f"ip addr del {src_ip}/24 dev {iface}")


def _snat_rule_exists(lan_cidr, src_ip, modem_cidr, iface=None):
    ok, out = _run_shell("nft -a list chain inet xiaobu_snat post 2>/dev/null")
    if not ok:
        return False
    for line in (out or "").splitlines():
        if (f"ip saddr {lan_cidr}" in line and f"ip daddr {modem_cidr}" in line
                and f"snat ip to {src_ip}" in line):
            # 指定 iface 时, 必须出口接口也匹配; 否则视为"旧规则"(如绑在 pppoe 上)
            if iface and f'oifname "{iface}"' not in line:
                continue
            return True
    return False


def _ensure_snat(lan_cidr, src_ip, modem_cidr, iface):
    if _snat_rule_exists(lan_cidr, src_ip, modem_cidr, iface):
        return True
    # 先清掉同一源地址的旧规则: 从 pppoe-PPPOE 切到物理口时, 旧规则仍绑在 pppoe 上,
    # 旧逻辑只按 saddr/daddr/src 判断"已存在", 会误以为规则已就绪而不添加, 结果不通。
    _remove_snat(lan_cidr, src_ip, modem_cidr)
    _run_shell(
        f'nft add rule inet xiaobu_snat post ip saddr {lan_cidr} ip daddr {modem_cidr}'
        f' oifname "{iface}" counter snat ip to {src_ip}'
    )
    return _snat_rule_exists(lan_cidr, src_ip, modem_cidr, iface)


def _remove_snat(lan_cidr, src_ip, modem_cidr):
    ok, out = _run_shell("nft -a list chain inet xiaobu_snat post 2>/dev/null")
    if not ok:
        return
    for line in (out or "").splitlines():
        if f"ip saddr {lan_cidr}" in line and f"snat ip to {src_ip}" in line:
            m = re.search(r"handle (\d+)", line)
            if m:
                _run_shell(f"nft delete rule inet xiaobu_snat post handle {m.group(1)}")


def _fw4_fwd_exists(iface):
    """fw4 forward 链是否已有 LAN→接口 放行."""
    lan = _lan_fw_if()
    ok, out = _run_shell("nft -a list chain inet fw4 forward 2>/dev/null")
    if not ok:
        return False
    for line in (out or "").splitlines():
        if (f'iifname "{lan}"' in line and f'oifname "{iface}"' in line
                and "accept" in line):
            return True
    return False


_FW_COMMENT = "xiaobu-modem-access"


def _ensure_fw4_fwd(iface):
    """fw4 forward 链加 LAN→接口 放行(幂等). 实测唯一有效: 直接 nft 到 fw4 forward 链头.
    不能用 uci rule(不支持 oifname) 或 mangle(accept 不保证 filter 放行).
    新规则带 comment, 停用时只删自己的规则, 避免误删项目1/其他项目的放行规则。"""
    lan = _lan_fw_if()
    if not (lan and iface):
        return False
    if _fw4_fwd_exists(iface):
        return True
    return _run_shell(
        f'nft insert rule inet fw4 forward iifname "{lan}" oifname "{iface}" '
        f'counter accept comment "{_FW_COMMENT}"'
    )[0]


def _remove_fw4_fwd(iface=None):
    """删 fw4 forward 里的 LAN→接口 放行.
    优先只删本项目带 comment 的规则; 同时兼容旧版本无 comment 的规则
    (旧规则没有标记, 只能按 iifname+oifname 匹配, 且限定本次记录里的 iface)."""
    lan = _lan_fw_if()
    ok, out = _run_shell("nft -a list chain inet fw4 forward 2>/dev/null")
    if not ok:
        return
    for line in (out or "").splitlines():
        if "iifname" not in line or "oifname" not in line or "accept" not in line:
            continue
        ours = _FW_COMMENT in line
        legacy = (not ours and iface and f'iifname "{lan}"' in line
                  and f'oifname "{iface}"' in line)
        if not (ours or legacy):
            continue
        m = re.search(r"handle (\d+)", line)
        if m and m.group(1).isdigit():
            _run_shell(f"nft delete rule inet fw4 forward handle {m.group(1)}")


def _rules_present(rec):
    """所有规则/地址是否齐全."""
    iface = rec.get("iface") or ""
    lan_cidr = rec.get("lan_cidr") or ""
    modem_cidr = rec.get("modem_cidr") or ""
    src_ip = rec.get("src_ip") or ""
    if not (iface and lan_cidr and modem_cidr and src_ip):
        return False
    if not _addr_on_iface(iface, src_ip):
        return False
    if not _fw4_fwd_exists(iface):
        return False
    return _snat_rule_exists(lan_cidr, src_ip, modem_cidr, iface)


def _apply(rec):
    """注入全部规则(幂等). 返回 (ok, msg)."""
    iface = rec.get("iface") or ""
    lan_cidr = rec.get("lan_cidr") or ""
    modem_cidr = rec.get("modem_cidr") or ""
    src_ip = rec.get("src_ip") or ""
    if not (iface and lan_cidr and modem_cidr and src_ip):
        return False, "记录不完整"
    if not _iface_exists(iface):
        return False, f"接口 {iface} 不存在"
    # 先清理其他接口上的残留同名地址(改接口后旧地址不删会带偏组播/路由), 再确保目标接口地址
    _cleanup_stray_src_ip(iface, src_ip)
    if not _ensure_src_ip(iface, src_ip):
        return False, f"添加地址失败({src_ip} -> {iface})"
    if not _ensure_snat_table():
        return False, "初始化 SNAT 表失败"
    if not _ensure_snat(lan_cidr, src_ip, modem_cidr, iface):
        return False, "添加 SNAT 失败"
    if not _ensure_fw4_fwd(iface):
        return False, "添加 fw4 放行失败"
    return True, "已生效"


def _teardown(rec):
    """删除全部规则(幂等). 返回错误列表."""
    errors = []
    iface = rec.get("iface") or ""
    lan_cidr = rec.get("lan_cidr") or ""
    modem_cidr = rec.get("modem_cidr") or ""
    src_ip = rec.get("src_ip") or ""
    if lan_cidr and modem_cidr and src_ip:
        _remove_snat(lan_cidr, src_ip, modem_cidr)
    _remove_fw4_fwd(iface)
    if src_ip:
        # 清理所有接口上的同 IP(记录里的 iface 可能已经换过, 只删当前 iface 会留残留)
        _cleanup_stray_src_ip("", src_ip)
    return errors


# ==================================================================
# 启动重放 / 自愈
# ==================================================================
def apply_on_start():
    """项目启动: 若 active=true 且规则缺失, 自动重放."""
    try:
        rec = _record()
        if not rec.get("active"):
            return
        if _rules_present(rec):
            return
        _apply(rec)
        log.info(f"访问光猫: 启动自动注入({rec.get('lan_cidr')}->{rec.get('iface')})")
    except Exception as e:
        log.error(f"访问光猫启动注入异常: {e}")


_AUTO_HEAL_INTERVAL = 30
_heal_started = False
_heal_thread = None


def _inject_if_needed():
    try:
        rec = _record()
        if not rec.get("active"):
            return True
        if _rules_present(rec):
            return True
        ok, msg = _apply(rec)
        if ok:
            log.info(f"访问光猫自动兑底: 已补回规则({rec.get('lan_cidr')}->{rec.get('iface')})")
        return ok
    except Exception as e:
        log.error(f"访问光猫自动兑底异常: {e}")
        return False


def _auto_heal_loop():
    while True:
        try:
            _inject_if_needed()
        except Exception:
            pass
        time.sleep(_AUTO_HEAL_INTERVAL)


def start_auto_heal():
    global _heal_started, _heal_thread
    if _heal_started:
        return
    _heal_started = True
    _heal_thread = threading.Thread(target=_auto_heal_loop, daemon=True, name="modem-auto-heal")
    _heal_thread.start()
    log.info("访问光猫自动兑底线程已启动(每30秒)")


# ==================================================================
# API
# ==================================================================
def _auto_lan_cidr():
    dev = _lan_device()
    ok, out = _run_shell(f"ip -4 -o addr show dev {dev} 2>/dev/null | grep inet")
    if ok and out.strip():
        # 行如: 2: eth0 inet 192.168.1.1/24 brd ... scope global eth0
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
        if m:
            return _ip_to_cidr(m.group(1), int(m.group(2)))
    return ""


def _pick_src_ip(iface, modem_ip):
    """在接口上安排一个猫网段地址作伪装源; 无则自动挑一个(避开 .1/.255). 返回(ip, added)."""
    modem_cidr = _ip_to_cidr(modem_ip, 24)
    existing = _iface_ipv4(iface)
    for a in existing:
        if _ip_to_cidr(a, 24) == modem_cidr:
            return a, False
    base = (int(modem_ip.split(".")[0]) << 24) | (int(modem_ip.split(".")[1]) << 16) | (int(modem_ip.split(".")[2]) << 8)
    for host in (54, 53, 52, 2, 55, 60, 100, 200):
        cand = ".".join(str((base | host) >> (8 * (3 - i)) & 0xFF) for i in range(4))
        if cand not in existing:
            return cand, True
    return None, False


class ModemEnableIn(BaseModel):
    iface: str = ""
    lan_ip: str = ""
    modem_ip: str = ""


@router.get("/modem/status")
async def modem_status():
    rec = _record()
    enabled = bool(rec.get("active"))
    injected = _rules_present(rec) if enabled else False
    return {"success": True, "data": {"enabled": enabled, "injected": injected, "record": rec}}


@router.get("/modem/ifaces")
async def modem_ifaces():
    """可选物理接口(排除 LAN 主口/虚拟)."""
    lan_dev = _lan_device()
    ifaces = []
    default = _resolve_phys(_main_wan_device() or "") or ""
    ok, out = _run_shell("ls /sys/class/net 2>/dev/null")
    if ok:
        for name in out.split():
            if _is_virtual_device(name) or name == lan_dev:
                continue
            ipv4 = _iface_ipv4(name)
            up = _run_shell(f"cat /sys/class/net/{name}/operstate 2>/dev/null")[1].strip() == "up"
            carrier = _run_shell(f"cat /sys/class/net/{name}/carrier 2>/dev/null")[1].strip() == "1"
            # 只列出已连接(UP)的物理口; DOWN 的口选了也没用, 反而误导
            if not up:
                continue
            ifaces.append({"name": name, "ipv4": ipv4, "up": up, "carrier": carrier,
                           "role": _iface_role(name, default)})
    return {"success": True, "data": ifaces, "default_iface": default, "lan_cidr": _auto_lan_cidr() or ""}


@router.post("/modem/enable")
async def modem_enable(body: ModemEnableIn):
    iface = (body.iface or "").strip()
    modem_ip = _normalize_ip(body.modem_ip)
    if not modem_ip:
        raise HTTPException(400, "请填写猫的实际地址")
    if iface:  # 物理接口可直接用
        pass
    else:
        iface = _resolve_phys(_main_wan_device() or "") or ""
    if not iface or not _iface_exists(iface):
        raise HTTPException(400, f"接口 {iface} 不存在, 请选择物理接口")
    if _is_virtual_device(iface):
        raise HTTPException(400, f"接口 {iface} 是虚拟接口, 请选择光猫所在的物理网口")
    _up = _run_shell(f"cat /sys/class/net/{iface}/operstate 2>/dev/null")[1].strip()
    if _up != "up":
        raise HTTPException(400, f"接口 {iface} 未连接(link down), 请检查网线或选择正确的网口")
    lan_cidr = _auto_lan_cidr() if not (body.lan_ip and _normalize_ip(body.lan_ip)) else _ip_to_cidr(_normalize_ip(body.lan_ip), 24)
    modem_cidr = _ip_to_cidr(modem_ip, 24)
    if not lan_cidr or not modem_cidr:
        raise HTTPException(400, "无法确定 LAN/猫 网段")
    src_ip, _ = _pick_src_ip(iface, modem_ip)
    if not src_ip:
        raise HTTPException(400, f"无法安排 {modem_cidr} 段地址")
    rec = {
        "active": True,
        "iface": iface,
        "lan_ip": body.lan_ip or "",
        "lan_cidr": lan_cidr,
        "modem_ip": modem_ip,
        "modem_cidr": modem_cidr,
        "src_ip": src_ip,
        "src_added": True,
    }
    ok, msg = _apply(rec)
    if not ok:
        _teardown(rec)
        _save_record({**rec, "active": False})
        raise HTTPException(500, msg)
    _save_record(rec)
    log.info(f"访问光猫启用: {lan_cidr}->{iface}({modem_cidr}) 源 {src_ip}")
    return {"success": True, "message": msg, "data": {**rec, "injected": True}}


@router.post("/modem/disable")
async def modem_disable():
    rec = _record()
    if not rec.get("active"):
        return {"success": True, "message": "当前没有生效的访问光猫规则"}
    errors = _teardown(rec)
    _save_record({**rec, "active": False})
    if errors:
        return {"success": False, "message": "部分规则删除失败: " + "; ".join(errors)}
    log.info("访问光猫已停用(规则已删除)")
    return {"success": True, "message": "已删除访问光猫规则"}
