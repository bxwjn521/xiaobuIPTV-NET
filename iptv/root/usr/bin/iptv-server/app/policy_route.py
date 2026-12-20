"""
端口分流（策略路由）功能模块
独立文件，不干扰其他功能
需求：LAN下访问固定IP段的流量走wan2，默认流量走wan1，不与openclash冲突
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import subprocess
import re
import time
import threading

from . import firewall_mgr
from .logger import logger


def _cmd_check(args, timeout=10):
    """执行命令, 返回 (是否成功, 退出码/输出)"""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout or ""
    except Exception:
        return False, ""

router = APIRouter(prefix="/api/policyroute")

# 注: SNAT 已改用 nft 原生(fw4 srcnat 链), 不再使用 iptables 兼容表, 避免触发 OpenWrt 混用警告.

class RouteRule(BaseModel):
    enabled: bool
    ip_range: str
    gateway: str
    table: int = 100
    wan_interface: str = ""   # 每条规则独立选择出口接口(如 PPPOE/IPTV); 空则回退 langx 全局/默认

class PolicyRouteConfig(BaseModel):
    enabled: bool = True
    wan_interface: str = ""   # 兼容保留(旧字段), 新逻辑以每条规则的 wan_interface 为准
    rules: List[RouteRule]

def _network_interfaces():
    """解析 network 里所有接口名(兼容 network.wan=interface / network.wan.type=interface) """
    ifaces = []
    try:
        result = subprocess.run(["uci", "show", "network"], capture_output=True, text=True, timeout=10)
        for line in result.stdout.splitlines():
            line = line.strip()
            if '=interface' not in line:
                continue
            base = line.split('=')[0]
            parts = base.split('.')
            if len(parts) >= 2 and parts[0] == 'network':
                ifname = parts[1].strip()
                if ifname and ifname != 'loopback' and ifname not in ifaces:
                    ifaces.append(ifname)
    except Exception:
        pass
    return ifaces


def get_wan_interfaces():
    """获取出口WAN接口列表. 直接列出所有 network 接口(仅排除 loopback 回环), 不按名称/zone排除.
    这样随意命名接口(PPPOE/IPTV/wan/wan2/公网A/…)都会显示, 换名也不会失效. """
    return _network_interfaces()

def uci_get(section, option):
    """Read UCI config option via command line"""
    try:
        result = subprocess.run(["uci", "get", f"{section}.{option}"], capture_output=True, text=True, timeout=5)
        return result.stdout.strip()
    except Exception:
        return ""

def uci_set(section, option, value):
    """Set UCI config option via command line"""
    try:
        subprocess.run(["uci", "set", f"{section}.{option}={value}"], capture_output=True, timeout=5)
        return True
    except Exception:
        return False

def uci_commit(config_name):
    """Commit UCI changes"""
    try:
        subprocess.run(["uci", "commit", config_name], capture_output=True, timeout=5)
        return True
    except Exception:
        return False

def uci_delete(config_name):
    """Delete entire UCI config"""
    try:
        subprocess.run(["uci", "delete", config_name], capture_output=True, timeout=5)
        return True
    except Exception:
        return False

def uci_add(config_name, section_type):
    """Add new section"""
    try:
        subprocess.run(["uci", "add", config_name, section_type], capture_output=True, timeout=5)
        return True
    except Exception:
        return False

CONFIG_PATH = "/etc/config/policyroute"


def _read_config_file():
    """直接读 /etc/config/policyroute 文件(不依赖uci, 保证读写一致)
    返回 (enabled, wan_interface, rules列表) 或 None(文件不存在)
    """
    import os
    if not os.path.exists(CONFIG_PATH):
        return None
    try:
        with open(CONFIG_PATH, "r") as f:
            content = f.read()
    except Exception:
        return None
    
    enabled = False
    wan_interface = None
    rules = []
    current = None
    in_config = False
    in_rule = False
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("config config"):
            in_config, in_rule = True, False
            continue
        if line.startswith("config rule"):
            current = {"enabled": True, "ip_range": "", "gateway": "", "table": 100, "wan_interface": ""}
            in_rule, in_config = True, False
            rules.append(current)
            continue
        if (in_config or in_rule) and line.startswith("option "):
            rest = line[7:]
            k, _, v = rest.partition(" ")
            v = v.strip().strip("'").strip('"')
            if in_config:
                if k == "enabled":
                    enabled = (v == "1")
                elif k == "wan_interface":
                    wan_interface = v
            elif in_rule and current is not None:
                if k == "enabled":
                    current["enabled"] = (v == "1")
                elif k == "ip_range":
                    current["ip_range"] = v
                elif k == "gateway":
                    current["gateway"] = v
                elif k == "table":
                    try:
                        current["table"] = int(v)
                    except ValueError:
                        pass
                elif k == "wan_interface":
                    current["wan_interface"] = v
    return (enabled, wan_interface, rules)


def _uci_escape(v):
    """转义写入 UCI 文件的值：去掉换行/单引号，避免破坏配置或被注入。"""
    return str(v if v is not None else "").replace("\r", " ").replace("\n", " ").replace("'", "")


def _write_config_file(enabled, wan_interface, rules):
    """直接写 /etc/config/policyroute 文件(完全重建, 无残留)"""
    lines = [""]
    # 保留 config config 段(兼容旧读取), enabled 由『是否有启用规则』派生, wan_interface 保留全局兜底
    lines.append("config config")
    lines.append("\toption enabled '" + ("1" if enabled else "0") + "'")
    if wan_interface:
        lines.append("\toption wan_interface '" + _uci_escape(wan_interface) + "'")
    for r in rules:
        lines.append("")
        lines.append("config rule")
        lines.append("\toption enabled '" + ("1" if r.get("enabled") else "0") + "'")
        lines.append("\toption ip_range '" + _uci_escape(r.get("ip_range", "")) + "'")
        lines.append("\toption gateway '" + _uci_escape(r.get("gateway", "")) + "'")
        lines.append("\toption table '" + str(r.get("table", 100)) + "'")
        lines.append("\toption wan_interface '" + _uci_escape(r.get("wan_interface", "")) + "'")
    lines.append("")
    with open(CONFIG_PATH, "w") as f:
        f.write("\n".join(lines))


def get_config():
    """读取配置 - 直接读文件为唯一事实源, 双向同步"""
    config = {
        "enabled": True,
        "wan_interface": "",
        "rules": []
    }
    
    parsed = _read_config_file()
    if parsed is None:
        # 文件不存在, 返回空(不再写死默认规则)
        return config
    enabled, wan_interface, rules = parsed
    config["enabled"] = enabled
    if wan_interface:
        config["wan_interface"] = wan_interface
    config["rules"] = rules
    return config

def save_config(config: PolicyRouteConfig):
    """保存配置 - 直接写文件重建(彻底重写, 无uci残留问题)"""
    try:
        # 保存前逐条校验, 危险规则直接拒绝(不再等到开机应用才把 LAN 搞断)
        for rule in config.rules:
            if rule.enabled and (rule.ip_range or "").strip():
                ok, _norm, err = validate_rule_ip_range(rule.ip_range)
                if not ok:
                    raise HTTPException(status_code=400, detail=err)
        rules_data = [
            {
                "enabled": rule.enabled, "ip_range": rule.ip_range, "gateway": rule.gateway,
                "table": rule.table, "wan_interface": rule.wan_interface,
            }
            for rule in config.rules
        ]
        _write_config_file(config.enabled, config.wan_interface, rules_data)
        # 增减IP分流规则后，确保 lan→wan 转发放行规则存在（全新系统 forward=REJECT 需要）
        try:
            firewall_mgr.ensure_fwd_rule()
        except Exception:
            pass
        return True
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"保存失败: {str(e)}")



def _resolve_device(wan_if):
    """把 UCI 接口名(如 wan2)解析成实际设备名(如 eth1)
    通过 uci get network.<wan_if>.device; 找不到则原样返回
    """
    try:
        dev = uci_get(f"network.{wan_if}", "device")
        if dev:
            return dev
    except Exception:
        pass
    return wan_if


def _get_dhcp_gateway(wan_if):
    """从所选 WAN 接口的 DHCP 状态里读取默认网关(nexthop).
    用 ubus network.interface.<if> status 的动态路由, 不写死, 换网络自适应.
    返回网关IP字符串; 读不到返回空串.
    注意: 接口若设了 defaultroute='0'(为避免被首页当WAN显示), DHCP 下发的默认
    网关会被 netifd 放到 inactive.route(不激活成 main 表默认路由), 此时也要能
    读到它, 否则 IP 分流写出的路由会退化成分直连(dev xxx scope link), 跨网段
    目标走不通. 故 active route 读不到时回退读 inactive.route.
    """
    if not wan_if:
        return ""
    import json as _json
    try:
        r = subprocess.run(
            ["ubus", "call", f"network.interface.{wan_if}", "status"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return ""
        data = _json.loads(r.stdout)
        # 1) 优先 active route 的默认路由网关
        for route in data.get("route", []) or []:
            if route.get("target") in ("0.0.0.0", None, "") and route.get("nexthop"):
                return route["nexthop"]
        # 2) defaultroute=0 时网关在 inactive.route, 回退读它(nexthop 或 dhcpserver)
        for route in data.get("inactive", {}).get("route", []) or []:
            if route.get("target") in ("0.0.0.0", None, "") and route.get("nexthop"):
                return route["nexthop"]
        # 3) 最后回退 dhcpserver 字段
        dhcp_srv = (data.get("data", {}) or {}).get("dhcpserver")
        if dhcp_srv:
            return dhcp_srv
    except Exception:
        pass
    return ""


def _get_wan_ip(wan_if):
    """从所选 WAN 接口的 DHCP 状态里读取 IPv4 地址(不写死, 换网络自适应).
    用 ubus network.interface.<if> status 的动态地址. 返回IP; 读不到返回空串.
    """
    if not wan_if:
        return ""
    import json as _json
    try:
        r = subprocess.run(
            ["ubus", "call", f"network.interface.{wan_if}", "status"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return ""
        data = _json.loads(r.stdout)
        for addr in data.get("ipv4-address", []) or []:
            if addr.get("address"):
                return addr["address"]
    except Exception:
        pass
    return ""


def _get_lan_cidr():
    """读取 LAN 接口的网段(如 192.168.100.0/24), 用于 SNAT 源匹配. 读不到回退默认.
    """
    try:
        r = subprocess.run(
            ["ubus", "call", "network.interface.lan", "status"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode == 0 and r.stdout.strip():
            import json as _json
            data = _json.loads(r.stdout)
            for addr in data.get("ipv4-address", []) or []:
                a = addr.get("address", "")
                mask = addr.get("mask", 24)
                if a:
                    return f"{a}/{mask}"
    except Exception:
        pass
    return "192.168.100.0/24"


def _lan_networks():
    """返回 (LAN 网段CIDR列表, LAN接口地址集合).
    用于校验分流目标段, 防止规则覆盖 LAN 网段导致本机回包被劫持。"""
    nets, ips = [], set()
    try:
        r = subprocess.run(
            ["ubus", "call", "network.interface.lan", "status"],
            capture_output=True, text=True, timeout=8,
        )
        if r.returncode == 0 and r.stdout.strip():
            import json as _json
            data = _json.loads(r.stdout)
            for addr in data.get("ipv4-address", []) or []:
                a = addr.get("address", "")
                mask = addr.get("mask", 24)
                if a:
                    ips.add(a)
                    nets.append(f"{a}/{mask}")
    except Exception:
        pass
    # ubus 读不到(刚开机 netifd 未就绪)时回退 uci / ip 命令行
    if not nets:
        try:
            dev = subprocess.run(["uci", "get", "network.lan.device"],
                                 capture_output=True, text=True, timeout=5).stdout.strip()
            if not dev:
                dev = subprocess.run(["uci", "get", "network.lan.ifname"],
                                     capture_output=True, text=True, timeout=5).stdout.strip()
            dev = (dev.split() or [""])[0].lstrip("@")
            if dev:
                out = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", dev],
                                     capture_output=True, text=True, timeout=5).stdout
                for line in out.splitlines():
                    parts = line.split()
                    if "inet" in parts:
                        i = parts.index("inet")
                        cidr = parts[i + 1]
                        ips.add(cidr.split("/")[0])
                        nets.append(cidr)
        except Exception:
            pass
    if not nets:
        nets = ["192.168.100.1/24"]
        ips.add("192.168.100.1")
    return nets, ips


def validate_rule_ip_range(ip_range):
    """校验「IP分流」目标段, 返回 (ok, 归一化CIDR, 错误信息).

    背景(重大事故): ip rule 旧实现是 `to <ip_range> lookup <table>`,
    不带 from 限制。若用户把分流段填成 LAN 网段(或 0.0.0.0/0),
    路由器发给 LAN 设备的回包(源=LAN IP、目的=LAN 设备 IP)也会命中这条
    规则, 被 table 里的 WAN 路由带走 → 客户端收不到 DHCP OFFER / SYN-ACK,
    表现为 LAN 下设备拿不到 IP、手动静态 IP 也进不去, 只能重置系统。
    """
    import ipaddress
    s = (ip_range or "").strip()
    if not s:
        return False, "", "IP段不能为空"
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return False, "", f"IP段格式非法: {s}"
    if net.version != 4:
        return False, "", "IP分流只支持 IPv4 网段"
    if net.prefixlen < 8:
        return False, "", (f"IP段 {net} 范围过大(前缀需 >= /8); "
                           f"请只填需要走分流出口的 WAN 侧网段")
    lan_nets, lan_ips = _lan_networks()
    for ln in lan_nets:
        try:
            lan_net = ipaddress.ip_network(ln, strict=False)
        except ValueError:
            continue
        if net.overlaps(lan_net):
            return False, "", (f"IP段 {net} 与 LAN 网段 {lan_net} 重叠或相邻覆盖; "
                               f"分流目标必须是 WAN(外网)侧网段, 否则会把路由器回包也"
                               f"劫持到 WAN, 导致 LAN/DHCP 全断")
    for ip in lan_ips:
        try:
            if ipaddress.ip_address(ip) in net:
                return False, "", f"IP段 {net} 包含路由器 LAN 地址 {ip}"
        except ValueError:
            continue
    return True, str(net), ""


def _normalize_cidr(cidr):
    """把 CIDR 的主机位清零, 归一化成网络地址: 192.168.100.1/24 -> 192.168.100.0/24.
    iptables -S 显示的是网络地址, 归一化后幂等检查(-C)才能精确匹配, 避免重复注入.
    """
    import ipaddress
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return str(net)
    except Exception:
        return cidr


def _apply_snat(src_cidr, target, dev, wan_ip):
    """给分流目标网段加 SNAT: 把内网源伪装成所选 WAN 接口的出口地址.
    用 nft 原生, 存 iptv 独立表 inet iptv_snat(不依赖 fw4 reload, 不触发混用警告). 幂等: 已存在则跳过.
    """
    if not (target and dev and wan_ip):
        logger.log(f"IP分流: SNAT跳过(缺参数 target={target} dev={dev} wan_ip={wan_ip})", category="其他")
        return False
    # 参数校验: 出口接口名/地址必须合法，避免把外部输入拼进命令
    import ipaddress as _ipa
    dev = str(dev).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,64}", dev):
        logger.log(f"IP分流: SNAT跳过(出口接口名非法 dev={dev})", category="其他")
        return False
    target_arg = str(target).strip()
    try:
        _ipa.ip_network(target_arg, strict=False)  # 仅校验合法性，保留原始写法以维持幂等匹配
        wan_addr = str(_ipa.ip_interface(str(wan_ip)).ip)
    except ValueError:
        logger.log(f"IP分流: SNAT跳过(目标/出口IP非法 target={target} wan_ip={wan_ip})", category="其他")
        return False
    # 源网段归一化: 192.168.100.1/24 -> 192.168.100.0/24 (保证幂等匹配)
    src_cidr = _normalize_cidr(src_cidr)
    # 确保独立 nft 表/链存在(幂等)
    if not _ensure_iptv_table():
        logger.log("IP分流: 初始化 iptv nft 表失败", category="其他")
        return False
    # 增量幂等: 已存在且当前值一致 → 完全静默跳过(不动、不重建、不打日志).
    # 只有变化(新增或目标/网关/出口IP 变)才需处理, 此时先清掉该目标网段的旧 SNAT(防堆积)再加新.
    if _snat_exists(src_cidr, target_arg, wan_addr):
        return True
    # 有变化: 先清掉这条目标网段的旧 SNAT(无论 to-source, 防 DHCP 换 IP 后旧值堆积)
    _clear_snat(src_cidr, target_arg, dev, wan_addr)
    # 再添加新 SNAT(参数化 argv，不经 shell，杜绝命令注入)
    res = subprocess.run(
        ["nft", "add", "rule", "inet", "iptv_snat", "post",
         "ip", "saddr", src_cidr, "ip", "daddr", target_arg,
         "oifname", dev, "counter", "snat", "ip", "to", wan_addr],
        capture_output=True, text=True, timeout=10,
    )
    logger.log(f"IP分流: SNAT添加 {target_arg} → {wan_addr} 退出码={res.returncode} err={res.stderr.strip()}", category="其他")
    return res.returncode == 0


def _ensure_iptv_table():
    """确保独立 nft 表 inet iptv_snat 及其 post(srcnat)/pre(prerouting mark) 链存在(幂等).
    项目1 独立表, 单装项目1也安全."""
    subprocess.run(["nft", "add", "table", "inet", "iptv_snat"], capture_output=True, timeout=5)
    subprocess.run(["sh", "-c", 'nft add chain inet iptv_snat post "{ type nat hook postrouting priority srcnat; policy accept; }" 2>/dev/null'], capture_output=True, timeout=5)
    # pre 链: 只给「LAN 源 -> 分流目标」的转发流量打 fwmark, 由 ip rule fwmark 查分流表。
    # 关键: 不能用 ip rule to <目标> —— 那会把本机发往 LAN 的回包也劫持到 WAN(重大事故)。
    subprocess.run(["sh", "-c", 'nft add chain inet iptv_snat pre "{ type filter hook prerouting priority mangle - 10; policy accept; }" 2>/dev/null'], capture_output=True, timeout=5)
    # out 链: 给「路由器本机发起、发往分流目标」的流量打 fwmark, 使其同样走分流表。
    # 例: 本机 nginx 代理转发到专网源站, 该流量不经过 prerouting, 需要在此打标。
    # 必须用 route hook(而非 filter hook): 本机出包在 filter hook 时已完成初始路由选择,
    # 只有 route hook 改 mark 才会触发重新路由; 优先级 mangle + 10 保证在 OpenClash 的
    # route output 链之后执行, 避免 mark 被覆盖。
    out_exists = False
    out_has_route = False
    try:
        r_out = subprocess.run(["nft", "list", "chain", "inet", "iptv_snat", "out"],
                               capture_output=True, text=True, timeout=10)
        if r_out.returncode == 0:
            out_exists = True
            out_has_route = "type route hook output" in (r_out.stdout or "")
    except Exception:
        pass
    if not out_exists:
        subprocess.run(["sh", "-c", 'nft add chain inet iptv_snat out "{ type route hook output priority mangle + 10; policy accept; }" 2>/dev/null'], capture_output=True, timeout=5)
    elif not out_has_route:
        # 旧版本 filter hook 链升级为 route hook 链
        subprocess.run(["nft", "delete", "chain", "inet", "iptv_snat", "out"], capture_output=True, timeout=5)
        subprocess.run(["sh", "-c", 'nft add chain inet iptv_snat out "{ type route hook output priority mangle + 10; policy accept; }" 2>/dev/null'], capture_output=True, timeout=5)
    try:
        r = subprocess.run(["nft", "list", "table", "inet", "iptv_snat"], capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


# fwmark 基址: 避开 openclash/mwan3 常用的 0x1/0x2/0x3, 用 0x1000 + table 编号
_MARK_BASE = 0x1000


def _mark_for_table(table):
    try:
        return _MARK_BASE + int(table)
    except Exception:
        return _MARK_BASE + 100


def _clear_mark(src_cidr, target):
    """删除 pre 链里「源LAN -> 目标段」的所有 mark 规则(按 handle, 幂等)"""
    try:
        r = subprocess.run(["nft", "-a", "list", "chain", "inet", "iptv_snat", "pre"],
                           capture_output=True, text=True, timeout=10)
        out = r.stdout or ""
    except Exception:
        return
    for line in out.splitlines():
        if "meta mark set" not in line:
            continue
        if f"ip saddr {src_cidr}" not in line:
            continue
        if target and f"ip daddr {target}" not in line:
            continue
        m = re.search(r"#\s*handle\s+(\d+)", line)
        if m:
            subprocess.run(["nft", "delete", "rule", "inet", "iptv_snat", "pre",
                            "handle", m.group(1)], capture_output=True, timeout=10)


def _clear_out_mark(target):
    """删除 out 链里「本机 -> 目标段」的所有 mark 规则(按 handle, 幂等)"""
    try:
        r = subprocess.run(["nft", "-a", "list", "chain", "inet", "iptv_snat", "out"],
                           capture_output=True, text=True, timeout=10)
        out = r.stdout or ""
    except Exception:
        return
    for line in out.splitlines():
        if "meta mark set" not in line:
            continue
        if target and f"ip daddr {target}" not in line:
            continue
        m = re.search(r"#\s*handle\s+(\d+)", line)
        if m:
            subprocess.run(["nft", "delete", "rule", "inet", "iptv_snat", "out",
                            "handle", m.group(1)], capture_output=True, timeout=10)


def _apply_out_mark(target, mark):
    """给「本机 -> 目标段」的流量打 mark(幂等). 返回是否成功."""
    if not _ensure_iptv_table():
        return False
    _clear_out_mark(target)
    res = subprocess.run(
        ["nft", "add", "rule", "inet", "iptv_snat", "out",
         "ip", "daddr", target,
         "meta", "mark", "set", hex(mark)],
        capture_output=True, text=True, timeout=10,
    )
    if res.returncode != 0:
        logger.log(f"IP分流: 本机 mark 规则添加失败 {target} mark={hex(mark)} err={res.stderr.strip()}",
                   category="其他")
    return res.returncode == 0


def _apply_mark(src_cidr, target, mark):
    """给「源LAN -> 目标段」的转发流量和「本机 -> 目标段」的流量打 mark(幂等). 返回是否成功."""
    if not _ensure_iptv_table():
        return False
    _clear_mark(src_cidr, target)
    res = subprocess.run(
        ["nft", "add", "rule", "inet", "iptv_snat", "pre",
         "ip", "saddr", src_cidr, "ip", "daddr", target,
         "meta", "mark", "set", hex(mark)],
        capture_output=True, text=True, timeout=10,
    )
    if res.returncode != 0:
        logger.log(f"IP分流: mark 规则添加失败 {target} mark={hex(mark)} err={res.stderr.strip()}",
                   category="其他")
    ok_out = _apply_out_mark(target, mark)
    return res.returncode == 0 and ok_out


def _clear_all_target_marks(rules):
    """清掉所有分流目标段的 mark 规则(不限 table), 防止删规则后残留."""
    if not rules:
        return
    src_cidr = _normalize_cidr(_get_lan_cidr())
    for r in rules:
        if r and r.ip_range:
            _clear_mark(src_cidr, r.ip_range)
            _clear_out_mark(r.ip_range)


def _snat_exists(src_cidr, target, wan_ip):
    """nft 原生检查 iptv 独立表 post 链里是否已有匹配的 SNAT 规则."""
    try:
        r = subprocess.run(
            ["nft", "-a", "list", "chain", "inet", "iptv_snat", "post"],
            capture_output=True, text=True, timeout=10,
        )
        out = r.stdout or ""
    except Exception:
        return False
    return (f'ip saddr {src_cidr}' in out and f'ip daddr {target}' in out and f'snat ip to {wan_ip}' in out)


def _find_srcnat_handles(src_cidr=None, targets=None, wan_ip=None):
    """列出 iptv 独立表 post 链中匹配(源LAN+目标+可选snat ip to)的规则 handle 列表(nft 原生)."""
    try:
        r = subprocess.run(
            ["nft", "-a", "list", "chain", "inet", "iptv_snat", "post"],
            capture_output=True, text=True, timeout=10,
        )
        out = r.stdout or ""
    except Exception:
        return []
    handles = []
    for line in out.splitlines():
        if 'snat ip to' not in line:
            continue
        if src_cidr and f'ip saddr {src_cidr}' not in line:
            continue
        if targets and not any(f'ip daddr {t}' in line for t in targets):
            continue
        if wan_ip and f'snat ip to {wan_ip}' not in line:
            continue
        m = re.search(r'#\s*handle\s+(\d+)', line)
        if m and m.group(1) not in handles:
            handles.append(m.group(1))
    return handles


def _clear_snat_by_handles(handles):
    """按 handle 删除 iptv 独立表 post 链中的 SNAT 规则(nft 原生)."""
    for h in handles:
        try:
            subprocess.run(
                ["nft", "delete", "rule", "inet", "iptv_snat", "post", "handle", str(h)],
                capture_output=True, timeout=10,
            )
        except Exception:
            pass


def _clear_snat(src_cidr, target, dev, wan_ip):
    """清掉指定分流目标网段的 SNAT 规则(nft 原生, 按 handle 删)."""
    if not (target and dev):
        return
    src_cidr = _normalize_cidr(src_cidr)
    handles = _find_srcnat_handles(src_cidr=src_cidr, targets=[target], wan_ip=wan_ip or None)
    _clear_snat_by_handles(handles)


def _clear_all_target_snat(rules, dev=None):
    """清掉指定分流目标网段的所有 SNAT(不限 to-source, 不限出口 dev). 按 handle 全量删(nft 原生).
    dev 参数仅兼容保留 — 必须按『源LAN网段 + 目标网段』全量删, 否则换接口后旧 SNAT 残留导致分流失效."""
    if not rules:
        return
    src_cidr = _normalize_cidr(_get_lan_cidr())
    targets = [r.ip_range for r in rules if r and r.ip_range]
    if not targets:
        return
    handles = _find_srcnat_handles(src_cidr=src_cidr, targets=targets)
    _clear_snat_by_handles(handles)



def apply_rules(config: PolicyRouteConfig):
    """应用策略路由规则 - 先清旧rule再加新, 去重防累积.
    新逻辑: 无全局总开关, 只要存在『启用且有IP段』的规则就整体生效;
    每条启用规则用各自选定的出口接口(wan_interface)独立解析设备/网关/出口IP/SNAT.
    规则未选出口(wan_interface 空)时回退 config.wan_interface, 再没有则跳过."""
    active_rules = [r for r in config.rules if r.enabled and r.ip_range]
    # 只要有任何启用的规则 → 分流生效; 否则清空全部
    if not active_rules:
        # 收集所有规则(含禁用)的 table 一并清, 防止残留
        tables = set(r.table for r in config.rules) or {100}
        for t in tables:
            subprocess.run(["ip", "route", "flush", "table", str(t)], capture_output=True)
        _clear_lookup_rules(list(tables))
        _clear_all_target_snat(config.rules)
        _clear_all_target_marks(config.rules)
        return "无启用的分流规则，已清空"

    try:
        src_cidr = _normalize_cidr(_get_lan_cidr())  # LAN 网段(内网源) - 分流源自LAN设备
        tables = set(r.table for r in active_rules) or {100}

        # 先清空目标table的路由 + 清掉所有指向这些table的ip rule(去重)
        for t in tables:
            subprocess.run(["ip", "route", "flush", "table", str(t)], capture_output=True)
        _clear_lookup_rules(list(tables))
        # 清掉所有规则(含已删除/禁用)目标网段的旧 SNAT / mark，防止删规则后残留
        _clear_all_target_snat(config.rules)
        _clear_all_target_marks(config.rules)

        gauto = ""  # 全局自动网关(仅当有规则未选出口/未填网关时尝试从 config.wan_interface 读)
        if any((not r.wan_interface) and (not r.gateway) for r in active_rules):
            gauto = _get_dhcp_gateway(config.wan_interface)

        applied = 0
        for idx, rule in enumerate(active_rules):
            # 每条规则自己的出口接口; 未选则回退全局
            wan_if = rule.wan_interface or config.wan_interface
            if not wan_if:
                logger.log(f"IP分流: 规则 {rule.ip_range} 未选出口接口, 跳过", category="其他")
                continue
            # 安全校验: 目标段不得覆盖 LAN 网段/路由器地址, 否则会劫持本机回包
            ok, norm_target, err = validate_rule_ip_range(rule.ip_range)
            if not ok:
                logger.log(f"IP分流: 已拦截危险规则 {rule.ip_range} -> {err}", category="其他")
                continue
            rule.ip_range = norm_target
            dev = _resolve_device(wan_if)
            # 规则未填网关时: 自动从该规则出口接口的 DHCP 状态读默认网关
            gw = rule.gateway or _get_dhcp_gateway(wan_if) or gauto
            # 出口IP(SNAT 源伪装), 从该规则出口接口读
            wan_ip = _get_wan_ip(wan_if)

            route_args = ["ip", "route", "add", rule.ip_range, "table", str(rule.table)]
            if gw:
                route_args += ["via", gw]
            else:
                route_args += ["dev", dev]
            subprocess.run(route_args, capture_output=True)
            # 关键: 只给「LAN 源 -> 分流目标」的转发流量打 mark, 再由 fwmark 查表。
            # 不能再用 `ip rule to <目标>`: 那会把路由器回给 LAN 设备的包也带走,
            # 导致 DHCP 拿不到地址/静态 IP 也进不去(只能重置系统)。
            mark = _mark_for_table(rule.table)
            if _apply_mark(src_cidr, rule.ip_range, mark):
                subprocess.run(
                    ["ip", "rule", "add", "priority", str(1000 + idx),
                     "fwmark", hex(mark), "lookup", str(rule.table)],
                    capture_output=True,
                )
                applied += 1
            else:
                logger.log(f"IP分流: 规则 {rule.ip_range} 的 mark 未应用, 跳过策略路由", category="其他")
            # 给该目标网段加 SNAT(伪装内网源为该规则出口接口的IP)
            if not _apply_snat(src_cidr, rule.ip_range, dev, wan_ip):
                logger.log(f"IP分流: 规则 {rule.ip_range} 的 SNAT 未应用", category="其他")

        return f"规则应用成功(按每条规则出口, 生效 {applied}/{len(active_rules)} 条)"
    except Exception as e:
        return f"应用规则部分失败: {str(e)}"


def _clear_lookup_rules(tables):
    """清空指向指定table的所有ip rule (去重)，精确匹配 table 编号避免误删"""
    for t in tables:
        try:
            result = subprocess.run(["ip", "rule", "show"], capture_output=True, text=True, timeout=10)
            for line in result.stdout.splitlines():
                # 精确匹配: "lookup <N>" 且 N 是独立单词(避免 100 误删 1000/1100)
                if re.search(rf"lookup\s+{re.escape(str(t))}\s*$", line):
                    pref = line.split(":")[0].strip()
                    if pref.isdigit():
                        subprocess.run(["ip", "rule", "del", "pref", pref, "table", str(t)], capture_output=True, timeout=10)
        except Exception:
            pass

@router.get("/config")
def get_policyroute_config():
    """获取策略路由配置"""
    return {
        "success": True,
        "data": get_config(),
        "wan_interfaces": get_wan_interfaces()
    }

@router.post("/config")
def save_policyroute_config(config: PolicyRouteConfig):
    """保存并应用策略路由配置"""
    save_config(config)
    result = apply_rules(config)
    return {
        "success": True,
        "message": result
    }

@router.get("/status")
def get_status():
    """获取当前路由规则"""
    try:
        result = subprocess.run(["ip", "rule", "list"], capture_output=True, text=True, timeout=10)
        rules = result.stdout.splitlines()
        return {
            "success": True,
            "rules": rules
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }


def _apply_saved_config():
    """启动时自动应用已保存的 IP 分流配置(路由+SNAT).
    若配置已启用, 读取文件并应用, 保证重启后分流规则自动恢复.
    单 uvicorn 进程，无并发竞争，不需要跨进程 flock 锁。
    """
    try:
        cfg = get_config()
        # 无总开关: 只要有启用规则即应用(由 apply_rules 内部判断)
        config_obj = PolicyRouteConfig(
            enabled=True,
            wan_interface=cfg.get("wan_interface", ""),
            rules=[
                RouteRule(
                    enabled=r.get("enabled", True),
                    ip_range=r.get("ip_range", ""),
                    gateway=r.get("gateway", ""),
                    table=int(r.get("table", 100)),
                    wan_interface=r.get("wan_interface", ""),
                )
                for r in cfg.get("rules", [])
            ],
        )
        result = apply_rules(config_obj)
        logger.log(f"IP分流: 启动自动应用 -> {result}", category="其他")
        return result
    except Exception as e:
        logger.log(f"IP分流: 启动自动应用失败 {str(e)}", category="其他")
        return f"失败: {str(e)}"


def _start_dhcp_watchdog(interval=30):
    """启动 DHCP 变化监控后台线程.
    周期轮询所选 WAN 接口的 DHCP 网关/IP, 变化时自动重新应用 IP 分流,
    保证断连重拨/租期到期换 IP/网关后规则自动跟随最新值.
    返回线程句柄(幂等, 已启动则返回现有线程).
    """
    _watchdog = getattr(_start_dhcp_watchdog, "_thread", None)
    if _watchdog and _watchdog.is_alive():
        return _watchdog

    state = {"gw": "", "ip": ""}

    def _run():
        while True:
            try:
                cfg = get_config()
                # 收集所有启用规则的出口接口
                wan_ifs = [r.get("wan_interface", "") for r in cfg.get("rules", []) if r.get("enabled", True) and r.get("ip_range")]
                wan_ifs = [w for w in wan_ifs if w] or [cfg.get("wan_interface", "")]
                wan_if = wan_ifs[0] if wan_ifs else ""
                has_active = any(r.get("enabled", True) and r.get("ip_range") for r in cfg.get("rules", []))
                if not has_active:
                    # 无启用规则: 仅刷新基线, 不应用
                    state["gw"], state["ip"] = _get_dhcp_gateway(wan_if), _get_wan_ip(wan_if)
                else:
                    gw, ip = _get_dhcp_gateway(wan_if), _get_wan_ip(wan_if)
                    # 开机接口可能未起(基线为空); 一旦接口就绪拿到 IP(空→有值), 或 DHCP
                    # 网关/IP 真正变化 → 重新应用, 补齐启动时可能跳过的 SNAT。静默查询,
                    # 值与上次不同才动作(正常运行时值稳定, 不会频繁触发)。
                    if (gw, ip) != (state.get("gw"), state.get("ip")):
                        prev_gw, prev_ip = state.get("gw"), state.get("ip")
                        state["gw"], state["ip"] = gw, ip
                        # 开机空基线首次拿到 IP(空→有) → 补一次应用; 之后值变化 → 重应用
                        res = _apply_saved_config()
                        tag = "开机补齐(接口就绪)" if not (prev_gw or prev_ip) else "DHCP变化"
                        logger.log(f"IP分流: {tag} 网关{prev_gw}→{gw} IP{prev_ip}→{ip} -> {res}", category="其他")
            except Exception as e:
                try:
                    logger.log(f"IP分流: DHCP监控异常 {str(e)}", category="其他")
                except Exception:
                    pass
            time.sleep(interval)

    t = threading.Thread(target=_run, daemon=True, name="policyroute-dhcp-watch")
    t.start()
    _start_dhcp_watchdog._thread = t
    return t
