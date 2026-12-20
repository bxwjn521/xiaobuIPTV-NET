"""小布的网络设置 - 端口转发(功能6)
彻底按项目1重做: 监听地址(域名或公网IP) + 监听端口 → 目标地址 + 目标端口。
默认 TCP+UDP、IPv4+IPv6 都监听,防火墙对应放行。
基于 nginx stream(四层转发) + 防火墙规则。
数据存 UCI xiaobunet.@portmap[]。
"""
import re
import os
import socket
import json
import time
import random
import pathlib

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("portfwd")
router = APIRouter()

NGINX_CONF = "/etc/nginx/xiaobu-stream.conf"
STREAM_DIR = "/etc/nginx/xiaobu-net-stream"
STREAM_CONF = f"{STREAM_DIR}/portfwd.conf"
PID_FILE = "/run/xiaobu-portfwd-nginx.pid"
# 防火墙放行统一交由 firewall_auto.auto_open_port/auto_close_port(前缀 xiaobu-port-,置顶,幂等),
# 与 sync_firewall 同一套管理。不再用独立的 fw_pm_ 前缀。


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


# ==================================================================
# 数据模型 (项目1: 监听地址/端口 + 目标地址/端口 + 备注)
# ==================================================================
class PortMap(BaseModel):
    listen_addr: str = ""       # 监听地址:域名或公网IP(空=所有地址); IP 来源模式时保存最近解析值
    listen_mode: str = ""       # 监听类型: domain=域名 / ip=IP; 空=兼容旧调用自动推断
    listen_source: str = ""     # IP 模式自动跟随来源: item=多IPv6条目 / iface=接口地址 / manual=手动IP
    listen_item_id: str = ""    # listen_source=item 时的多IPv6条目 id
    listen_iface: str = ""      # listen_source=iface 时的接口名
    listen_index: int = -1      # listen_source=iface 时该接口 IPv6 地址列表序号(0基)
    listen_ip: str = ""         # listen_source=manual 时的手动 IP
    listen_port: int
    target_addr: str = ""       # 目标地址:内网IP
    target_port: int
    remark: str = ""
    enabled: bool = True
    protocol: str = "v6"        # 2026-08-23: v6(默认,只转V6) / v4(只转V4) / v4v6(双栈)


def _valid_port(p):
    return isinstance(p, int) and 1 <= p <= 65535


def _system_listen_ports():
    """读取系统当前全域监听的端口集合(tcp+udp)用于查重。
    返回 (v4_ports, v6_ports): 分别 IPv4 与 IPv6 监听的端口号集合(set of int)。
    用 netstat(设备无 ss),抓 tcp(Listen) + udp 监听的本地端口。
    **排除本服务(nginx/xiaobu-stream)自身已绑定的端口**,
    否则修改/新增同端口规则时会被自己的监听误判为"系统端口占用"。
    2026-08-23 主人要求: v4/v6 分区查重。"""
    own = ("nginx", "xiaobu-stream")
    v4_ports, v6_ports = set(), set()
    for cmd in ("netstat -ltnp", "netstat -lunp"):
        ok, out = system.run_shell(cmd, timeout=10)
        if not ok:
            ok, out = system.run_shell(cmd.replace("-p", ""), timeout=10)
            if not ok:
                continue
        for line in out.splitlines():
            line = line.strip()
            if not line or line.startswith(("Active", "Proto")):
                continue
            low = line.lower()
            # 属于本服务 nginx 的监听,不算外部冲突,跳过
            if any(ow in low for ow in own):
                continue
            # 判断 IPv4 / IPv6: 行首 Proto 之后是 Local Address
            is6 = "::" in line.split()[3] if len(line.split()) > 3 else False
            nums = re.findall(r":(\d{1,5})", line)
            if not nums:
                continue
            try:
                p = int(nums[-1])
            except ValueError:
                continue
            (v6_ports if is6 else v4_ports).add(p)
    return v4_ports, v6_ports


def _valid_addr(s):
    """监听/目标地址:允许域名、IPv4、IPv6(不带端口)"""
    s = (s or "").strip()
    if not s:
        return False
    if re.match(r"^[a-zA-Z0-9.\-]+$", s):      # 域名或IPv4
        return True
    if ":" in s:                                # IPv6(去括号检查)
        s2 = s.strip("[]")
        if re.match(r"^[0-9a-fA-F:]+$", s2):
            return True
    return False


def _is_ip_literal(s):
    """是否为 IPv4/IPv6 纯地址(不含域名)。"""
    v = (s or "").strip().strip("[]")
    if not v:
        return False
    try:
        import ipaddress as _ipa
        _ipa.ip_address(v)
        return True
    except Exception:
        return False


def _valid_iface_name(iface):
    return bool(re.fullmatch(r"[a-zA-Z0-9_.-]{1,20}", (iface or "").strip()))


def _resolve_source_ip(source, item_id="", iface="", index=-1, manual_ip=""):
    """按 DDNS 同款 IPv6 来源解析当前 IP(用于端口转发 IP 模式自动跟随)。
    source: item=多IPv6条目 / iface=接口地址第 index 条 / manual=手动IP"""
    src = (source or "").strip().lower()
    if src not in ("item", "iface", "manual"):
        return ""
    iface_s = (iface or "").strip()
    try:
        idx = int(index)
    except Exception:
        idx = -1
    if src == "iface":
        if not _valid_iface_name(iface_s) or idx < 0:
            return ""
    rec = {
        "ipv6_source": src,
        "ipv6_item_id": (item_id or "").strip() if src == "item" else "",
        "ipv6_iface": iface_s if src == "iface" else "",
        "ipv6_index": idx if src == "iface" else -1,
        "ipv6": (manual_ip or "").strip().strip("[]") if src == "manual" else "",
    }
    try:
        from . import ddns as _ddns
        ip = _ddns._resolve_ipv6(rec) or ""
    except Exception as ex:
        log.warning(f"解析端口转发监听 IP 来源失败 {rec}: {ex}")
        return ""
    ip = (ip or "").strip().strip("[]")
    return ip if ip else ""


def _normalize_listen_input(body):
    """规范化监听类型/来源并解析出当前有效监听地址。
    返回 (fields, err_msg); fields 可直接写入 UCI。"""
    mode = (getattr(body, "listen_mode", "") or "").strip().lower()
    src = (getattr(body, "listen_source", "") or "").strip().lower()
    raw_addr = (getattr(body, "listen_addr", "") or "").strip()
    if mode not in ("domain", "ip"):
        if src in ("item", "iface", "manual"):
            mode = "ip"
        elif _is_ip_literal(raw_addr):
            mode = "ip"
            src = src or "manual"
        else:
            mode = "domain"
    if mode == "domain":
        if not raw_addr or not _valid_addr(raw_addr):
            return None, "监听地址应为域名/公网IP"
        return {
            "listen_mode": "domain",
            "listen_addr": raw_addr,
            "listen_source": "",
            "listen_item_id": "",
            "listen_iface": "",
            "listen_index": -1,
            "listen_ip": "",
        }, ""
    # IP 模式: 必须来自 DDNS 同款候选项(多IPv6条目 / 接口地址)或手动/旧规则 IP
    if src not in ("item", "iface", "manual"):
        return None, "请选择要监听的 IP 地址来源"
    item_id = (getattr(body, "listen_item_id", "") or "").strip()
    iface = (getattr(body, "listen_iface", "") or "").strip()
    try:
        idx = int(getattr(body, "listen_index", -1))
    except Exception:
        idx = -1
    manual_ip = (getattr(body, "listen_ip", "") or raw_addr or "").strip().strip("[]")
    if src == "item":
        if not item_id:
            return None, "请选择多IPv6条目"
        ip = _resolve_source_ip("item", item_id=item_id)
        if not ip:
            return None, "所选多IPv6条目不存在或地址未就绪"
        fields = {
            "listen_mode": "ip", "listen_addr": ip, "listen_source": "item",
            "listen_item_id": item_id, "listen_iface": "", "listen_index": -1, "listen_ip": "",
        }
    elif src == "iface":
        if not _valid_iface_name(iface) or idx < 0:
            return None, "请选择接口 IP 地址"
        ip = _resolve_source_ip("iface", iface=iface, index=idx)
        if not ip:
            return None, "所选接口地址不存在，请重新选择"
        fields = {
            "listen_mode": "ip", "listen_addr": ip, "listen_source": "iface",
            "listen_item_id": "", "listen_iface": iface, "listen_index": idx, "listen_ip": "",
        }
    else:
        if not _is_ip_literal(manual_ip):
            return None, "监听 IP 格式无效"
        try:
            import ipaddress as _ipa
            manual_ip = _ipa.ip_address(manual_ip).compressed
        except Exception:
            pass
        fields = {
            "listen_mode": "ip", "listen_addr": manual_ip, "listen_source": "manual",
            "listen_item_id": "", "listen_iface": "", "listen_index": -1, "listen_ip": manual_ip,
        }
    if not _valid_addr(fields["listen_addr"]):
        return None, "监听地址应为域名/公网IP"
    return fields, ""


def _is_follow_ip_rule(attrs):
    """该规则是否带 IP 来源信息(需要按来源动态解析/自动跟随)。"""
    attrs = attrs or {}
    return (str(attrs.get("listen_source") or "").strip().lower() in ("item", "iface", "manual"))


def _resolve_rule_listen_source(attrs):
    """解析 IP 来源规则当前应绑定的 IP(失败返回空串, 调用方应跳过绑定而不是回退通配)。"""
    attrs = attrs or {}
    src = str(attrs.get("listen_source") or "").strip().lower()
    if src not in ("item", "iface", "manual"):
        return ""
    try:
        idx = int(attrs.get("listen_index", -1))
    except Exception:
        idx = -1
    ip = _resolve_source_ip(
        src,
        item_id=attrs.get("listen_item_id", ""),
        iface=attrs.get("listen_iface", ""),
        index=idx,
        manual_ip=attrs.get("listen_ip", "") or attrs.get("listen_addr", ""),
    )
    if ip:
        try:
            import ipaddress as _ipa
            return _ipa.ip_address(ip).compressed
        except Exception:
            return ip
    return ""





def _norm_protocol(p):
    """校验归一化 protocol: 返回 'v6'/'v4'/'v4v6'; 非法或空回退默认 'v6'(兼容旧规则)。"""
    p = (p or "").strip().lower()
    if p in ("v4", "v6", "v4v6"):
        return p
    return "v6"


def _proto_has(p, af):
    """protocol 是否含某地址族: af='v4'=含IPv4, af='v6'=含IPv6。"""
    p = _norm_protocol(p)
    return p == "v4v6" or p == af


def _proto_overlap(p1, p2):
    """两个 protocol 是否监听有重叠(任一协议都被两者都监听)。"""
    return _proto_has(p1, "v4") and _proto_has(p2, "v4") or _proto_has(p1, "v6") and _proto_has(p2, "v6")


def _proto_label(p):
    """protocol 人类可读标签。"""
    return {"v4": "4", "v6": "6", "v4v6": "4+6"}.get(_norm_protocol(p), "6")


def _get_public_ipv4():
    """获取本机公网 IPv4(唯一公网地址, 用于 V4 转发监听)。
    遍历所有接口取有公网/全局 IPv4(非 127/169.254/内网 RFC1918)的地址; 没有则回退取第一个非回环 IPv4。
    返回 IPv4 字符串或 ''。"""
    import ipaddress as _ip
    ok, out = system.run_shell(
        "ip -4 -o addr show 2>/dev/null | awk '{print $2,$4}'", timeout=5)
    cands = []
    if ok:
        seen = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            ip = parts[1].split("/")[0]
            if ip in seen:
                continue
            seen.add(ip)
            cands.append(ip)
    # 优先公网 IPv4(排除内网/回环/链路本地)
    for ip in cands:
        try:
            o = _ip.ip_address(ip)
            if not o.is_private and not o.is_loopback and not o.is_link_local and not o.is_multicast and not o.is_reserved:
                return ip
        except Exception:
            continue
    return ""


def _listen_parts(addr, port, protocol="v6"):
    """生成某条规则 tcp+udp 两个 server 的 listen 配置(2026-08-23: 按 protocol 区分 v4/v6)。"""
    proto = _norm_protocol(protocol)
    port_str = str(int(port))
    # V6-only: 只 IPv6 监听
    if proto == "v6":
        if addr and ":" in addr:
            a = addr.strip("[]")
            return [f"listen [{a}]:{port_str};", f"listen [{a}]:{port_str} udp;"]
        # 无具体地址 / 空: 监听所有 IPv6
        return [f"listen [::]:{port_str};", f"listen [::]:{port_str} udp;"]
    # V4-only: 只 IPv4(公网IP)监听
    if proto == "v4":
        v4 = _get_public_ipv4()
        # 无公网IP回退: 若 addr 是 IPv4 用它, 否则通配
        base = addr if (addr and ":" not in addr) else (v4 if v4 else "")
        if base:
            return [f"listen {base}:{port_str};", f"listen {base}:{port_str} udp;"]
        return [f"listen {port_str};", f"listen {port_str} udp;"]
    # V4V6 双栈: IPv4(公网IP) + IPv6 都监听
    out = []
    v4 = _get_public_ipv4()
    if v4:
        out.append(f"listen {v4}:{port_str};")
        out.append(f"listen {v4}:{port_str} udp;")
    else:
        out.append(f"listen {port_str};")
        out.append(f"listen {port_str} udp;")
    if addr and ":" in addr:
        a = addr.strip("[]")
        out.append(f"listen [{a}]:{port_str};")
        out.append(f"listen [{a}]:{port_str} udp;")
    else:
        out.append(f"listen [::]:{port_str};")
        out.append(f"listen [::]:{port_str} udp;")
    return out


def _endpoints_from_listen_lines(lines):
    """解析 nginx listen 行(仅 TCP) -> {(af, host)}.
    af='v4'/'v6'; host='*' 表示该地址族通配; 其它为规范化后的具体 IP.
    listen 地址不是 IP(无法解析)时保守视为 IPv4+IPv6 通配."""
    import ipaddress as _ipaddress
    eps = set()
    for ln in (lines or []):
        s = (ln or "").strip()
        if not s.startswith("listen "):
            continue
        raw = s[len("listen "):].split(";", 1)[0].strip()
        tokens = raw.split()
        if not tokens:
            continue
        if "udp" in tokens[1:]:
            continue
        hostport = tokens[0]
        host = ""
        if hostport.startswith("["):
            m = re.match(r"^\[([^\]]+)\](?::\d+)?$", hostport)
            if not m:
                continue
            host = m.group(1)
        elif ":" in hostport:
            h, _sep, ptail = hostport.rpartition(":")
            host = h if ptail.isdigit() else hostport
        h = host.strip().strip("[]").strip()
        if not h or h == "*" or h == "0.0.0.0":
            eps.add(("v4", "*"))
        elif h == "::":
            eps.add(("v6", "*"))
        else:
            try:
                ip = _ipaddress.ip_address(h)
                eps.add(("v6" if ip.version == 6 else "v4", ip.compressed.lower()))
            except ValueError:
                # 域名等无法确定实际绑定地址 -> 保守按双栈通配
                eps.add(("v4", "*"))
                eps.add(("v6", "*"))
    return eps


def endpoints_overlap(eps1, eps2):
    """两组监听端点是否重叠(同地址族, 且通配或同一具体 IP)."""
    for af1, h1 in (eps1 or ()):
        for af2, h2 in (eps2 or ()):
            if af1 == af2 and (h1 == "*" or h2 == "*" or h1 == h2):
                return True
    return False


def portfwd_endpoints(addr, port, protocol="v6"):
    """计算端口转发规则实际绑定的 TCP 监听端点(按协议/地址族/具体地址)."""
    resolved = _resolve_listen_addr(addr or "", port)
    return _endpoints_from_listen_lines(_listen_parts(resolved, port, protocol))


def portfwd_rule_endpoints(attrs):
    attrs = attrs or {}
    port = _int1(attrs.get("listen_port"))
    proto = attrs.get("protocol", "v6")
    if _is_follow_ip_rule(attrs):
        raw = _resolve_rule_listen_source(attrs)
        if not raw:
            return set()
        return _endpoints_from_listen_lines(_listen_parts(raw, port, proto))
    return portfwd_endpoints(attrs.get("listen_addr", ""), port, proto)


def _listen_fields_from_body(body):
    """从 Pydantic body 收集监听来源字段(用于落盘)。"""
    return {
        "listen_mode": (getattr(body, "listen_mode", "") or "").strip().lower(),
        "listen_source": (getattr(body, "listen_source", "") or "").strip().lower(),
        "listen_item_id": (getattr(body, "listen_item_id", "") or "").strip(),
        "listen_iface": (getattr(body, "listen_iface", "") or "").strip(),
        "listen_index": int(getattr(body, "listen_index", -1) if getattr(body, "listen_index", -1) is not None else -1),
        "listen_ip": (getattr(body, "listen_ip", "") or "").strip(),
    }


def _attrs_from_body(body, fields):
    """把规范化后的 body/fields 组装成规则 attrs(供冲突/端口检查复用)。"""
    d = _listen_fields_from_body(body)
    d.update(fields or {})
    d.update({
        "listen_port": getattr(body, "listen_port", 0),
        "target_addr": getattr(body, "target_addr", ""),
        "target_port": getattr(body, "target_port", 0),
        "protocol": getattr(body, "protocol", "v6"),
        "enabled": bool(getattr(body, "enabled", True)),
    })
    return d


def _write_listen_fields(sect, fields):
    """写入监听地址及 IP 来源跟随字段(domain 模式会清空来源字段)。"""
    _uci(["set", f"{sect}.listen_addr={fields.get('listen_addr', '')}"])
    _uci(["set", f"{sect}.listen_mode={fields.get('listen_mode', 'domain')}"])
    _uci(["set", f"{sect}.listen_source={fields.get('listen_source', '')}"])
    _uci(["set", f"{sect}.listen_item_id={fields.get('listen_item_id', '')}"])
    _uci(["set", f"{sect}.listen_iface={fields.get('listen_iface', '')}"])
    _uci(["set", f"{sect}.listen_index={fields.get('listen_index', -1)}"])
    _uci(["set", f"{sect}.listen_ip={fields.get('listen_ip', '')}"])


def portfwd_conflicts(port, endpoints, exclude_index=None):
    """端口+监听端点是否与已有端口转发规则冲突(同端口且地址族/地址重叠)。
    返回冲突规则信息, 无冲突返回 None. 供反向代理互斥检查调用."""
    p = _int1(port)
    if not (1 <= p <= 65535):
        return None
    for idx, attrs in _portmap_sections().items():
        if exclude_index is not None and int(idx) == int(exclude_index):
            continue
        if _int1(attrs.get("listen_port")) != p:
            continue
        eps = portfwd_rule_endpoints(attrs)
        if endpoints_overlap(endpoints, eps):
            return {
                "index": int(idx),
                "remark": attrs.get("remark", ""),
                "listen_addr": attrs.get("listen_addr", ""),
                "listen_port": p,
                "protocol": _norm_protocol(attrs.get("protocol", "v6")),
                "endpoints": sorted(eps),
            }
    return None


# ==================================================================
# CRUD (UCI)
# ==================================================================
@router.get("/maps")
async def list_maps():
    maps = []
    ok, out = system.run(["uci", "show", "xiaobunet"])
    if not ok:
        return {"success": True, "data": maps}
    sections = {}
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            sections.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    for idx, attrs in sections.items():
        # 旧段无 id: 自动补(迁移, 保证后续按 id 定位稳定)
        mid = attrs.get("id", "")
        if not mid:
            mid = "p" + str(int(time.time() * 1000)) + hex(random.getrandbits(32))[2:].zfill(8)
            _uci(["set", f"xiaobunet.@portmap[{idx}].id={mid}"])
            attrs["id"] = mid
        stored_addr = attrs.get("listen_addr", "")
        follow = _is_follow_ip_rule(attrs)
        mode = (attrs.get("listen_mode") or "").strip().lower()
        if mode not in ("domain", "ip"):
            mode = "ip" if (_is_ip_literal(stored_addr) or follow) else "domain"
        source = (attrs.get("listen_source") or "").strip().lower()
        if mode == "ip" and source not in ("item", "iface", "manual"):
            source = "manual"
        listen_ip = attrs.get("listen_ip", "") or (stored_addr if source == "manual" else "")
        current = stored_addr
        ready = True
        if follow:
            cur = _resolve_rule_listen_source(attrs)
            if cur:
                current = cur
            else:
                ready = False
        try:
            listen_idx = int(attrs.get("listen_index", -1))
        except Exception:
            listen_idx = -1
        maps.append({
            "id": mid,
            "index": int(idx),
            "listen_addr": stored_addr,
            "listen_current": current,
            "listen_ready": ready,
            "listen_mode": mode,
            "listen_source": source if mode == "ip" else "",
            "listen_item_id": attrs.get("listen_item_id", ""),
            "listen_iface": attrs.get("listen_iface", ""),
            "listen_index": listen_idx,
            "listen_ip": listen_ip,
            "listen_port": _int1(attrs.get("listen_port")),
            "target_addr": attrs.get("target_addr", ""),
            "target_port": _int1(attrs.get("target_port")),
            "remark": attrs.get("remark", ""),
            "protocol": _norm_protocol(attrs.get("protocol", "v6")),
            "enabled": attrs.get("enabled", "1") == "1",
        })
    if any(not a.get("id") for a in sections.values()):
        _uci(["commit", "xiaobunet"])
    return {"success": True, "data": maps}


def _int1(v):
    try:
        return int(v)
    except Exception:
        return 0


def _is_80_port_freed_for(addr):
    """判断指定端口(80/22等)在指定监听地址上是否被 ui_access 空出来可用。
    下拉框选中某条 IPv6 后, 其余公网 IPv6 的 80(uhttpd) 与 22(dropbear) 都会被空出,
    若监听地址(IPv6 或域名解析到的 IPv6)属于这些空出的 IPv6 → 该端口不可与系统冲突, 可被端口转发复用。"""
    try:
        from .ui_access import get_freed_ipv6_set
        freed = get_freed_ipv6_set()
        if not freed:
            return False
        freed_low = {f.lower() for f in freed}
        a = (addr or "").strip().strip("[]").lower()
        if not a:
            return False
        # 直接 IPv6
        if ":" in a:
            return a in freed_low
        # 域名: DNS 解析(AAAA) 得到 IPv6, 判断是否有任一在空出集
        try:
            import socket
            infos = socket.getaddrinfo(a, None, socket.AF_INET6)
            for info in infos:
                ip = info[4][0].split("%")[0].lower()
                if ip in freed_low:
                    return True
        except Exception:
            return False
        return False
    except Exception:
        return False


def _is_wildcard_addr(addr):
    """监听地址是否为空/通配(会占用所有地址, 与 uhttpd/dropbear 冲突)"""
    a = (addr or "").strip().lower()
    return a in ("", "*", "0.0.0.0", "::", "[::]")


def _system_port_error(port, listen_addr):
    """80/22/443 只允许绑定 ui_access 空出的其他 IPv6。

    iStoreOS 选中的那条地址的 80/22/443 由 uhttpd/dropbear 占用, 不允许
    端口转发再绑过去; 空地址/通配地址同样不允许(会占所有地址)。
    """
    if port not in (80, 22, 443):
        return None
    if _is_wildcard_addr(listen_addr):
        return f"端口 {port} 不能监听全部地址(会与 iStoreOS 的 uhttpd/dropbear 冲突)，请选择空出的其他 IPv6"
    if not _is_80_port_freed_for(listen_addr):
        return f"端口 {port} 只能绑定 ui_access 空出的其他 IPv6，iStoreOS 这条地址的 {port} 已被系统占用"
    return None


def _port_occupied(port, listen_addr, protocol="v6"):
    """监听端口是否与系统冲突(2026-08-23主人要求: v4/v6 分区查重)。
    protocol: 'v6'只查IPv6监听 / 'v4'只查IPv4监听 / 'v4v6'双栈任一占用即冲突。
    80/22/443 等被 ui_access 空出的端口特殊处理(v6场景):
    若 ui_access 已把某条 IPv6 的 80/22/443 从系统服务空出, 且监听地址恰为那条 IPv6 → 不冲突(可端口转发)。"""
    if port in (80, 22, 443) and protocol in ("v6", "v4v6") and _is_80_port_freed_for(listen_addr):
        return False
    v4_ports, v6_ports = _system_listen_ports()
    if protocol == "v4":
        return port in v4_ports
    if protocol == "v4v6":
        return (port in v4_ports) or (port in v6_ports)
    # 默认 v6: 只查 IPv6 监听
    return port in v6_ports
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


@router.post("/map/{ident}/toggle")
async def toggle_map(ident: str):
    """手动启/停端口转发(按稳定id或index定位)"""
    index = _find_map_idx(ident)
    if index < 0:
        raise HTTPException(404, "映射不存在")
    ok, _ = _uci(["get", f"xiaobunet.@portmap[{index}].listen_port"])
    if not ok:
        raise HTTPException(404, "映射不存在")
    cur = _uci(["get", f"xiaobunet.@portmap[{index}].enabled"])[1].strip().strip("'\"") or "1"
    new = "0" if cur == "1" else "1"
    _uci(["set", f"xiaobunet.@portmap[{index}].enabled={new}"])
    _uci(["commit", "xiaobunet"])
    listen = _uci(["get", f"xiaobunet.@portmap[{index}].listen_port"])[1]
    log.info(f"切换端口转发[{index}] enabled={new}")
    if listen and listen.isdigit():
        lp = int(listen)
        if new == "1":
            _open_firewall(lp)
        else:
            _close_firewall(lp)
    _apply_now(f"toggle[{index}]={new}")
    return {"success": True, "message": "已启用" if new == "1" else "已停用"}


def _portmap_sections():
    """读取 xiaobunet.@portmap 所有段: {index: {attr: value}}"""
    sections = {}
    ok, out = system.run(["uci", "show", "xiaobunet"], timeout=8)
    if not ok:
        return sections
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            sections.setdefault(int(m.group(1)), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    return sections


def portfwd_domain_in_use(domain, exclude_index=None):
    """域名是否已被端口转发规则监听(供公网穿透/WireGuard 互斥检查调用)"""
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return False
    for idx, attrs in _portmap_sections().items():
        if exclude_index is not None and int(idx) == int(exclude_index):
            continue
        a = (attrs.get("listen_addr") or "").strip().lower().strip(".")
        if a and a == d:
            return True
    return False


@router.post("/map")
async def add_map(body: PortMap):
    if not _valid_port(body.listen_port):
        raise HTTPException(400, "监听端口非法(1-65535)")
    if not _valid_port(body.target_port):
        raise HTTPException(400, "目标端口非法(1-65535)")
    if not _valid_addr(body.target_addr):
        raise HTTPException(400, "目标地址应为内网IP或域名")
    fields, err = _normalize_listen_input(body)
    if err:
        raise HTTPException(400, err)
    listen_effective = fields["listen_addr"]
    if fields["listen_mode"] == "domain" and listen_effective:
        from . import stun as stun_mod
        if stun_mod._stun_domain_in_use(listen_effective):
            raise HTTPException(400, f"域名 {listen_effective} 已在 IPV4公网穿透中使用，端口转发与公网穿透互斥，不能添加")
        try:
            from . import wireguard as wg_mod
            if wg_mod.wg_domain_in_use(listen_effective):
                raise HTTPException(400, f"域名 {listen_effective} 已在 WireGuard 中使用，端口转发与 WireGuard 互斥，不能添加")
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    # 与反向代理同端口且监听地址重叠互斥(区分 IPv4/IPv6、具体地址与通配)
    proto = _norm_protocol(body.protocol)
    try:
        from . import reverse_proxy as rp_mod
        pf_eps = portfwd_endpoints(listen_effective, body.listen_port, proto)
        hit = rp_mod.rp_conflicts(body.listen_port, pf_eps)
        if hit:
            hit_name = hit.get("remark") or hit.get("listen_addr") or hit.get("id") or ""
            raise HTTPException(400, f"监听 {listen_effective or '*'} : {body.listen_port}(IPv{_proto_label(proto)}) 与反向代理规则「{hit_name}」同端口且监听地址重叠，端口转发与反向代理互斥")
    except HTTPException:
        raise
    except Exception as e:
        log.warning(f"检查反向代理监听地址冲突失败: {e}")
    err = _system_port_error(body.listen_port, listen_effective)
    if err:
        raise HTTPException(400, err)
    if _port_occupied(body.listen_port, listen_effective, proto):
        raise HTTPException(400, f"监听端口 {body.listen_port} 已被占用({'IPv6' if proto=='v6' else 'IPv4' if proto=='v4' else 'IPv4/IPv6'}服务占用),请换一个")
    # 查重(2026-08-23 主人要求): 监听地址解析成实际绑定IP(仅本地DDNS)作key, 同实际IP+端口且协议有重叠(都监听某协议)才判重
    key = (_listen_dup_key(listen_effective, body.listen_port), proto)
    maps = (await list_maps())["data"]
    for m in maps:
        m_eff = m.get("listen_current") or m.get("listen_addr") or ""
        mkey = _listen_dup_key(m_eff, m["listen_port"])
        if mkey == key[0] and _proto_overlap(_norm_protocol(m.get("protocol", "v6")), proto):
            raise HTTPException(400, f"监听 {listen_effective or '*'} : {body.listen_port} 已有规则占用(IPv{_proto_label(proto)}),请更换地址/端口或去掉该协议勾选")
    _uci(["add", "xiaobunet", "portmap"])
    mid = "p" + str(int(time.time() * 1000)) + hex(random.getrandbits(32))[2:].zfill(8)
    _uci(["set", f"xiaobunet.@portmap[-1].id={mid}"])
    _write_listen_fields("xiaobunet.@portmap[-1]", fields)
    _uci(["set", f"xiaobunet.@portmap[-1].listen_port={body.listen_port}"])
    _uci(["set", f"xiaobunet.@portmap[-1].target_addr={body.target_addr}"])
    _uci(["set", f"xiaobunet.@portmap[-1].target_port={body.target_port}"])
    _uci(["set", f"xiaobunet.@portmap[-1].protocol={proto}"])
    _uci(["set", f"xiaobunet.@portmap[-1].remark={body.remark or ''}"])
    _uci(["set", f"xiaobunet.@portmap[-1].enabled={'1' if body.enabled else '0'}"])
    _uci(["commit", "xiaobunet"])
    log.info(f"新增端口转发 {listen_effective or '*'} : {body.listen_port} [{proto}] -> {body.target_addr}:{body.target_port}")
    _open_firewall(body.listen_port)
    _apply_now("add")
    return {"success": True, "message": "端口转发已添加并生效"}


@router.put("/map/{ident}")
async def update_map(ident: str, body: PortMap):
    index = _find_map_idx(ident)
    if index < 0:
        raise HTTPException(404, "映射不存在")
    ok, old_port_raw = _uci(["get", f"xiaobunet.@portmap[{index}].listen_port"])
    if not ok:
        raise HTTPException(404, "映射不存在")
    old_port = int(old_port_raw.strip().strip('\"')) if (old_port_raw and old_port_raw.strip().strip('\"').isdigit()) else None
    old_attrs = _portmap_sections().get(index, {})
    old_proto = _norm_protocol(old_attrs.get("protocol") or "v6")
    old_mode = (old_attrs.get("listen_mode") or "").strip().lower()
    if old_mode not in ("domain", "ip"):
        old_mode = "ip" if (_is_ip_literal(old_attrs.get("listen_addr", "")) or _is_follow_ip_rule(old_attrs)) else "domain"
    if _is_follow_ip_rule(old_attrs):
        old_effective = _resolve_rule_listen_source(old_attrs) or old_attrs.get("listen_addr", "")
    else:
        old_effective = old_attrs.get("listen_addr", "")
    if not _valid_port(body.listen_port) or not _valid_port(body.target_port):
        raise HTTPException(400, "端口非法(1-65535)")
    if not _valid_addr(body.target_addr):
        raise HTTPException(400, "目标地址非法")
    fields, err = _normalize_listen_input(body)
    if err:
        raise HTTPException(400, err)
    new_effective = fields["listen_addr"]
    old_addr = (old_effective or "").strip().lower().strip(".")
    new_addr = (new_effective or "").strip().lower().strip(".")
    proto = _norm_protocol(body.protocol)
    if fields["listen_mode"] == "domain" and new_addr and (new_addr != old_addr or old_mode != "domain"):
        from . import stun as stun_mod
        if stun_mod._stun_domain_in_use(new_effective):
            raise HTTPException(400, f"域名 {new_effective} 已在 IPV4公网穿透中使用，端口转发与公网穿透互斥，不能使用该域名")
        try:
            from . import wireguard as wg_mod
            if wg_mod.wg_domain_in_use(new_effective):
                raise HTTPException(400, f"域名 {new_effective} 已在 WireGuard 中使用，端口转发与 WireGuard 互斥，不能使用该域名")
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    # 与反向代理同端口且监听地址重叠互斥(区分 IPv4/IPv6、具体地址与通配)
    if old_port is None or old_port != body.listen_port or old_addr != new_addr or old_proto != proto or old_mode != fields["listen_mode"]:
        try:
            from . import reverse_proxy as rp_mod
            pf_eps = portfwd_endpoints(new_effective, body.listen_port, proto)
            hit = rp_mod.rp_conflicts(body.listen_port, pf_eps)
            if hit:
                hit_name = hit.get("remark") or hit.get("listen_addr") or hit.get("id") or ""
                raise HTTPException(400, f"监听 {new_effective or '*'} : {body.listen_port}(IPv{_proto_label(proto)}) 与反向代理规则「{hit_name}」同端口且监听地址重叠，端口转发与反向代理互斥，不能使用该监听")
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"检查反向代理监听地址冲突失败: {e}")
    err = _system_port_error(body.listen_port, new_effective)
    if err:
        raise HTTPException(400, err)
    # 编辑查重(2026-08-23 主人要求): 同实际IP+端口且协议重叠(都监听某协议)才拒绝(排除自身)
    key = _listen_dup_key(new_effective, body.listen_port)
    maps = (await list_maps())["data"]
    for m in maps:
        if m.get("index") == index:
            continue
        m_eff = m.get("listen_current") or m.get("listen_addr") or ""
        if _listen_dup_key(m_eff, m["listen_port"]) == key and _proto_overlap(_norm_protocol(m.get("protocol", "v6")), proto):
            raise HTTPException(400, f"监听 {new_effective or '*'} : {body.listen_port} 已被其他规则占用(IPv{_proto_label(proto)}),请更换地址/端口或去掉该协议勾选")
    # 编辑自身: 端口未变化时跳过占用检查(该端口本就属于这条记录, 与系统服务共存如 iptv 1234)
    if body.listen_port != old_port and _port_occupied(body.listen_port, new_effective, proto):
        raise HTTPException(400, f"监听端口 {body.listen_port} 已被占用(IPv{_proto_label(proto)}服务占用),请换一个")
    _write_listen_fields(f"xiaobunet.@portmap[{index}]", fields)
    _uci(["set", f"xiaobunet.@portmap[{index}].listen_port={body.listen_port}"])
    _uci(["set", f"xiaobunet.@portmap[{index}].target_addr={body.target_addr}"])
    _uci(["set", f"xiaobunet.@portmap[{index}].target_port={body.target_port}"])
    _uci(["set", f"xiaobunet.@portmap[{index}].protocol={proto}"])
    _uci(["set", f"xiaobunet.@portmap[{index}].remark={body.remark or ''}"])
    _uci(["set", f"xiaobunet.@portmap[{index}].enabled={'1' if body.enabled else '0'}"])
    _uci(["commit", "xiaobunet"])
    # 防火墙: 端口变更时回收旧端口放行, 放行新端口 (否则旧端口残留对外开放)
    if old_port is not None and old_port != body.listen_port:
        _close_firewall(old_port)
    _open_firewall(body.listen_port)
    _apply_now(f"update[{index}]")
    return {"success": True, "message": "已更新并生效"}


def _find_map_idx(ident):
    """按稳定 id 或旧数字 index 定位 xiaobunet.@portmap 段下标; 找不到返回 -1"""
    ok, out = system.run(["uci", "show", "xiaobunet"], timeout=8)
    if not ok:
        return -1
    secs = {}
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            secs.setdefault(int(m.group(1)), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    if isinstance(ident, str) and ident:
        if ident.isdigit():
            # 纯数字: 优先当 index(旧前端兼容), 若恰好是某段的 id 则按 id
            for idx, attrs in secs.items():
                if attrs.get("id") == ident:
                    return idx
            idx = int(ident)
            return idx if idx in secs else -1
        for idx, attrs in secs.items():
            if attrs.get("id") == ident:
                return idx
        return -1
    idx = int(ident) if ident is not None else -1
    return idx if idx in secs else -1


@router.delete("/map/{ident}")
async def delete_map(ident: str):
    index = _find_map_idx(ident)
    if index < 0:
        raise HTTPException(404, "映射不存在")
    ok, _ = _uci(["get", f"xiaobunet.@portmap[{index}].listen_port"])
    if not ok:
        raise HTTPException(404, "映射不存在")
    listen = _uci(["get", f"xiaobunet.@portmap[{index}].listen_port"])[1]
    _uci(["delete", f"xiaobunet.@portmap[{index}]"])
    _uci(["commit", "xiaobunet"])
    log.info(f"删除端口转发[{index}]")
    if listen and listen.isdigit():
        _close_firewall(int(listen))
    _apply_now(f"delete[{index}]")
    return {"success": True, "message": "已删除并生效"}


# ==================================================================
# 防火墙放行 (TCP+UDP, IPv4+IPv6, family=any)
def _open_firewall(port):
    """新增端口转发时自动放行 wan→本机 端口(TCP+UDP,IPv4+IPv6)。
    统一走 firewall_auto.auto_open_port: 规则名 xiaobu-port-<port>, 置顶, 幂等,
    与 sync_firewall 全量同步同一套管理(避免残留/漏清)。"""
    from . import firewall_auto  # 延迟导入避免模块载入期依赖
    for proto in ("tcp", "udp"):
        firewall_auto.auto_open_port(int(port), proto)
    _fw_reload()


def _close_firewall(port):
    """删除端口转发时回收防火墙放行(TCP+UDP)。统一走 firewall_auto.auto_close_port。"""
    from . import firewall_auto
    for proto in ("tcp", "udp"):
        firewall_auto.auto_close_port(int(port), proto)
    _fw_reload()


def _ensure_portfwd_firewall():
    """按 UCI 中所有启用的端口转发规则补齐防火墙放行(只看 listen_port, TCP+UDP)。
    不解析域名/DNS, 也不依赖 nginx stream 是否成功绑定:
    只要端口转发规则存在, 对应防火墙放行就必须存在, 不能因为 DNS 未解析/规则跳过而漏加。
    返回本次补齐的规则数量。"""
    from . import firewall_auto
    ok, out = system.run(["uci", "show", "xiaobunet"], timeout=8)
    if not ok:
        log.warning("端口转发防火墙同步: 读取 UCI 失败")
        return 0
    sections = {}
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            sections.setdefault(int(m.group(1)), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    wanted = set()
    for attrs in sections.values():
        if attrs.get("enabled", "1") == "0":
            continue
        lp = attrs.get("listen_port", "")
        if lp.isdigit():
            wanted.add(int(lp))
    existing = {r.get("name") for r in firewall_auto._list_rules()}
    added = 0
    for port in sorted(wanted):
        for proto in ("tcp", "udp"):
            rule_name = f"{firewall_auto.FW_RULE_PREFIX}{port}-{proto}"
            if rule_name in existing:
                continue
            if firewall_auto.auto_open_port(port, proto):
                added += 1
    if added:
        _fw_reload()
    return added


def _fw_reload():
    """重载防火墙(异步后台执行, 不阻塞请求返回).
    防火墙规则已 uci commit, 即使 reload 延迟/失败, 规则在下次重载或重启时仍会生效,
    因此无需阻塞等待 reload 完成, 后台执行可让操作秒回."""
    system.run_shell("setsid /etc/init.d/firewall reload >/dev/null 2>&1 &", timeout=2)


# ==================================================================
# 应用配置: 生成 nginx stream + 重启
# ==================================================================
def _resolve_listen_addr(addr, port):
    """监听地址域名 -> 实际绑定的 IP。
    优先查询本地 DDNS 记录(域名->地址),避免公共 DNS 传播延迟(TTL缓存)拿到旧值;
    DDNS 无该记录时回退系统 DNS 解析。返回 IPv6 则带 [] (供 nginx listen)。
    非域名(纯IP)原样返回。"""
    if not addr:
        return addr
    s = addr.strip()
    # 纯 IPv4 / IPv6 / 空 -> 原样返回(nginx 自己处理)
    if all(c in "0123456789abcdefABCDEF:." for c in s):
        return s
    # 域名: 先查本地 DDNS 记录,按记录来源正确解析出本机真实地址
    # (item=多IPv6条目 算条目地址 / wan=读WAN动态 / manual=固写ipv6 / 其他=last_ipv6)
    # 避免误走公共DNS(clash)拿到脏缓存旧值导致 nginx bind 到不存在的地址
    ddns_ipv6 = ""
    try:
        from . import config as _cfg
        from . import ddns as _ddns
        rec_file = _cfg.DATA_DIR / "ddns" / "records.json"
        if rec_file.exists():
            recs = json.loads(pathlib.Path(rec_file).read_text()) or []
            dom = s.rstrip(".").lower()
            for r in recs:
                if (r.get("domain") or "").strip().rstrip(".").lower() != dom:
                    continue
                src = r.get("ipv6_source", "") or ""
                if src == "item":
                    # 多IPv6条目: 用条目 id 算出该条目当前地址(前缀变了自动跟)
                    item_id = r.get("ipv6_item_id", "")
                    if item_id:
                        for e in _ddns._multiipv6_entries():
                            if e.get("id") == item_id:
                                ddns_ipv6 = _ddns._build_ipv6_from_entry(e) or ""
                                break
                elif src == "wan":
                    # WAN动态: 实时读 WAN 公网 IPv6
                    ddns_ipv6 = _ddns._get_wan_ipv6() or ""
                else:
                    # manual / 旧式无source / 其他: 优先固写 ipv6, 再 last_ipv6
                    ddns_ipv6 = (r.get("ipv6") or "").strip() or (r.get("last_ipv6") or "").strip()
                if ddns_ipv6:
                    break
    except Exception as ex:
        log.warning(f"查询 DDNS 记录解析 {addr} 失败: {ex}")
    if ddns_ipv6:
        log.info(f"监听地址 {addr} 命中本地DDNS -> {ddns_ipv6}")
        return f"[{ddns_ipv6}]" if ":" in ddns_ipv6 else ddns_ipv6
    # 回退系统 DNS
    try:
        infos = socket.getaddrinfo(s, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for ai in infos:
            ip = ai[4][0]
            if ":" not in ip:  # 优先 IPv6, 其次 IPv4
                continue
            return f"[{ip}]"
        for ai in infos:
            return ai[4][0]
    except Exception as ex:
        log.warning(f"系统解析 {addr} 失败: {ex}")
    return addr


def _ddns_only_resolve(addr):
    """查重专用: 仅用本地 DDNS 记录解析域名->实际IP(不查权威/系统DNS, 避免脏缓存/传播延迟)。
    纯IP原样返回; 域名在本地DDNS有记录则用记录解析的当前IP(取DDNS解析值),
    本地无该域名记录则返回空串(表示'本地无法解析', 查重时不强制判重)。"""
    if not addr:
        return ""
    s = addr.strip()
    if not s or s == "*":
        return ""
    # 纯 IPv4 / IPv6 / 空 -> 原样(不解析)
    if all(c in "0123456789abcdefABCDEF:." for c in s):
        return s.strip("[]").lower()
    # 域名: 只查本地 DDNS 记录
    try:
        import json as _json
        from . import config as _cfg
        rec_file = _cfg.DATA_DIR / "ddns" / "records.json"
        if rec_file.exists():
            recs = _json.loads(pathlib.Path(rec_file).read_text()) or []
            dom = s.rstrip(".").lower()
            for r in recs:
                if (r.get("domain") or "").strip().rstrip(".").lower() != dom:
                    continue
                ipv6 = (r.get("ipv6") or "").strip() or (r.get("last_ipv6") or "").strip()
                if ipv6:
                    return ipv6.strip("[]").lower()
    except Exception as ex:
        log.warning(f"本地DDNS解析 {addr} 失败: {ex}")
    return ""  # 本地无该域名记录 -> 不参与强判重


def _listen_dup_key(listen_addr, listen_port):
    """查重key(B方案, 2026-08-23 主人要求): 监听地址转成'实际绑定IP'作key, 域名与IP指向同一实际地址也判重。
    只本地DDNS解析(不查权威DNS)。通配(空/*)用 '*'; 本地解析不出的域名用其域名本身。"""
    la = (listen_addr or "").strip()
    port = int(listen_port or 0)
    if not la or la == "*":
        return ("*", port)
    resolved = _ddns_only_resolve(la)
    if resolved:
        return (resolved, port)
    # 本地解析不出(非DDNS域名) -> 按原字符串(可能是外部域名/IP)作key
    base = la.strip("[]").lower()
    return (base, port)


def _apply_now(reason):
    """立刻重新生成 nginx stream 配置并重启(添加/修改/删除/开关后自动生效)。
    返回 (success, message)。失败时记日志但不抛出, 由调用方决定提示。"""
    try:
        added = _ensure_portfwd_firewall()
        if added:
            log.info(f"端口转发防火墙补齐 {added} 条规则({reason})")
    except Exception as ex:
        log.warning(f"端口转发防火墙同步失败({reason}): {ex}")
    try:
        maps = None
        # 复用 list_maps 逻辑: 直接读 UCI, 避免依赖跨协程状态
        ok, out = system.run(["uci", "show", "xiaobunet"])
        maps = []
        if ok:
            sections = {}
            for line in out.splitlines():
                m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
                if m:
                    sections.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip().strip("'\"")
            for idx, attrs in sections.items():
                maps.append({
                    "listen_addr": attrs.get("listen_addr", ""),
                    "listen_mode": attrs.get("listen_mode", ""),
                    "listen_source": attrs.get("listen_source", ""),
                    "listen_item_id": attrs.get("listen_item_id", ""),
                    "listen_iface": attrs.get("listen_iface", ""),
                    "listen_index": attrs.get("listen_index", ""),
                    "listen_ip": attrs.get("listen_ip", ""),
                    "listen_port": _int1(attrs.get("listen_port")),
                    "target_addr": attrs.get("target_addr", ""),
                    "target_port": _int1(attrs.get("target_port")),
                    "protocol": _norm_protocol(attrs.get("protocol", "v6")),
                    "enabled": attrs.get("enabled", "1") == "1",
                })
        head, body = _generate_config(maps)
        os.makedirs(STREAM_DIR, exist_ok=True)
        with open(NGINX_CONF, "w") as f:
            f.write(head)
        with open(STREAM_CONF, "w") as f:
            f.write(body)
        # 先同步验证配置(不重启, 避免当前请求响应被 nginx 重启断连导致前端 Failed to fetch / 499)
        ok_cfg, cfg_out = system.run_shell(f"nginx -t -c {NGINX_CONF}")
        if not ok_cfg:
            log.error(f"端口转发自动应用({reason}): nginx 配置测试失败 {cfg_out}")
            return False, (cfg_out or "nginx 配置测试失败")
        # 后台延迟重启 xiaobu-stream nginx, 不阻塞当前请求 ——
        # 否则 nginx 重启瞬间会把 POST 响应连接重置(499), 前端 fetch 报 Failed to fetch
        # 但 UCI 已写入(规则实际已生效), 导致"提示失败但实际成功"的误报。
        _restart_nginx_async(reason)
        return True, "端口转发已自动应用"
    except Exception as ex:
        log.error(f"端口转发自动应用({reason})异常: {ex}")
        return False, str(ex)


# ==================================================================
# 监听冲突检测(2026-12-06)
# 端口转发生成 nginx listen 前, 先看该 IP:端口是否已被其它进程监听
# (典型: 项目1 iptv-stream 占 [iptv]:80/1234; 本项目 xiaobu-http 占
#  [界面地址]:80)。有冲突就跳过该条, 避免 xiaobu-stream nginx 因
#  bind 失败而整体退出, 把其余正常的转发全部带崩。
# 本服务自己的 xiaobu-stream 监听不算冲突(重启时旧进程还在)。
# ==================================================================
_NETSTAT_CACHE = {"ts": 0.0, "listeners": {}, "wildcards": set(), "own_ports": set()}

# 其它 nginx 的"专用入口"配置: 这些 listen 端口转发永远让出,
# 不管当前是否在监听(重启顺序不同也不会抢 IPTV/界面的端口)。
RESERVED_CONFS = (
    "/etc/nginx/iptv-stream.conf",   # 项目1 IPTV
    "/etc/nginx/xiaobu-http.conf",   # 项目2 对外界面
    "/etc/nginx/xiaobu-rp.conf",     # 项目2 反向代理
)


def _reserved_listen_ports():
    """解析 IPTV/界面/反代配置里的 listen, 返回 {(ip, port)} 保留集合。"""
    reserved = set()
    for conf in RESERVED_CONFS:
        try:
            text = pathlib.Path(conf).read_text(errors="replace")
        except Exception:
            continue
        for line in text.splitlines():
            m = re.search(r"^\s*listen\s+(\[[^\]]+\]|[0-9a-fA-F:.]+):(\d+)", line)
            if not m:
                continue
            ip = _norm_listen_ip(m.group(1))
            try:
                port = int(m.group(2))
            except ValueError:
                continue
            if ip and ip not in ("*",):
                reserved.add((ip, port))
    return reserved


def _norm_listen_ip(ip):
    """监听地址归一化: 去方括号/zone, 转小写, 便于和 netstat 输出比较。"""
    s = (ip or "").strip()
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]
    return s.lower()


def _proc_ppid(pid):
    try:
        with open(f"/proc/{int(pid)}/status", "r") as f:
            for line in f:
                if line.startswith("PPid:"):
                    return int(line.split()[1])
    except Exception:
        pass
    return 0


def _pid_is_own_stream(pid):
    """pid 是否属于本项目的 xiaobu-stream nginx(master 或 worker)。"""
    try:
        pid = int(pid)
    except Exception:
        return False
    if pid <= 0:
        return False
    for p in (pid, _proc_ppid(pid)):
        if p <= 0:
            continue
        try:
            with open(f"/proc/{p}/cmdline", "rb") as f:
                cmd = f.read().decode("utf-8", "replace").replace("\x00", " ")
            if "xiaobu-stream" in cmd:
                return True
        except Exception:
            pass
    return False


def _own_listen_ports():
    """读当前(旧) portfwd.conf 里的 listen, 作为本服务自己的端口集合。
    仅用于 netstat 拿不到 pid 时的兜底判断。"""
    ports = set()
    try:
        for line in pathlib.Path(STREAM_CONF).read_text(errors="replace").splitlines():
            m = re.search(r"listen\s+\[?([0-9a-fA-F:.]+)\]?:(\d+)", line)
            if m:
                ports.add((_norm_listen_ip(m.group(1)), int(m.group(2))))
    except Exception:
        pass
    return ports


def _collect_listeners(force=False):
    """读取当前 TCP/UDP 监听表(2 秒缓存)。
    返回 (listeners, wildcards, own_ports):
      listeners: {(ip, port, proto): pid}
      wildcards: {(ip, port, proto)}  ip ∈ {"0.0.0.0","::","*"}
      own_ports: 旧 portfwd.conf 里的 (ip, port)"""
    now = time.time()
    c = _NETSTAT_CACHE
    if not force and (now - c["ts"]) < 2.0:
        return c["listeners"], c["wildcards"], c["own_ports"]
    listeners = {}
    wildcards = set()
    ok, out = system.run_shell("netstat -lntup 2>/dev/null", timeout=8)
    for line in (out or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "tcp6", "udp", "udp6"):
            continue
        proto = "tcp" if parts[0].startswith("tcp") else "udp"
        local = parts[3]
        if ":" not in local:
            continue
        ip_raw, port_s = local.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            continue
        ip = _norm_listen_ip(ip_raw)
        pid = 0
        prog = ""
        # BusyBox netstat 的 PID/Program 可能是 "8989/nginx: worker"(带空格),
        # 不能只看最后一列: 从后往前找含 '/' 的字段, 再拼接其后的词。
        for j in range(len(parts) - 1, 3, -1):
            f = parts[j]
            if "/" in f:
                pid_s, prog = f.split("/", 1)
                try:
                    pid = int(pid_s)
                except ValueError:
                    pid = 0
                prog = (prog + " " + " ".join(parts[j + 1:])).strip().rstrip(":")
                break
        if not prog:
            last = parts[-1]
            if last and last not in ("-", "LISTEN"):
                prog = last
        if ip in ("0.0.0.0", "::", "*", ""):
            wildcards.add((ip, port, proto))
        else:
            listeners[(ip, port, proto)] = (pid, prog)
    own_ports = _own_listen_ports()
    c.update({"ts": now, "listeners": listeners, "wildcards": wildcards, "own_ports": own_ports})
    return listeners, wildcards, own_ports


def _listen_conflict(ip, port, listeners, wildcards, own_ports, reserved):
    """判断 ip:port(tcp+udp) 是否已被其它进程占用。
    返回 (是否冲突, 原因)。本服务 xiaobu-stream 自己的监听不算冲突。"""
    ip = _norm_listen_ip(ip)
    if not ip or ip == "*":
        return False, ""
    # 0) IPTV/界面/反代的专用入口: 无条件让出
    if (ip, port) in reserved:
        return True, f"{ip}:{port} 已由 IPTV/界面/反代专用配置占用(保留)"
    is_v6 = ":" in ip
    wilds = ("::", "*") if is_v6 else ("0.0.0.0", "*")
    for proto in ("tcp", "udp"):
        owner = listeners.get((ip, port, proto))
        if owner is not None:
            pid, prog = owner
            prog_l = (prog or "").lower()
            # 本服务 xiaobu-stream nginx 自己的监听: 直接放行
            if prog_l.startswith("xiaobu-stream"):
                continue
            if pid and _pid_is_own_stream(pid):
                continue
            # 重启竞态: 旧 master 已退出(pid 读不到)或仍显示 nginx/worker,
            # 且该端口在本服务旧配置里 -> 认定为自己, 不跳过。
            if (ip, port) in own_ports and (
                not prog_l or "nginx" in prog_l or prog_l.startswith("worker")
            ):
                continue
            return True, f"{proto} {ip}:{port} 已被 {prog or '?'}(pid {pid or '?'}) 占用"
        for w in wilds:
            if (w, port, proto) in wildcards:
                return True, f"{proto} {w}:{port} 已被通配监听占用"
    return False, ""


def _generate_config(maps):
    head = (
        # 必须显式加载 stream 模块(nginx-full 的 stream 是 dynamic 编译, 不 load_module 会报 unknown directive "stream")
        "load_module /usr/lib/nginx/modules/ngx_stream_module.so;\n"
        "worker_processes auto;\n"
        "user root;\n"
        f"pid {PID_FILE};\n"
        "events { worker_connections 4096; }\n"
        "stream {\n"
        f"    include {STREAM_CONF};\n"
        "}\n"
    )
    body = []
    listeners, wildcards, own_ports = _collect_listeners()
    reserved = _reserved_listen_ports()
    for m in maps:
        if not m.get("enabled"):
            continue
        lp = m.get("listen_port")
        if not lp:
            continue
        la = m.get("listen_addr", "")
        ta = m.get("target_addr", "")
        tp = m.get("target_port")
        if not tp or not ta:
            continue
        if _is_follow_ip_rule(m):
            resolved_raw = _resolve_rule_listen_source(m)
            if not resolved_raw:
                log.warning(f"端口转发跳过 {la}:{lp} -> {ta}:{tp} (监听 IP 来源未就绪)")
                continue
            resolved_la = resolved_raw
        else:
            resolved_la = _resolve_listen_addr(la, lp)
        proto = _norm_protocol(m.get("protocol", "v6"))
        # 2026-12-06: 与其它 nginx/服务抢同一 IP:端口时直接跳过该条,
        # 否则 xiaobu-stream nginx 会因 bind 失败整体退出, 连累全部转发。
        conflict, why = _listen_conflict(resolved_la, lp, listeners, wildcards, own_ports, reserved)
        if conflict:
            log.warning(f"端口转发跳过 {la}:{lp} -> {ta}:{tp} ({why})")
            continue
        body.append("server {")
        for listen_line in _listen_parts(resolved_la, lp, proto):
            body.append("    " + listen_line)
        body.append(f"    proxy_pass {ta}:{tp};")
        body.append("}")
    return head, "\n".join(body)


@router.post("/apply")
async def apply_maps():
    ok, msg = _apply_now("手动应用")
    if not ok:
        return {"success": False, "message": f"应用失败: {msg[:200]}"}
    return {"success": True, "message": msg}


def _restart_nginx():
    # 杀掉所有旧的 xiaobu-stream nginx master(按完整命令行匹配, 不误杀 iptv-stream)。
    # 注意: BusyBox/iStoreOS 无 pkill, 用 for+ps+awk 兼容(不能靠 PID 文件, 会丢/漏杀)
    system.run_shell(
        "for p in $(ps w | grep 'nginx -c /etc/nginx/xiaobu-stream' | grep -v grep | awk '{print $1}'); do kill $p 2>/dev/null; done"
    )
    # 清理可能残留的 PID 文件
    system.run_shell(f"rm -f {PID_FILE}")
    # 先测试配置, 失败则返回错误不重启
    ok_cfg, cfg_out = system.run_shell(f"nginx -t -c {NGINX_CONF}")
    if not ok_cfg:
        return False, (cfg_out or "nginx 配置测试失败")
    # nginx 默认 daemon on 会自行后台并写 PID 文件, 命令本身立即返回。
    # 关键: 必须把 stdin/stdout/stderr 全重定向到 /dev/null, 否则 daemon 化的
    # nginx 会继承 subprocess 的捕获管道, 导致 run() 等管道 EOF 而超时。
    ok, out = system.run_shell(f"nginx -c {NGINX_CONF} </dev/null >/dev/null 2>&1")
    return ok, out


def _restart_nginx_async(reason: str = ""):
    """后台延迟重启 xiaobu-stream nginx(不阻塞当前请求).
    调用方(_apply_now)已先写好配置文件并 nginx -t 验证通过.
    修复(2026-08-23): 原用 `setsid /bin/sh -c '含大量嵌套单引号(...nginx: worker process...)复杂命令' &`
    在 BusyBox ash 下内外单引号冲突导致后台脚本解析失败, nginx 根本起不来(pid 残留).
    现改为: 把重启逻辑写成 /tmp 临时脚本文件(避免单引号嵌套), 再用 setsid sh 该文件后台执行.
    """
    from .logger import get_logger as _gl
    _log = _gl("portfwd")
    script = f"""#!/bin/sh
# xiaobu-stream nginx 后台重启(由 port_forward._restart_nginx_async 生成)
sleep 1
# 1) 按 conf 杀残留 master(携带 conf 名)
for p in $(ps w | grep '{NGINX_CONF}' | grep -v grep | awk '{{print $1}}'); do kill -9 $p 2>/dev/null; done
rm -f {PID_FILE}
# 2) 补杀孤儿 worker: 命令行含 'nginx: worker process' 且父进程=1 的残留 worker
for pid in $(ps w | grep 'nginx: worker process' | grep -v grep | awk '{{print $1}}'); do
  prp=$(awk '{{print $4}}' /proc/$pid/stat 2>/dev/null)
  [ "$prp" = "1" ] || continue
  exe=$(readlink /proc/$pid/exe 2>/dev/null)
  [ "$exe" = "/usr/sbin/nginx" ] || continue
  kill -9 $pid 2>/dev/null
done
# 3) 启动新进程
nginx -c {NGINX_CONF} </dev/null >>/var/log/xiaobu-net.log 2>&1
# 4) sleep 后校验 master 存活, 没起来则再补拉一次
sleep 2
if ! ps w | grep -q '{NGINX_CONF}'; then
  nginx -c {NGINX_CONF} </dev/null >>/var/log/xiaobu-net.log 2>&1
fi
"""
    script_path = "/tmp/xiaobu-stream-restart.sh"
    try:
        with open(script_path, "w") as f:
            f.write(script)
        import os as _os
        _os.chmod(script_path, 0o700)
        # 用 setsid + 无交互 stdin 后台执行(临时脚本里无单引号嵌套, BusyBox 可正确解析)
        system.run_shell(f"set -e; setsid sh {script_path} </dev/null >/dev/null 2>&1 &")
        _log.info(f"端口转发后台重启已触发({reason})")
    except Exception as ex:
        _log.warning(f"后台重启触发失败({reason}): {ex}")
