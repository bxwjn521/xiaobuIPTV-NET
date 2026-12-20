"""小布的网络设置 - 反向代理(功能8)
七层(HTTP/HTTPS)反向代理, 参考端口转发(port_forward.py)模式。
- 监听: 域名或IP + 端口; 协议 http/https(https 需选证书, 在源机完成 TLS 终结)
- 目标: 任意可达地址 + 端口(内网/公网/回环皆可), 协议 http/https
- 支持 WebSocket 升级(网关必需)
- 证书复用项目2 证书功能(/etc/ssl/xiaobu/)
- 数据存 UCI xiaobunet.@rprule[]
"""
import re
import os
import json
import time
import random

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("reverseproxy")
router = APIRouter()

RP_DIR = "/etc/nginx/xiaobu-net-rp"
RP_CONF = "/etc/nginx/xiaobu-rp.conf"
RP_RULES = f"{RP_DIR}/rules.conf"
PID_FILE = "/run/xiaobu-rp-nginx.pid"

CERT_DIR = "/etc/ssl/xiaobu"


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


def _int1(v):
    try:
        return int(v)
    except Exception:
        return 0


# ==================================================================
# 数据模型
# ==================================================================
class RpRule(BaseModel):
    listen_addr: str = ""        # 监听地址: 域名或IP(如 sub.example.com / 127.0.0.1)
    listen_port: int = 443
    listen_scheme: str = "https" # http / https
    cert: str = ""               # https 时的证书域名(对应 /etc/ssl/xiaobu/<domain>.crt)
    target_addr: str = ""        # 目标地址(内网/公网/回环均可)
    target_port: int = 80
    target_scheme: str = "http"  # http / https
    websocket: bool = True       # 支持 WebSocket 升级
    remark: str = ""
    enabled: bool = True


# ==================================================================
# 校验
# ==================================================================
def _valid_port(p):
    return isinstance(p, int) and 1 <= p <= 65535


def _valid_addr(s):
    """监听/目标地址: 允许域名、IPv4、IPv6(不带端口)"""
    s = (s or "").strip()
    if not s:
        return False
    if re.match(r"^[a-zA-Z0-9.\-]+$", s):
        return True
    if ":" in s:
        s2 = s.strip("[]")
        if re.match(r"^[0-9a-fA-F:]+$", s2):
            return True
    return False


def _norm_scheme(s, default="http"):
    s = (s or "").strip().lower()
    return s if s in ("http", "https") else default


def _cert_files(domain):
    """证书文件路径(项目2 证书功能输出)"""
    crt = f"{CERT_DIR}/{domain}.crt"
    key = f"{CERT_DIR}/{domain}.key"
    return crt, key


def _cert_exists(domain):
    crt, key = _cert_files(domain)
    return os.path.exists(crt) and os.path.exists(key)


# ==================================================================
# 安装的证书列表(供前端下拉)
# ==================================================================
@router.get("/certs")
async def list_available_certs():
    """列出 /etc/ssl/xiaobu/ 下可用的证书(供 https 规则选择)"""
    out = []
    try:
        if os.path.isdir(CERT_DIR):
            for fn in sorted(os.listdir(CERT_DIR)):
                if fn.endswith(".crt"):
                    dom = fn[:-4]
                    if _cert_exists(dom):
                        out.append({"domain": dom, "crt": f"{CERT_DIR}/{fn}", "key": f"{CERT_DIR}/{dom}.key"})
    except Exception as e:
        log.warning(f"读取证书目录失败: {e}")
    return {"success": True, "data": out}


# ==================================================================
# 端口查重(与端口转发/系统监听比对)
# ==================================================================
def _system_listen_ports():
    """读取系统当前监听端口(netstat), 排除本服务自身 nginx。返回 (v4_ports, v6_ports)"""
    own = ("nginx", "xiaobu-stream", "xiaobu-http", "xiaobu-rp")
    v4, v6 = set(), set()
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
            if any(o in low for o in own):
                continue
            is6 = "::" in line.split()[3] if len(line.split()) > 3 else False
            nums = re.findall(r":(\d{1,5})", line)
            if not nums:
                continue
            p = int(nums[-1])
            (v6 if is6 else v4).add(p)
    return v4, v6


def _rp_listen_conflict(port, listen_addr, exclude_id=None):
    """与其它反代规则查重: 同端口 + 地址重叠(都含某地址或都通配)"""
    rules = _load_rules()
    for r in rules:
        if exclude_id and str(r.get("id")) == str(exclude_id):
            continue
        if not r.get("enabled"):
            continue
        if _int1(r.get("listen_port")) != port:
            continue
        a1 = (r.get("listen_addr") or "").strip()
        a2 = (listen_addr or "").strip()
        if not a1 or not a2 or a1 == a2:
            return r
    return None


# ==================================================================
# CRUD (UCI xiaobunet.@rprule[])
# ==================================================================
def _load_rules():
    rules = []
    ok, out = system.run(["uci", "show", "xiaobunet"])
    if not ok:
        return rules
    sections = {}
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@rprule\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            sections.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    for idx, attrs in sections.items():
        rid = attrs.get("id", "")
        if not rid:
            rid = "r" + str(int(time.time() * 1000)) + hex(random.getrandbits(32))[2:].zfill(8)
            _uci(["set", f"xiaobunet.@rprule[{idx}].id={rid}"])
        rules.append({
            "id": rid,
            "index": int(idx),
            "listen_addr": attrs.get("listen_addr", ""),
            "listen_port": _int1(attrs.get("listen_port")),
            "listen_scheme": _norm_scheme(attrs.get("listen_scheme", "https"), "https"),
            "cert": attrs.get("cert", ""),
            "target_addr": attrs.get("target_addr", ""),
            "target_port": _int1(attrs.get("target_port")),
            "target_scheme": _norm_scheme(attrs.get("target_scheme", "http"), "http"),
            "websocket": attrs.get("websocket", "1") == "1",
            "remark": attrs.get("remark", ""),
            "enabled": attrs.get("enabled", "1") == "1",
        })
    if any(True for _ in sections):
        _uci(["commit", "xiaobunet"])
    return rules


def rp_domain_in_use(domain, exclude_id=None):
    """域名是否已被反向代理规则的监听地址占用(供其他功能互斥检查调用)"""
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return False
    for r in _load_rules():
        if exclude_id and str(r.get("id")) == str(exclude_id):
            continue
        a = (r.get("listen_addr") or "").strip().lower().strip(".")
        if a and a == d:
            return True
    return False


def rp_endpoints(addr, port, scheme="https"):
    """计算反向代理规则实际绑定的 TCP 监听端点(区分 IPv4/IPv6、具体地址与通配)."""
    lines = _listen_lines({
        "listen_addr": addr or "",
        "listen_port": _int1(port),
        "listen_scheme": _norm_scheme(scheme, "https"),
    })
    from . import port_forward as pf_mod
    return pf_mod._endpoints_from_listen_lines(lines)


def rp_rule_endpoints(rule):
    rule = rule or {}
    return rp_endpoints(
        rule.get("listen_addr", ""),
        rule.get("listen_port", 0),
        rule.get("listen_scheme", "https"),
    )


def rp_conflicts(port, endpoints, exclude_id=None):
    """端口+监听端点是否与已有反向代理规则冲突(同端口且地址族/地址重叠)。
    返回冲突规则信息, 无冲突返回 None. 供端口转发互斥检查调用."""
    from . import port_forward as pf_mod
    p = _int1(port)
    if not (1 <= p <= 65535):
        return None
    for r in _load_rules():
        if exclude_id and str(r.get("id")) == str(exclude_id):
            continue
        if _int1(r.get("listen_port")) != p:
            continue
        eps = rp_rule_endpoints(r)
        if pf_mod.endpoints_overlap(endpoints, eps):
            out = dict(r)
            out["endpoints"] = sorted(eps)
            return out
    return None


def _rp_domain_conflict(listen_addr, exclude_id=None):
    """反代监听域名与 公网穿透 / WireGuard 的互斥检查(与 DDNS 不互斥; 与端口转发仅同端口互斥)"""
    a = (listen_addr or "").strip().lower().strip(".")
    if not a:
        return ""
    try:
        from . import stun as stun_mod
        if stun_mod._stun_domain_in_use(a):
            return "IPV4公网穿透"
    except Exception as e:
        log.warning(f"检查公网穿透域名冲突失败: {e}")
    try:
        from . import wireguard as wg_mod
        if wg_mod.wg_domain_in_use(a):
            return "WireGuard"
    except Exception as e:
        log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    return ""


def _find_idx(ident):
    ok, out = system.run(["uci", "show", "xiaobunet"])
    if not ok:
        return -1
    sections = {}
    for line in out.splitlines():
        m = re.match(r"xiaobunet\.@rprule\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            sections.setdefault(m.group(1), {})[m.group(2)] = m.group(3).strip().strip("'\"")
    for idx, attrs in sections.items():
        if str(attrs.get("id", "")) == str(ident):
            return int(idx)
    if str(ident).isdigit() and int(ident) in [int(k) for k in sections.keys()]:
        return int(ident)
    return -1


def _write_rule_sect(sect, body):
    """按 UCI section 名写入(新建时 uci add 直接返回段名, 比 @rprule[idx] 稳)"""
    if not sect.startswith("xiaobunet."):
        sect = f"xiaobunet.{sect}"
    _uci(["set", f"{sect}.listen_addr={body.listen_addr}"])
    _uci(["set", f"{sect}.listen_port={body.listen_port}"])
    _uci(["set", f"{sect}.listen_scheme={body.listen_scheme}"])
    _uci(["set", f"{sect}.cert={body.cert}"])
    _uci(["set", f"{sect}.target_addr={body.target_addr}"])
    _uci(["set", f"{sect}.target_port={body.target_port}"])
    _uci(["set", f"{sect}.target_scheme={body.target_scheme}"])
    _uci(["set", f"{sect}.websocket={1 if body.websocket else 0}"])
    _uci(["set", f"{sect}.remark={body.remark}"])
    _uci(["set", f"{sect}.enabled={1 if body.enabled else 0}"])


def _write_rule(idx, body):
    p = f"xiaobunet.@rprule[{idx}]"
    _uci(["set", f"{p}.listen_addr={body.listen_addr}"])
    _uci(["set", f"{p}.listen_port={body.listen_port}"])
    _uci(["set", f"{p}.listen_scheme={body.listen_scheme}"])
    _uci(["set", f"{p}.cert={body.cert}"])
    _uci(["set", f"{p}.target_addr={body.target_addr}"])
    _uci(["set", f"{p}.target_port={body.target_port}"])
    _uci(["set", f"{p}.target_scheme={body.target_scheme}"])
    _uci(["set", f"{p}.websocket={1 if body.websocket else 0}"])
    _uci(["set", f"{p}.remark={body.remark}"])
    _uci(["set", f"{p}.enabled={1 if body.enabled else 0}"])


@router.get("/rules")
async def list_rules():
    return {"success": True, "data": _load_rules()}


@router.post("/rule")
async def add_rule(body: RpRule):
    if not _valid_port(body.listen_port):
        raise HTTPException(400, "监听端口非法(1-65535)")
    if not _valid_port(body.target_port):
        raise HTTPException(400, "目标端口非法(1-65535)")
    if not _valid_addr(body.target_addr):
        raise HTTPException(400, "目标地址应为IP或域名")
    if body.listen_addr and not _valid_addr(body.listen_addr):
        raise HTTPException(400, "监听地址应为域名或IP")
    if body.listen_addr:
        conflict = _rp_domain_conflict(body.listen_addr)
        if conflict:
            raise HTTPException(400, f"域名 {body.listen_addr} 已在{conflict}中使用，反向代理与{conflict}互斥，不能添加")
    try:
        from . import port_forward as pf_mod
        rp_eps = rp_endpoints(body.listen_addr, body.listen_port, body.listen_scheme)
        hit = pf_mod.portfwd_conflicts(body.listen_port, rp_eps)
        if hit:
            hit_name = hit.get("remark") or hit.get("listen_addr") or f"#{hit.get('index')}"
            raise HTTPException(400, f"监听 {body.listen_addr or '*'} : {body.listen_port} 与端口转发规则「{hit_name}」同端口且监听地址重叠，反向代理与端口转发互斥")
    except HTTPException:
        raise
    except Exception as e:
        log.warning(f"检查端口转发监听地址冲突失败: {e}")
    err = _system_port_error(body.listen_port, body.listen_addr)
    if err:
        raise HTTPException(400, err)
    if _norm_scheme(body.listen_scheme, "https") == "https":
        if not body.cert:
            raise HTTPException(400, "HTTPS 监听必须选择证书")
        if not _cert_exists(body.cert):
            raise HTTPException(400, f"证书不存在: {body.cert}")
    dup = _rp_listen_conflict(body.listen_port, body.listen_addr)
    if dup:
        raise HTTPException(400, f"监听端口 {body.listen_port} 与已有规则「{dup.get('remark') or dup.get('listen_addr')}」冲突,请更换")
    ok, sect = system.run(["uci", "add", "xiaobunet", "rprule"])
    sect = (sect or "").strip()
    if not ok or not sect:
        raise HTTPException(500, f"创建规则失败: {sect}")
    # uci add 返回的是裸段名(如 cfg1c581f), 必须补上包名前缀才能 set
    full = sect if sect.startswith("xiaobunet.") else f"xiaobunet.{sect}"
    rid = "r" + str(int(time.time() * 1000)) + hex(random.getrandbits(32))[2:].zfill(8)
    _uci(["set", f"{full}.id={rid}"])
    _write_rule_sect(full, body)
    _uci(["commit", "xiaobunet"])
    ok, msg = _apply_now("新增规则")
    _sync_firewall()
    return {"success": True, "message": "已添加并应用" if ok else f"已保存, 应用失败: {msg[:150]}"}


@router.put("/rule/{ident}")
async def update_rule(ident: str, body: RpRule):
    idx = _find_idx(ident)
    if idx < 0:
        raise HTTPException(404, "规则不存在")
    if not _valid_port(body.listen_port) or not _valid_port(body.target_port):
        raise HTTPException(400, "端口非法")
    if not _valid_addr(body.target_addr):
        raise HTTPException(400, "目标地址非法")
    if body.listen_addr and not _valid_addr(body.listen_addr):
        raise HTTPException(400, "监听地址应为域名或IP")
    old_addr_raw = _uci(["get", f"xiaobunet.@rprule[{idx}].listen_addr"])[1].strip().strip("'\"")
    old_addr = (old_addr_raw or "").strip().lower().strip(".")
    new_addr = (body.listen_addr or "").strip().lower().strip(".")
    if new_addr and new_addr != old_addr:
        conflict = _rp_domain_conflict(body.listen_addr, exclude_id=ident)
        if conflict:
            raise HTTPException(400, f"域名 {body.listen_addr} 已在{conflict}中使用，反向代理与{conflict}互斥，不能使用该域名")
    old_port_raw = _uci(["get", f"xiaobunet.@rprule[{idx}].listen_port"])[1].strip().strip("'\"")
    old_port = _int1(old_port_raw) if old_port_raw else None
    if old_port is None or old_port != body.listen_port or old_addr != new_addr:
        try:
            from . import port_forward as pf_mod
            rp_eps = rp_endpoints(body.listen_addr, body.listen_port, body.listen_scheme)
            hit = pf_mod.portfwd_conflicts(body.listen_port, rp_eps)
            if hit:
                hit_name = hit.get("remark") or hit.get("listen_addr") or f"#{hit.get('index')}"
                raise HTTPException(400, f"监听 {body.listen_addr or '*'} : {body.listen_port} 与端口转发规则「{hit_name}」同端口且监听地址重叠，反向代理与端口转发互斥，不能使用该监听")
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"检查端口转发监听地址冲突失败: {e}")
    err = _system_port_error(body.listen_port, body.listen_addr)
    if err:
        raise HTTPException(400, err)
    if _norm_scheme(body.listen_scheme, "https") == "https" and not _cert_exists(body.cert):
        raise HTTPException(400, f"证书不存在: {body.cert}")
    dup = _rp_listen_conflict(body.listen_port, body.listen_addr, exclude_id=ident)
    if dup:
        raise HTTPException(400, f"监听端口 {body.listen_port} 与已有规则冲突,请更换")
    _write_rule(idx, body)
    _uci(["commit", "xiaobunet"])
    ok, msg = _apply_now("修改规则")
    _sync_firewall()
    return {"success": True, "message": "已保存并应用" if ok else f"已保存, 应用失败: {msg[:150]}"}


@router.delete("/rule/{ident}")
async def delete_rule(ident: str):
    idx = _find_idx(ident)
    if idx < 0:
        raise HTTPException(404, "规则不存在")
    cur = _uci(["get", f"xiaobunet.@rprule[{idx}].listen_port"])[1].strip().strip(chr(39) + chr(34))
    _uci(["delete", f"xiaobunet.@rprule[{idx}]"])
    _uci(["commit", "xiaobunet"])
    ok, msg = _apply_now("删除规则")
    _sync_firewall()
    return {"success": True, "message": "已删除并应用" if ok else f"已删除, 应用失败: {msg[:150]}"}


@router.post("/rule/{ident}/toggle")
async def toggle_rule(ident: str):
    idx = _find_idx(ident)
    if idx < 0:
        raise HTTPException(404, "规则不存在")
    cur = _uci(["get", f"xiaobunet.@rprule[{idx}].enabled"])[1].strip().strip("'\"") or "1"
    new = "0" if cur == "1" else "1"
    _uci(["set", f"xiaobunet.@rprule[{idx}].enabled={new}"])
    _uci(["commit", "xiaobunet"])
    _apply_now("切换状态")
    _sync_firewall()
    return {"success": True, "message": "已启用" if new == "1" else "已停用"}


# ==================================================================
# 生成 nginx 配置(独立实例) + 应用
# ==================================================================
def _resolve_listen_addr(addr, port):
    """监听地址为域名时 -> 从本地 DDNS 记录解析出当前实际 IP。
    DDNS 记录的地址变动时, 这里随之变动(每次 apply 重新解析), 实现自动同步。
    非域名(纯IP/空)原样返回; IPv6 结果带 [] 供 nginx listen。"""
    if not addr:
        return addr
    s = addr.strip()
    if all(c in "0123456789abcdefABCDEF:." for c in s):
        return s
    ddns_ipv6 = ""
    try:
        import json as _json
        import pathlib as _pl
        from . import config as _cfg
        from . import ddns as _ddns
        rec_file = _cfg.DATA_DIR / "ddns" / "records.json"
        if rec_file.exists():
            recs = _json.loads(_pl.Path(rec_file).read_text()) or []
            dom = s.rstrip(".").lower()
            for r in recs:
                if (r.get("domain") or "").strip().rstrip(".").lower() != dom:
                    continue
                src = r.get("ipv6_source", "") or ""
                if src == "item":
                    item_id = r.get("ipv6_item_id", "")
                    if item_id:
                        for e in _ddns._multiipv6_entries():
                            if e.get("id") == item_id:
                                ddns_ipv6 = _ddns._build_ipv6_from_entry(e) or ""
                                break
                elif src == "wan":
                    ddns_ipv6 = _ddns._get_wan_ipv6() or ""
                else:
                    ddns_ipv6 = (r.get("ipv6") or "").strip() or (r.get("last_ipv6") or "").strip()
                if ddns_ipv6:
                    break
    except Exception as ex:
        log.warning(f"查询 DDNS 记录解析 {addr} 失败: {ex}")
    if ddns_ipv6:
        log.info(f"反代监听 {addr} 命中本地DDNS -> {ddns_ipv6}")
        return f"[{ddns_ipv6}]" if ":" in ddns_ipv6 else ddns_ipv6
    return addr


def _is_wildcard_addr(addr):
    """监听地址是否为空/通配(会占用所有地址, 与 uhttpd/dropbear 冲突)"""
    a = (addr or "").strip().lower()
    return a in ("", "*", "0.0.0.0", "::", "[::]")


def _resolve_ipv6_for_guard(addr):
    """把监听地址解析成 IPv6（优先本地 DDNS 记录, 再系统 DNS AAAA）"""
    if not addr:
        return ""
    resolved = _resolve_listen_addr(addr, 443)
    s = (resolved or "").strip().strip("[]")
    if ":" in s:
        return s
    try:
        import socket
        for info in socket.getaddrinfo(s, None, socket.AF_INET6):
            ip = (info[4][0] or "").split("%")[0]
            if ip:
                return ip
    except Exception:
        pass
    return ""


def _system_port_error(port, listen_addr):
    """80/22/443 只允许绑定 ui_access 空出的其他 IPv6。

    iStoreOS 选中的那条地址的 80/22/443 由 uhttpd/dropbear 占用, 不允许
    反向代理再绑过去; 空地址/通配地址同样不允许(会占所有地址)。
    """
    if port not in (80, 22, 443):
        return None
    if _is_wildcard_addr(listen_addr):
        return f"端口 {port} 不能监听全部地址(会与 iStoreOS 的 uhttpd/dropbear 冲突)，请选择空出的其他 IPv6"
    ip = _resolve_ipv6_for_guard(listen_addr)
    if not ip:
        return f"端口 {port} 只能绑定 ui_access 空出的其他 IPv6，当前地址 {listen_addr or '*'} 无法解析为空出的 IPv6"
    try:
        from .ui_access import get_freed_ipv6_set
        freed = {x.lower() for x in (get_freed_ipv6_set() or set())}
    except Exception:
        freed = set()
    if ip.lower() not in freed:
        return f"端口 {port} 只能绑定 ui_access 空出的其他 IPv6，iStoreOS 这条地址的 {port} 已被系统占用"
    return None


def _listen_lines(r):
    """生成 listen 指令"""
    port = _int1(r.get("listen_port"))
    addr = (r.get("listen_addr") or "").strip()
    scheme = _norm_scheme(r.get("listen_scheme", "https"), "https")
    ssl_suffix = " ssl" if scheme == "https" else ""
    lines = []
    resolved = _resolve_listen_addr(addr, port) if addr else ""
    if resolved and ":" in resolved:    # IPv6(已带方括号)
        lines.append(f"listen {resolved}:{port}{ssl_suffix};")
    elif resolved:                      # IPv4
        lines.append(f"listen {resolved}:{port}{ssl_suffix};")
    else:
        lines.append(f"listen {port}{ssl_suffix};")
    return lines


# ==================================================================
# 防火墙放行 (TCP+UDP; 按规则用到的端口去重, 同端口只建一对)
# 反代按端口去重放行, 同端口(如443)只建 tcp+udp 各一条, 多条反代共用。
# ==================================================================
def _sync_firewall(rules=None):
    """按当前启用的反代规则, 去重放行其监听端口(TCP+UDP)。
    同端口(如 443)只建一条规则, 多条反代共用; 不再使用的端口自动回收。

    2026-10-07 修复(事故): 原先反代与端口转发共用 xiaobunet-owned- 前缀,
    回收差集时会把"端口转发的同名前缀规则"当垃圾删掉(建反代/重启即触发)。
    现反代独立使用 RP_RULE_PREFIX(xiaobunet-rp-), 与端口转发互不干扰。"""
    from . import firewall_auto
    from .firewall_auto import RP_RULE_PREFIX
    if rules is None:
        rules = _load_rules()
    want = set()
    for r in rules:
        if not r.get("enabled"):
            continue
        lp = _int1(r.get("listen_port"))
        if 1 <= lp <= 65535:
            want.add(lp)
    # 放行缺少的(TCP+UDP), 仅操作反代自己的前缀
    for p in want:
        for proto in ("tcp", "udp"):
            firewall_auto.auto_open_port(int(p), proto, prefix=RP_RULE_PREFIX)
    # 回收不再需要的(仅回收反代自己前缀、现已无规则使用的端口)
    existing = _rp_firewall_ports()
    for p in existing - want:
        for proto in ("tcp", "udp"):
            firewall_auto.auto_close_port(int(p), proto, prefix=RP_RULE_PREFIX)
    _fw_reload()


def _rp_firewall_ports():
    """读取本项目反代已放行的端口集合(规则名 xiaobunet-rp-<port>-tcp/udp)。"""
    ports = set()
    try:
        ok, out = system.run(["uci", "show", "firewall"])
        if ok:
            import re as _re
            for line in out.splitlines():
                m = _re.search(r"name='xiaobunet-rp-(\d+)-(?:tcp|udp)'", line)
                if m:
                    ports.add(int(m.group(1)))
    except Exception:
        pass
    return ports


def _fw_reload():
    """后台重载防火墙(不阻塞请求)"""
    system.run_shell("setsid /etc/init.d/firewall reload >/dev/null 2>&1 &", timeout=2)


def _generate_config(rules):
    head = (
        "worker_processes auto;\n"
        "user root;\n"
        f"pid {PID_FILE};\n"
        "events { worker_connections 4096; }\n"
        "http {\n"
        "    access_log off;\n"
        "    client_max_body_size 128M;\n"
        "    map $http_upgrade $connection_upgrade { default upgrade; '' close; }\n"
        f"    include {RP_RULES};\n"
        "}\n"
    )
    body = []
    for r in rules:
        if not r.get("enabled"):
            continue
        ta = (r.get("target_addr") or "").strip()
        tp = _int1(r.get("target_port"))
        if not ta or not tp:
            continue
        scheme = _norm_scheme(r.get("listen_scheme", "https"), "https")
        tscheme = _norm_scheme(r.get("target_scheme", "http"), "http")
        body.append("server {")
        for ln in _listen_lines(r):
            body.append("    " + ln)
        if r.get("listen_addr"):
            # 域名则用 server_name; IP 不设 server_name
            if not re.match(r"^[0-9.]+$", r.get("listen_addr", "")) and ":" not in r.get("listen_addr", ""):
                body.append(f"    server_name {r.get('listen_addr')};")
        if scheme == "https":
            crt, key = _cert_files(r.get("cert", ""))
            body.append(f"    ssl_certificate {crt};")
            body.append(f"    ssl_certificate_key {key};")
            body.append("    ssl_protocols TLSv1.2 TLSv1.3;")
        body.append("    location / {")
        body.append(f"        proxy_pass {tscheme}://{ta}:{tp};")
        body.append("        proxy_http_version 1.1;")
        if r.get("websocket", True):
            body.append("        proxy_set_header Upgrade $http_upgrade;")
            body.append('        proxy_set_header Connection $connection_upgrade;')
        body.append("        proxy_set_header Host $host;")
        body.append("        proxy_set_header X-Real-IP $remote_addr;")
        body.append("        proxy_set_header X-Forwarded-For $remote_addr;")  # 覆盖(非追加), 防伪造
        body.append("        proxy_set_header X-Forwarded-Proto $scheme;")
        body.append("        proxy_read_timeout 900s;")
        body.append("        proxy_send_timeout 900s;")
        body.append("        proxy_buffering off;")
        body.append("    }")
        body.append("}")
    return head, "\n".join(body)


def _apply_now(reason):
    """重写配置并重启独立 nginx(后台, 不阻塞请求)"""
    try:
        rules = _load_rules()
        head, body = _generate_config(rules)
        os.makedirs(RP_DIR, exist_ok=True)
        with open(RP_CONF, "w") as f:
            f.write(head)
        with open(RP_RULES, "w") as f:
            f.write(body)
        ok_cfg, cfg_out = system.run_shell(f"nginx -t -c {RP_CONF}")
        if not ok_cfg:
            log.error(f"反向代理应用({reason}): 配置测试失败 {cfg_out}")
            return False, (cfg_out or "nginx 配置测试失败")
        _restart_nginx_async(reason)
        return True, "反向代理已应用"
    except Exception as ex:
        log.error(f"反向代理应用({reason})异常: {ex}")
        return False, str(ex)


@router.post("/apply")
async def apply_rules():
    ok, msg = _apply_now("手动应用")
    if not ok:
        return {"success": False, "message": f"应用失败: {msg[:200]}"}
    return {"success": True, "message": msg}


def _restart_nginx_async(reason=""):
    """后台重启 xiaobu-rp nginx(避免阻塞当前请求)。

    2026-10-18 修复(事故): 原逻辑只用 ps w | grep RP_CONF 杀进程并判断是否在跑。
    当 master 已退出、只剩 worker 残留时: pid 文件被清成 0 字节, reload 报
    invalid PID number; worker 仍占 443 导致新 master bind 失败; grep 又能匹配到
    残留 worker 而误判已在运行 -> 新规则永远不生效, 外部 Connection refused。
    修复: 按 pid 精确杀 master + 兜底杀全部残留 + 轮询确认进程消失 +
    启动后校验 pid 有效且每个 listen 地址真的在监听 + 失败重试 3 次。
    """
    script = f"""#!/bin/sh
LOG=/var/log/xiaobu-net.log
CONF={RP_CONF}
PIDF={PID_FILE}

log_msg() {{ echo "[$(date '+%Y-%m-%d %H:%M:%S')] [rp-restart] $*" >> "$LOG"; }}

pid_alive() {{
    [ -n "$1" ] && [ -d "/proc/$1" ] && return 0
    return 1
}}

kill_all_rp() {{
    # 2026-10-23 修复(事故): 原逻辑用 `ps w | grep -F "$CONF"` 找进程,
    # 但 nginx worker 的命令行是 "nginx: worker process", 不含 conf 路径,
    # 只有 master 命令行含 conf。于是: master 被杀后 grep 立刻为空 -> 误判"已清空" ->
    # 残留 worker 仍占着 443 -> 新 master bind 失败(98: Address in use)。
    # 现改为: 按 ppid 进程树找齐 master+worker, 先 TERM 优雅停止, 确认全退再启动。
    MASTER=""
    if [ -s "$PIDF" ]; then
        MASTER=$(cat "$PIDF" 2>/dev/null)
    fi
    if ! pid_alive "$MASTER"; then
        MASTER=$(ps w | grep -F "$CONF" | grep -v grep | awk '{{print $1}}' | head -1)
    fi

    # 收集该 master 的所有子进程(worker), 用 /proc/<pid>/stat 第4字段 ppid 判断
    CHILDREN=""
    if pid_alive "$MASTER"; then
        for p in $(ls /proc 2>/dev/null | grep -E "^[0-9]+$"); do
            PP=$(awk '{{print $4}}' /proc/$p/stat 2>/dev/null)
            [ "$PP" = "$MASTER" ] && CHILDREN="$CHILDREN $p"
        done
    fi

    if [ -n "$MASTER" ] || [ -n "$CHILDREN" ]; then
        log_msg "stop master=$MASTER children=[$CHILDREN]"
    fi

    # 1) 先 TERM 优雅停止(nginx 收到 TERM 会自己收掉 worker, 端口随 socket 关闭释放)
    pid_alive "$MASTER" && kill -TERM "$MASTER" 2>/dev/null

    # 2) 等待 master + 全部 worker 退出(最多 15s)
    N=0
    ALIVE=1
    while [ "$N" -lt 30 ]; do
        ALIVE=0
        pid_alive "$MASTER" && ALIVE=1
        for p in $CHILDREN; do pid_alive "$p" && ALIVE=1; done
        [ "$ALIVE" = "0" ] && break
        N=$((N + 1))
        sleep 0.5
    done

    # 3) 兜底强杀仍未退的
    if [ "$ALIVE" = "1" ]; then
        log_msg "WARN: graceful stop timeout, force kill"
        pid_alive "$MASTER" && kill -9 "$MASTER" 2>/dev/null
        for p in $CHILDREN; do pid_alive "$p" && kill -9 "$p" 2>/dev/null; done
        N=0
        while [ "$N" -lt 20 ]; do
            LEFT=0
            pid_alive "$MASTER" && LEFT=1
            for p in $CHILDREN; do pid_alive "$p" && LEFT=1; done
            [ "$LEFT" = "0" ] && break
            N=$((N + 1))
            sleep 0.5
        done
        [ "$LEFT" = "1" ] && log_msg "ERROR: some rp process still alive after SIGKILL"
    fi

    rm -f "$PIDF"

    # 4) 再等端口真正释放(进程消失 != 端口立即可用)
    RW=0
    while [ "$RW" -lt 20 ]; do
        BUSY=0
        for A in $(grep -oE "listen \[[0-9a-fA-F:]+\]:[0-9]+" "$CONF" 2>/dev/null | sed "s/listen //" | tr -d "[]"); do
            TADDR=${{A%:*}}
            TPORT=${{A##*:}}
            netstat -lnt 2>/dev/null | grep -q "$TADDR:$TPORT" && BUSY=1
        done
        [ "$BUSY" = "0" ] && break
        RW=$((RW + 1))
        sleep 0.5
    done
    [ "$BUSY" = "1" ] && log_msg "WARN: listen port still busy after wait"
    return 0
}}

start_once() {{
    nginx -c "$CONF" </dev/null >>"$LOG" 2>&1
    sleep 2
    M=$(cat "$PIDF" 2>/dev/null)
    if ! pid_alive "$M"; then
        return 1
    fi
    MISS=0
    for A in $(grep -oE 'listen \[[0-9a-fA-F:]+\]:[0-9]+' "$CONF" 2>/dev/null | sed 's/listen //' | tr -d '[]'); do
        ADDR=${{A%:*}}
        PORT=${{A##*:}}
        netstat -lnt 2>/dev/null | grep -q "$ADDR:$PORT" || MISS=$((MISS + 1))
    done
    if [ "$MISS" -gt 0 ]; then
        log_msg "WARN: $MISS listen address(es) not listening yet"
        return 1
    fi
    return 0
}}

sleep 1
kill_all_rp

TRIES=0
OK=0
while [ "$TRIES" -lt 3 ]; do
    TRIES=$((TRIES + 1))
    if start_once; then
        OK=1
        log_msg "rp nginx started (try=$TRIES)"
        break
    fi
    log_msg "rp nginx start failed (try=$TRIES)"
    sleep $((TRIES * 3))
    kill_all_rp
done
[ "$OK" = "0" ] && log_msg "ERROR: rp nginx failed to start after 3 tries"
"""
    script_path = "/tmp/xiaobu-rp-restart.sh"
    try:
        with open(script_path, "w") as f:
            f.write(script)
        os.chmod(script_path, 0o700)
        system.run_shell(f"setsid sh {script_path} </dev/null >/dev/null 2>&1 &")
        log.info(f"反向代理后台重启已触发({reason})")
    except Exception as ex:
        log.warning(f"反向代理后台重启失败({reason}): {ex}")
