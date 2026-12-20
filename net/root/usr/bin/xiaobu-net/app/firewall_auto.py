"""小布的网络设置 - 防火墙自动化(项目1+2通用需求)
核心:新增端口转发/放行规则时,自动添加对应防火墙放行规则,用户不用手动改。
用 uci 操作 firewall.@rule,统一置顶。
"""
import re
import json
from fastapi import APIRouter, HTTPException

from . import system
from .logger import get_logger

log = get_logger("fw")
router = APIRouter()

FW_RULE_PREFIX = "xiaobunet-owned-"   # 本项目管理的防火墙规则名前缀(带标签, 卸载/清理只操作此标签, 不误删手动规则)
LEGACY_FW_PREFIX = "xiaobu-port-"       # 旧版本无标签前缀, 首次同步时迁移到新标签(避免升级后孤儿/重复规则)
RP_RULE_PREFIX = "xiaobunet-rp-"         # 反向代理(reverse_proxy)专用前缀 —— 与端口转发(xiaobunet-owned-)隔离,
                                          # 避免反代 _sync_firewall 的"回收差集"把端口转发放行规则误删(2026-10-07 事故)


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


# ==================================================================
# 防火墙规则管理
# ==================================================================
def _list_rules():
    """列出 firewall @rule 所有规则"""
    rules = []
    ok, out = system.run(["uci", "show", "firewall"])
    if not ok:
        return rules
    for line in out.splitlines():
        m = re.match(r"firewall\.@rule\[(\d+)\]\.(\w+)=(.*)", line)
        if m:
            idx = int(m.group(1))
            key, val = m.group(2), m.group(3).strip().strip("'\"")
            # 合并
            found = next((r for r in rules if r["index"] == idx), None)
            if found:
                found[key] = val
            else:
                rules.append({"index": idx, key: val})
    return rules


@router.get("/rules")
async def list_fw_rules():
    """列出所有防火墙放行规则(本项目 + 系统)"""
    return {"success": True, "data": _list_rules()}


@router.post("/open-port")
async def open_port(body: dict):
    """手动放行一个端口"""
    port = body.get("port")
    proto = body.get("proto", "tcp")
    ipv6 = body.get("ipv6", "")
    ok = auto_open_port(port, proto, ipv6=ipv6)
    if not ok:
        raise HTTPException(500, "放行失败")
    return {"success": True, "message": f"已放行端口 {port}/{proto}"}


@router.post("/close-port")
async def close_port(body: dict):
    """关闭一个端口的放行"""
    port = body.get("port")
    auto_close_port(port, body.get("proto", "tcp"))
    return {"success": True, "message": f"已回收端口 {port}"}


@router.post("/sync")
async def sync_fw():
    """全量重算防火墙规则(按当前所有活跃端口)"""
    ok = sync_firewall()
    return {"success": ok, "message": "防火墙规则已同步" if ok else "同步失败"}


# ==================================================================
# 核心:自动放行/回收
# ==================================================================
def auto_open_port(port, proto="tcp", ipv6="", prefix=None):
    """自动放行一个端口(幂等,已存在则更新)。prefix 默认 FW_RULE_PREFIX(端口转发);
    反向代理传 RP_RULE_PREFIX, 两套规则名隔离, 互不误删。"""
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return False
    # 规则名带 proto, tcp/udp 各自独立(否则 _open_firewall 对 tcp+udp 各调时, udp 会被幂等跳过)
    rule_name = f"{prefix or FW_RULE_PREFIX}{port}-{proto}"
    rules = _list_rules()
    # 已存在则跳过
    for r in rules:
        if r.get("name") == rule_name:
            return True
    _uci(["add", "firewall", "rule"])
    _uci(["set", f"firewall.@rule[-1].name={rule_name}"])
    _uci(["set", "firewall.@rule[-1].src=wan"])
    _uci(["set", "firewall.@rule[-1].target=ACCEPT"])
    _uci(["set", f"firewall.@rule[-1].dest_port={port}"])
    _uci(["set", f"firewall.@rule[-1].proto={proto}"])
    if ipv6 and ":" in ipv6:
        _uci(["set", "firewall.@rule[-1].family=ipv6"])
        _uci(["set", f"firewall.@rule[-1].dest_ip={ipv6}"])
    else:
        _uci(["set", "firewall.@rule[-1].family=any"])
    _uci(["commit", "firewall"])
    _move_to_top(rule_name)
    log.info(f"自动放行端口 {port}/{proto} (ipv6={ipv6 or 'any'})")
    return True


def auto_close_port(port, proto="tcp", prefix=None):
    """回收端口放行(删除本插件创建的规则)。prefix 默认 FW_RULE_PREFIX;
    反向代理传 RP_RULE_PREFIX, 避免误删端口转发的同端口规则。"""
    rule_name = f"{prefix or FW_RULE_PREFIX}{port}-{proto}"
    rules = _list_rules()
    for r in rules:
        if r.get("name") == rule_name:
            _uci(["delete", f"firewall.@rule[{r['index']}]"])
            _uci(["commit", "firewall"])
            log.info(f"回收端口放行 {port}")
            return True
    return False


def _move_to_top(rule_name):
    """把指定规则移到最前
    注意: uci reorder 语法是 <config>.<section>=<position>(等号), 用空格会报 Usage 且不生效。
    """
    rules = _list_rules()
    idx = None
    for r in rules:
        if r.get("name") == rule_name:
            idx = r["index"]
            break
    if idx is not None:
        _uci(["reorder", f"firewall.@rule[{idx}]=0"])
        _uci(["commit", "firewall"])


def _migrate_legacy_rules():
    """把旧版无标签规则名(xiaobu-port-*)迁移到新标签(xiaobunet-owned-)。
    升级后旧规则不残留、不重复; 只迁移本项目旧前缀, 不动其他规则。"""
    rules = _list_rules()
    for r in rules:
        name = r.get("name", "")
        if name.startswith(LEGACY_FW_PREFIX):
            new_name = FW_RULE_PREFIX + name[len(LEGACY_FW_PREFIX):]
            _uci(["set", f"firewall.@rule[{r['index']}].name={new_name}"])
    _uci(["commit", "firewall"])


def sync_firewall():
    """全量同步:根据当前所有活跃端口重建本项目规则(保留手动 open 的端口, 不误删)"""
    # 先迁移旧版无标签规则到新标签(-owned-), 避免升级后孤儿/重复规则
    try:
        _migrate_legacy_rules()
    except Exception:
        pass
    # 汇集端口映射 + 下载服务端口 + DDNS 80 等
    ports = _collect_active_ports()
    rules = _list_rules()
    # 把已存在的手动放行端口也并入活跃集合——这些可能不是端口映射,
    # 而是通过 /open-port 手动放行的端口。若不并入, 下面清理会把它们当"不活跃"误删。
    for r in rules:
        name = r.get("name", "")
        if name.startswith(FW_RULE_PREFIX):
            rest = name[len(FW_RULE_PREFIX):]
            port_s, _, proto_s = rest.partition("-")
            if port_s.isdigit():
                p = int(port_s)
                ports.setdefault(p, set()).add(proto_s)
    # 清理过期的本项目规则(该端口的该协议不再活跃)
    # 注意: uci 删除一条 @rule[N] 后, 后面的规则索引会整体前移。
    # 若边遍历边按旧索引删, 删除第二条时就会删到别人(包括系统规则) → 必须收集后从大到小删。
    to_delete = []
    for r in rules:
        name = r.get("name", "")
        if name.startswith(FW_RULE_PREFIX):
            rest = name[len(FW_RULE_PREFIX):]
            port_s, _, proto_s = rest.partition("-")
            active = False
            if port_s.isdigit():
                protos = ports.get(int(port_s))
                if protos:
                    active = (proto_s in protos) or (proto_s == "tcp" and "udp" in protos)
            if not active:
                to_delete.append(r["index"])
    for idx in sorted(to_delete, reverse=True):
        _uci(["delete", f"firewall.@rule[{idx}]"])
    # 确保活跃端口都有规则(每个协议单独一条)
    for port, protos in ports.items():
        for proto in sorted(protos):
            auto_open_port(port, proto)
    _uci(["commit", "firewall"])
    system.run_shell("/etc/init.d/firewall reload 2>/dev/null")
    log.info(f"防火墙全量同步: {len(ports)} 个活跃端口")
    return True


def _collect_active_ports():
    """收集当前活跃的外部端口(端口映射 + 页面端口 + 下载服务 + DDNS多80)

    端口映射固定 TCP+UDP 都放行(port_forward 语义, 不存 proto 字段);
    下载端口仅当存在有效分享 token 才放行。
    """
    ports = {}
    # 1. 端口映射(读 uci xiaobunet portmap)
    #    注意: portmap 不存 proto 字段, 端口转发固定 TCP+UDP 都放行(见 port_forward._open_firewall)
    #    故收集端口映射时默认 tcp+udp 都放行(否则 UDP 流量会被防火墙拦截)
    ok, out = system.run(["uci", "show", "xiaobunet"])
    if ok:
        for line in out.splitlines():
            m = re.match(r"xiaobunet\.@portmap\[(\d+)\]\.(\w+)=(.*)", line)
            if m:
                key, val = m.group(2), m.group(3).strip().strip("'\"")
                if key == "listen_port" and val.isdigit():
                    # 反代: TCP+UDP 都放行(按端口去重, 同端口只建一对)
                    ports.setdefault(int(val), {"tcp", "udp"})
    # 1.5 反向代理规则(读 uci xiaobunet rprule): 放行其监听端口(https 通常 443)
    ok, out = system.run(["uci", "show", "xiaobunet"])
    if ok:
        for line in out.splitlines():
            m = re.match(r"xiaobunet\.@rprule\[(\d+)\]\.(\w+)=(.*)", line)
            if m:
                key, val = m.group(2), m.group(3).strip().strip(chr(39)+chr(34))
                if key == "listen_port" and val.isdigit():
                    ports.setdefault(int(val), {"tcp", "udp"})
    # 2. 页面端口(管理界面): 始终放行 TCP(与项目1 页面端口处理一致; 供选中的 IPv6 地址直连访问)
    from . import config as app_config
    try:
        web_port = int(app_config.get("port", 1235) or 1235)
    except Exception:
        web_port = 1235
    if 1 <= web_port <= 65535:
        ports.setdefault(web_port, set()).add("tcp")
    # 3. 共享下载服务端口: 仅当存在有效分享 token 才放行(否则白白暴露公网)
    if _has_active_share_tokens():
        dl_port = app_config.get("download_port", 8090)
        ports.setdefault(dl_port, set()).add("tcp")
    # 4. DDNS 80 端口(多个域名都走80)
    ports.setdefault(80, set()).add("tcp")
    return ports


def _has_active_share_tokens():
    """是否存在有效分享 token(与 share.py _resolve_token 判断一致)

    有任一 token 满足: enabled 且 (forever 或 once 或 timed 未过期) => True
    """
    try:
        from . import config as app_config
        from pathlib import Path
        import time as _time
        tok_file = app_config.DATA_DIR / "share/tokens.json"
        if not tok_file.exists():
            return False
        tokens = json.loads(tok_file.read_text()) or []
        for t in tokens:
            if not t.get("enabled", True):
                continue
            exp = t.get("expiry")
            if exp == "timed" and t.get("expire_at"):
                from .share import _parse_time
                if _time.time() > _parse_time(t["expire_at"]):
                    continue
            # forever / once / timed(未过期) 都算有效
            return True
        return False
    except Exception:
        return False
