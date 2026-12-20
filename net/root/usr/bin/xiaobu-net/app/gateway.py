"""小布的网络设置 - DHCP 网关(tag)管理
对齐 iStoreOS「浮动网关」机制: /etc/config/dhcp 的 tag 段
  dhcp.<ID>=tag
  dhcp.<ID>.tag_title='标题'
  dhcp.<ID>.dhcp_option='3,<网关IP>' '6,<DNS>'   (list类型, 用 add_list 存)
dnsmasq 运行时生成 dhcp-option=tag:<ID>,3,<网关IP> (给匹配该tag的主机下发网关)
"""
import re
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("gateway")
router = APIRouter()


def _uci(args, timeout=8):
    return system.run(["uci", *args], timeout=timeout)


def _reload_dnsmasq():
    """重启 dnsmasq 让 DHCP 网关配置生效"""
    try:
        system.run(["/etc/init.d/dnsmasq", "restart"], timeout=15)
    except Exception as e:
        log.warning(f"dnsmasq restart 失败: {e}")


# 保留ID: 不能用作 tag 段名, 避免冲突
_RESERVED_IDS = {"odhcpd", "lan", "wan", "wan6", "loopback", "globals", "defaults"}


@router.get("/gateways")
async def list_gateways():
    """列出所有 DHCP 网关(tag 段): {id, title, gateway, dns}"""
    gws = []
    ok, out = system.run(["uci", "show", "dhcp"])
    if not ok:
        return {"success": True, "data": gws}
    # 解析 dhcp.<ID>=tag 段及其属性
    sections = {}   # id -> {"tag":bool, "title":.., "opts":[..]}
    order = []
    for line in out.splitlines():
        m = re.match(r"dhcp\.([^\s.@\[\]]+)(?:\.([\w\-.]+))?=(.*)", line)
        if not m:
            continue
        sid, key, val = m.group(1), m.group(2), m.group(3).strip().strip("'\"")
        # 跳过非 tagged 匿名段, 只保留 type=tag 的命名段
        if key is None:
            if sid not in sections:
                sections[sid] = {"tag": False, "title": "", "opts": []}
                order.append(sid)
            if val == "tag":
                sections[sid]["tag"] = True
            elif val:
                sections[sid]["tag"] = False
            continue
        if key and sid not in sections:
            sections.setdefault(sid, {"tag": False, "title": "", "opts": []})
            if sid not in order:
                order.append(sid)
        if key == "tag_title":
            sections[sid]["title"] = val
        elif key == "dhcp_option":
            # 只取引号内 / 无引号值, 去掉 '键=值' 前缀
            rest = line.split("=", 1)[1] if "=" in line else ""
            parts = re.findall(r"'([^']*)'|\"([^\"]*)\"|(\S+)", rest)
            vals = [p[0] or p[1] or p[2] for p in parts if any(p)]
            sections[sid]["opts"] = vals
    # 组装返回(只含 tag=True 的)
    for sid in order:
        s = sections.get(sid) or {}
        if not s.get("tag"):
            continue
        opts = s.get("opts", [])
        gateway = ""
        dns = ""
        for o in opts:
            o = o.strip()
            if o.startswith("3,"):
                gateway = o[2:]
            elif o.startswith("6,"):
                dns = o[2:]
        gws.append({
            "id": sid,
            "title": s.get("title", ""),
            "gateway": gateway,
            "dns": dns,
        })
    # 当前 DHCP「默认网关」: dnsmasq 对无 tag 客户端默认下发的网关 = lan 接口地址(本设备)
    # (不是全局默认路由! 那是设备自己出网用的, 不是下发给客户端的)
    default_gw = ""
    ok2, rout = system.run(["uci", "get", "network.lan.ipaddr"], timeout=5)
    if ok2:
        default_gw = rout.strip().strip("'\"").split("/")[0]  # 去掉 /24 掩码
    else:
        ok2, rout = system.run(["ip", "route", "show", "default"], timeout=5)
        if ok2:
            m = re.search(r"\bdefault\s+via\s+(\S+)", rout)
            if m:
                default_gw = m.group(1)
    # 在列表最前面插入「默认网关」虚拟展示条目(仅用于展示, 不参与真实下发)
    virtual = [{
        "id": "t_auto_c0a86401",
        "title": "默认网关",
        "gateway": default_gw,
        "dns": "",
        "virtual": True,
    }]
    return {"success": True, "data": virtual + gws, "default_gw": default_gw}


class GatewayIn(BaseModel):
    title: str = ""
    id: str = ""
    gateway: str = ""
    dns: Optional[str] = ""


@router.post("/gateway")
async def add_gateway(body: GatewayIn):
    """新增 DHCP 网关(tag 段)"""
    gw_id = (body.id or "").strip()
    gw = (body.gateway or "").strip()
    title = (body.title or "").strip()
    if not gw_id:
        raise HTTPException(400, "ID 不能为空")
    if not re.match(r"^[\w\-.]+$", gw_id):
        raise HTTPException(400, "ID 含非法字符, 仅允许字母/数字/_/-/.")
    if gw_id in _RESERVED_IDS:
        raise HTTPException(400, f"ID 不能为 {gw_id}(与系统保留名冲突, 建议加前缀 t_)")
    if not gw:
        raise HTTPException(400, "网关不能为空")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw):
        raise HTTPException(400, "网关 IP 格式非法")
    # 查重
    ok, _ = _uci(["get", f"dhcp.{gw_id}"])
    if ok:
        raise HTTPException(400, f"ID [{gw_id}] 已存在")
    _uci(["set", f"dhcp.{gw_id}=tag"])
    if title:
        _uci(["set", f"dhcp.{gw_id}.tag_title={title}"])
    _uci(["add_list", f"dhcp.{gw_id}.dhcp_option=3,{gw}"])
    dns = (body.dns or "").strip()
    if dns:
        _uci(["add_list", f"dhcp.{gw_id}.dhcp_option=6,{dns}"])
    _uci(["commit", "dhcp"])
    log.info(f"新增网关 tag[{gw_id}] 标题[{title}] 网关[{gw}]")
    _reload_dnsmasq()
    return {"success": True, "message": f"网关 {title or gw_id} 已添加"}


@router.put("/gateway/{gid}")
async def update_gateway(gid: str, body: GatewayIn):
    """修改网关"""
    gw_id = gid.strip()
    gw = (body.gateway or "").strip()
    title = (body.title or "").strip()
    if not gw_id:
        raise HTTPException(400, "ID 不能为空")
    ok, _ = _uci(["get", f"dhcp.{gw_id}.tag_title"])
    if not ok:
        raise HTTPException(404, f"网关 [{gw_id}] 不存在")
    if not gw:
        raise HTTPException(400, "网关不能为空")
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw):
        raise HTTPException(400, "网关 IP 格式非法")
    # 标题
    if title:
        _uci(["set", f"dhcp.{gw_id}.tag_title={title}"])
    else:
        _uci(["delete", f"dhcp.{gw_id}.tag_title"])
    # 重写 dhcp_option: 删旧再加新(避免残留旧网关)
    _uci(["delete", f"dhcp.{gw_id}.dhcp_option"])
    _uci(["add_list", f"dhcp.{gw_id}.dhcp_option=3,{gw}"])
    dns = (body.dns or "").strip()
    if dns:
        _uci(["add_list", f"dhcp.{gw_id}.dhcp_option=6,{dns}"])
    _uci(["commit", "dhcp"])
    log.info(f"修改网关 tag[{gw_id}] 标题[{title}] 网关[{gw}]")
    _reload_dnsmasq()
    return {"success": True, "message": f"网关 {title or gw_id} 已更新"}


@router.delete("/gateway/{gid}")
async def delete_gateway(gid: str):
    """删除网关"""
    gw_id = gid.strip()
    ok, _ = _uci(["get", f"dhcp.{gw_id}"])
    if not ok:
        raise HTTPException(404, f"网关 [{gw_id}] 不存在")
    _uci(["delete", f"dhcp.{gw_id}"])
    _uci(["commit", "dhcp"])
    log.info(f"删除网关 tag[{gw_id}]")
    _reload_dnsmasq()
    return {"success": True, "message": f"网关 [{gw_id}] 已删除"}
