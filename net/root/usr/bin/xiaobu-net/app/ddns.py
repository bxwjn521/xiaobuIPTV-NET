"""小布的网络设置 - DDNS(功能5)
自集成(参考 ddns-go 模式,不用 ddns-go),支持常见云服务商。
- 服务商对接配置化:账号凭据/域名/记录管理
- 每条 IPv6 条目(多IPv6)可解析一个独立域名,结果列表展示
- 定时检测 + 手动更新
纯标准库实现(urllib),不依赖 requests。
"""
import json
import re
import time
import threading
import hmac
import hashlib
import base64
import socket
import struct
import random
import ipaddress
import urllib.parse as urlparse
import urllib.request
from typing import Optional, List

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from . import config as app_config
from .logger import get_logger

log = get_logger("ddns")
router = APIRouter()

# 配置目录
DDNS_DIR = app_config.DATA_DIR / "ddns"
ACCOUNTS_FILE = DDNS_DIR / "accounts.json"
PROVIDERS_FILE = DDNS_DIR / "providers.json"
RECORDS_FILE = DDNS_DIR / "records.json"
ACTIVITY_LOG = DDNS_DIR / "activity.log"  # DDNS 运行日志(持久化)


# ==================================================================
# 运行日志(持久化 + 前端展示)
# ==================================================================
# 日志文件大小上限(超 2MB 自动截断,删最旧保新)
LOG_MAX_BYTES = 2 * 1024 * 1024


def _log(msg):
    """追加一条带时间戳的 DDNS 运行日志到 activity.log。
    日志持久化在项目自身数据目录,重启后仍保留。
    文件超过 2MB 自动截断(删最旧,保最新)。"""
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        ACTIVITY_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(ACTIVITY_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        # 超限截断:删除最旧的一半行
        try:
            if ACTIVITY_LOG.stat().st_size > LOG_MAX_BYTES:
                lines = ACTIVITY_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
                keep = lines[-(len(lines) // 2):]  # 保留较新的一半
                ACTIVITY_LOG.write_text("\n".join(keep) + "\n", encoding="utf-8")
                log.info(f"DDNS 日志超限(>{LOG_MAX_BYTES//1024//1024}MB),已截断保留 {len(keep)} 行")
        except Exception:
            pass
    except Exception as e:
        log.warning(f"写DDNS日志失败: {e}")
    log.info(msg)


def _read_logs(n=1000):
    """读取最近 n 条运行日志(正序,最早在上/最新在下)供前端展示"""
    try:
        if not ACTIVITY_LOG.exists():
            return []
        lines = ACTIVITY_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[-n:]
    except Exception as e:
        log.warning(f"读DDNS日志失败: {e}")
        return []


@router.get("/log/download")
async def download_log():
    """下载完整 DDNS 日志文件(attachment)"""
    from fastapi.responses import FileResponse
    if not ACTIVITY_LOG.exists():
        ACTIVITY_LOG.parent.mkdir(parents=True, exist_ok=True)
        ACTIVITY_LOG.write_text("[暂无日志]\n", encoding="utf-8")
    return FileResponse(
        ACTIVITY_LOG,
        media_type="text/plain; charset=utf-8",
        filename="ddns_activity.log",
    )


@router.get("/settings")
async def get_settings():
    """DDNS 全局设置(当前轮询间隔 + 单位)"""
    secs = int(app_config.get("ddns_interval", 180))
    unit = str(app_config.get("ddns_interval_unit", "sec"))
    if unit not in ("sec", "min"):
        unit = "sec"
    return {
        "success": True,
        "data": {
            "interval": secs,
            "interval_unit": unit,
        },
    }


class SettingsIn(BaseModel):
    interval: int = 180       # 轮询间隔数值
    interval_unit: str = "sec"  # sec / min


@router.put("/settings")
async def set_settings(body: SettingsIn):
    """保存轮询间隔(全局,含单位)。interval_unit 决定数值单位,统一换算成秒存储。"""
    val = max(1, int(body.interval or 0))
    unit = body.interval_unit if body.interval_unit in ("sec", "min") else "sec"
    if unit == "min":
        secs = val * 60
    else:
        secs = val
    secs = max(5, min(86400, secs))  # 5秒~24小时
    app_config.save_to_uci("ddns_interval", secs)
    app_config.save_to_uci("ddns_interval_unit", unit)
    _log(f"轮询间隔已改为 {val}{'分钟' if unit=='min' else '秒'} ({secs}s)")
    return {"success": True, "message": f"轮询间隔已保存 ({secs}s)"}


@router.get("/logs")
async def get_logs():
    """获取最近 DDNS 运行日志"""
    return {"success": True, "data": _read_logs(100)}


@router.delete("/logs")
async def clear_logs():
    """清空 DDNS 运行日志"""
    try:
        ACTIVITY_LOG.parent.mkdir(parents=True, exist_ok=True)
        ACTIVITY_LOG.write_text("", encoding="utf-8")
        _log("日志已清空")
        return {"success": True, "message": "日志已清空"}
    except Exception as e:
        return {"success": False, "message": f"清空失败: {e}"}

# ==================================================================
# 服务商元数据(界面展示:输入框字段 / 排序)
# 仅描述"账号凭据需要填什么",账号实存 accounts.json
# 当前支持阿里云、Cloudflare
# 主域名不要求用户填:完整域名会自动推导根域名("主域名",见 _get_sub)
# ==================================================================
PROVIDER_META = [
    {"key": "aliyun",    "name": "阿里云",        "fields": [
        {"k": "access_key", "label": "AccessKey ID", "type": "text"},
        {"k": "access_secret", "label": "AccessKey Secret", "type": "password"},
    ]},
    {"key": "cloudflare", "name": "Cloudflare", "fields": [
        {"k": "zone_id", "label": "区域ID", "type": "text"},
        {"k": "api_token", "label": "API Key", "type": "password"},
    ]},
]

# ==================================================================
# 工具
# ==================================================================
def _load_json(path, default=None):
    try:
        if path.exists():
            return json.loads(path.read_text())
    except Exception as e:
        log.warning(f"读取 {path} 失败: {e}")
    return {} if default is None else default


def _save_json(path, data):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2))
        return True
    except Exception as e:
        log.error(f"写入 {path} 失败: {e}")
        return False


def _http_request(url, method="GET", headers=None, data=None, timeout=15):
    """统一 HTTP 请求(纯 urllib)。data 为 dict 时自动表单编码。返回原始 bytes。"""
    req_headers = dict(headers or {})
    body = None
    if data is not None:
        if isinstance(data, dict):
            data = {k: v for k, v in data.items() if v is not None}
            body = urlparse.urlencode(data).encode()
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        else:
            body = data
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def _json_decode(data):
    try:
        return json.loads(data.decode("utf-8", errors="replace"))
    except Exception:
        return None


# ==================================================================
# 账号(凭据)管理
# ==================================================================
def get_accounts():
    return _load_json(ACCOUNTS_FILE, {})


def get_account(provider):
    return get_accounts().get(provider, {})


@router.get("/accounts")
async def list_accounts():
    """列出各服务商账号(隐藏 secret)"""
    accs = get_accounts()
    safe = {}
    for k, v in accs.items():
        safe[k] = {
            "provider": k,
            "has_secret": any("secret" in str(kk).lower() or "token" in str(kk).lower() for kk in v),
            "fields": {kk: ("***" if "secret" in str(kk).lower() or "token" in str(kk).lower() or "key" in str(kk).lower() else vv) for kk, vv in v.items()},
        }
    return {"success": True, "data": safe}


@router.get("/providers")
async def list_providers():
    """服务商元数据+已配置状态"""
    accs = get_accounts()
    data = []
    for m in PROVIDER_META:
        cfg = accs.get(m["key"], {})
        data.append({
            "key": m["key"], "name": m["name"], "fields": m["fields"],
            "configured": bool(cfg),
        })
    return {"success": True, "data": data}


@router.put("/account/{provider}")
async def save_account(provider: str, body: dict):
    """保存某服务商账号凭据"""
    accs = get_accounts()
    # 合并:未提供的 secret 字段保留旧值(避免前端传空覆盖)
    old = accs.get(provider, {})
    merged = dict(old)
    for k, v in body.items():
        if v:  # 空值跳过,保留旧
            merged[k] = v
    perm = PROVIDER_META
    meta = next((m for m in perm if m["key"] == provider), None)
    accs[provider] = merged
    _save_json(ACCOUNTS_FILE, accs)
    log.info(f"保存服务商账号: {provider}")
    return {"success": True, "message": f"{provider} 账号已保存"}


@router.delete("/account/{provider}")
async def delete_account(provider: str):
    accs = get_accounts()
    if provider in accs:
        accs.pop(provider)
        _save_json(ACCOUNTS_FILE, accs)
    return {"success": True, "message": "已删除"}


# ==================================================================
# DDNS 记录管理
# ==================================================================
@router.get("/records")
async def list_records():
    """列出所有 DDNS 记录"""
    return {"success": True, "data": _load_json(RECORDS_FILE, [])}


def ddns_domain_in_use(domain, exclude_id=None):
    """域名是否已被 DDNS 记录占用(供公网穿透互斥检查调用)"""
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return False
    for r in _load_json(RECORDS_FILE, []):
        if exclude_id is not None and str(r.get("id")) == str(exclude_id):
            continue
        if (r.get("domain") or "").strip().lower().strip(".") == d:
            return True
    return False


class RecordIn(BaseModel):
    provider: str           # 服务商 key
    domain: str             # 完整域名,如 home.baidu.com
    ipv4: str = ""          # 手动指定 IPv4(可选; 界面来源为运营商下发 WAN IPv4)
    ipv4_source: str = ""   # IPv4来源: wan(运营商下发WAN IPv4)/空=禁用
    ipv6_item_id: str = ""  # 绑定的多IPv6条目 id
    ipv6: str = ""          # 手动指定 IPv6(可选)
    ipv6_source: str = ""   # IPv6来源: wan(动态读WAN)/iface(指定接口第N条,自动跟随)/manual(手动)/item(多IPv6条目)/空=禁用
    ipv6_iface: str = ""    # ipv6_source=iface 时: 来源接口名
    ipv6_index: int = -1    # ipv6_source=iface 时: 该接口地址列表第几条(0基),地址变动自动跟随
    account: dict = {}      # 该记录自己的凭据(AccessKey/Token 等,方案A:逐记录存储)
    enabled: bool = True
    remark: str = ""


_ALLOWED_V4_SOURCES = ("wan", "manual")
_ALLOWED_V6_SOURCES = ("wan", "iface", "manual", "item")
_SOURCE_DISABLED = ("", "none", "off", "disabled", "disable")


def _norm_stack_source(s):
    """规范化双栈来源: 禁用值统一成空串。"""
    s = str(s or "").strip().lower()
    return "" if s in _SOURCE_DISABLED else s


def _validate_record_sources(body):
    """校验并规范化 IPv4/IPv6 来源; 至少启用一个协议,否则拒绝添加/保存。"""
    src4 = _norm_stack_source(body.ipv4_source)
    src6 = _norm_stack_source(body.ipv6_source)
    if src4 and src4 not in _ALLOWED_V4_SOURCES:
        raise HTTPException(400, f"不支持的 IPv4 来源: {src4}")
    if src6 and src6 not in _ALLOWED_V6_SOURCES:
        raise HTTPException(400, f"不支持的 IPv6 来源: {src6}")
    if not src4 and not src6:
        raise HTTPException(400, "IPv4 和 IPv6 至少启用一项进行 DDNS")
    if src4 == "manual" and not (body.ipv4 or "").strip():
        raise HTTPException(400, "IPv4 来源为手动时需填写 IPv4 地址")
    if src6 == "manual" and not (body.ipv6 or "").strip():
        raise HTTPException(400, "IPv6 来源为手动时需填写 IPv6 地址")
    if src6 == "item" and not (body.ipv6_item_id or "").strip():
        raise HTTPException(400, "IPv6 来源为多IPv6条目时需选择条目")
    if src6 == "iface" and (not (body.ipv6_iface or "").strip() or int(body.ipv6_index) < 0):
        raise HTTPException(400, "IPv6 来源为接口时需选择接口地址")
    return src4, src6


def _record_stack_fields(body, src4, src6):
    """按启用的来源生成记录字段; 被禁用的协议清空其字段,避免残留旧值。"""
    return {
        "ipv4_source": src4,
        "ipv4": (body.ipv4 or "").strip() if src4 == "manual" else "",
        "ipv6_item_id": body.ipv6_item_id if src6 == "item" else "",
        "ipv6": (body.ipv6 or "").strip() if src6 == "manual" else "",
        "ipv6_source": src6,
        "ipv6_iface": body.ipv6_iface if src6 == "iface" else "",
        "ipv6_index": body.ipv6_index if src6 == "iface" else -1,
    }


@router.post("/record")
async def add_record(body: RecordIn):
    """新增 DDNS 记录:一条 = 一个域名 -> 可同时更新 IPv4(A) / IPv6(AAAA),至少启用一项"""
    records = _load_json(RECORDS_FILE, [])
    if not body.domain:
        raise HTTPException(400, "域名不能为空")
    from . import stun as stun_mod
    if stun_mod._stun_domain_in_use(body.domain):
        raise HTTPException(400, f"域名 {body.domain} 已在 IPV4公网穿透中使用，DDNS 与公网穿透互斥，不能添加")
    try:
        from . import wireguard as wg_mod
        if wg_mod.wg_domain_in_use(body.domain):
            raise HTTPException(400, f"域名 {body.domain} 已在 WireGuard 中使用，DDNS 与 WireGuard 互斥，不能添加")
    except HTTPException:
        raise
    except Exception as e:
        log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    src4, src6 = _validate_record_sources(body)
    for r in records:
        if r.get("domain") == body.domain and r.get("provider") == body.provider:
            raise HTTPException(400, f"{body.domain} 已在该服务商下配置")
    rec = {
        "id": "d" + str(int(time.time() * 1000)) + hex(random.getrandbits(32))[2:].zfill(8),
        "provider": body.provider,
        "domain": body.domain,
        "account": body.account or {},
        "enabled": body.enabled,
        "remark": body.remark,
        "last_update": "",
        "last_ipv4": "",
        "last_ipv6": "",
        "status": "pending",
    }
    rec.update(_record_stack_fields(body, src4, src6))
    records.append(rec)
    _save_json(RECORDS_FILE, records)
    log.info(f"新增DDNS记录 {body.domain} ({body.provider}) v4={src4 or '禁用'} v6={src6 or '禁用'}")
    _trigger_portfwd_apply_async()
    return {"success": True, "message": f"记录 {body.domain} 已添加"}


@router.put("/record/{ident}")
async def update_record(ident: str, body: RecordIn):
    records = _load_json(RECORDS_FILE, [])
    idx = _find_record_index(records, ident)
    if idx < 0:
        raise HTTPException(404, "记录不存在")
    old_domain = (records[idx].get("domain") or "").strip().lower().strip(".")
    new_domain = (body.domain or "").strip().lower().strip(".")
    if new_domain != old_domain:
        from . import stun as stun_mod
        if stun_mod._stun_domain_in_use(body.domain):
            raise HTTPException(400, f"域名 {body.domain} 已在 IPV4公网穿透中使用，DDNS 与公网穿透互斥，不能使用该域名")
        try:
            from . import wireguard as wg_mod
            if wg_mod.wg_domain_in_use(body.domain):
                raise HTTPException(400, f"域名 {body.domain} 已在 WireGuard 中使用，DDNS 与 WireGuard 互斥，不能使用该域名")
        except HTTPException:
            raise
        except Exception as e:
            log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    src4, src6 = _validate_record_sources(body)
    fields = _record_stack_fields(body, src4, src6)
    records[idx].update({
        "provider": body.provider,
        "domain": body.domain,
        **fields,
        "account": body.account or {},
        "enabled": body.enabled,
        "remark": body.remark,
        "status": "pending",
    })
    _save_json(RECORDS_FILE, records)
    _trigger_portfwd_apply_async()
    return {"success": True, "message": "已更新"}


def _find_record_index(records, ident):
    """按 id 或旧式 index 定位记录下标。ident 可以是字符串 id 或数字 index"""
    if isinstance(ident, str) and ident:
        for i, r in enumerate(records):
            if r.get("id") == ident:
                return i
        return -1
    # 数字: 旧式 index 兼容
    if isinstance(ident, int) or (isinstance(ident, str) and ident.isdigit()):
        idx = int(ident)
        if 0 <= idx < len(records):
            return idx
    return -1


@router.delete("/record/{ident}")
async def delete_record(ident: str):
    records = _load_json(RECORDS_FILE, [])
    idx = _find_record_index(records, ident)
    if idx < 0:
        raise HTTPException(404, "记录不存在")
    records.pop(idx)
    _save_json(RECORDS_FILE, records)
    _trigger_portfwd_apply_async()
    return {"success": True, "message": "已删除"}


def _manual_update_worker():
    """手动触发的全量更新后台线程: 避免阻塞唯一 uvicorn worker 导致网页卡死。"""
    try:
        n = _update_all()
        _log(f"手动触发更新完成, 共更新 {n} 项解析")
    except Exception as e:
        _log(f"手动触发更新异常: {e}")
    finally:
        try:
            _update_lock.release()
        except Exception:
            pass


@router.post("/update-now")
async def update_now():
    """立即触发一次全量更新(后台线程异步执行, 不阻塞页面/接口)"""
    if not _update_lock.acquire(blocking=False):
        return {"success": True, "message": "DDNS 更新正在进行中，请稍候"}
    threading.Thread(target=_manual_update_worker, daemon=True).start()
    return {"success": True, "message": "已在后台开始更新，请稍后刷新查看结果"}


def _trigger_portfwd_apply_async():
    """后台线程触发端口转发重新 apply(DDNS 记录变动后监听地址可能变化)。
    延迟 import 避免循环依赖; 不阻塞请求; 异常仅告警。"""
    def _run():
        try:
            from . import port_forward as _pf
            import asyncio as _ai
            result = _ai.run(_pf.apply_maps())
            ok = result.get("success", False) if isinstance(result, dict) else False
            log.info(f"DDNS 记录变动,端口转发重新 apply: {'成功' if ok else '失败'}")
        except Exception as e:
            try:
                log.warning(f"DDNS 记录变动触发端口转发 apply 失败: {e}")
            except Exception:
                pass
    threading.Thread(target=_run, daemon=True).start()
@router.post("/test/{provider}")
async def test_provider(provider: str):
    """测试某服务商账号连通性(查询域名记录列表)"""
    return _test_account(provider)


# ==================================================================
# IPv6 来源
# ==================================================================
def _multiipv6_entries():
    """读取多IPv6项目数据(与 virt_mac 共用数据文件)。

    统一走 virt_mac._load_entries(), 保证首次安装时也会初始化默认 iStoreOS 条目,
    后续 DDNS / 端口转发 / 反向代理才能看到这条默认数据。
    """
    try:
        from .virt_mac import _load_entries
        return _load_entries() or []
    except Exception as e:
        log.warning(f"读取多IPv6条目失败: {e}")
    return []


def _build_ipv6_from_entry(e):
    """根据多IPv6条目 + 当前前缀,构造当前应使用的完整IPv6
    (默认 iStoreOS 条目返回系统 WAN 口下发地址, 其他条目返回 LAN PD 前缀 + 随机段)"""
    try:
        from .virt_mac import _get_pd_prefix, _entry_ipv6, _effective_iface
        iface = _effective_iface()
        pd = _get_pd_prefix(iface)
        return _entry_ipv6(e, pd)
    except Exception as ex:
        log.warning(f"构造IPv6失败: {ex}")
        return ""


def _get_wan_ipv6():
    """实时读取 WAN 网卡当前公网 IPv6(重拨/租约到期/运营商变化会变,每次调用重新读).
    返回首个非本地公网 IPv6 地址字符串,读不到返回空串。"""
    try:
        from .virt_mac import _wan_ipv6_addr
        return _wan_ipv6_addr() or ""
    except Exception:
        return ""


def _wan_ipv4_devices():
    """按优先级列出可能的 WAN 设备: 默认路由设备 → UCI wan/pppoe 设备 → _wan_device()。"""
    devs = []
    try:
        ok, out = system.run_shell("ip -4 route show default 2>/dev/null", timeout=5)
        if ok:
            for line in out.splitlines():
                m = re.search(r"\bdev\s+(\S+)", line)
                if m:
                    devs.append(m.group(1))
    except Exception:
        pass
    try:
        ok, out = system.run(["uci", "show", "network"])
        if ok:
            for line in out.splitlines():
                m = re.match(r"network\.(wan\d*|wan6\d*|pppoe\S*|PPPOE\S*)+\.(?:device|ifname)='?([^'\s]+)'?", line.strip())
                if m:
                    iface_name, dev = m.group(1), m.group(2)
                    devs.append(dev)
                    devs.append(f"pppoe-{iface_name}")
    except Exception:
        pass
    try:
        from .virt_mac import _wan_device
        wd = _wan_device()
        if wd:
            devs.append(wd)
    except Exception:
        pass
    seen = set()
    out_devs = []
    for d in devs:
        d = (d or "").strip()
        if d and d not in seen and re.match(r"^[A-Za-z0-9_.:-]+$", d):
            seen.add(d)
            out_devs.append(d)
    return out_devs


def _get_wan_ipv4_info():
    """实时读取 WAN 接口当前 IPv4(运营商下发地址, 可能是公网也可能是大内网私网地址)。
    返回 (ipv4, device); 读不到返回 ("", "")。"""
    for dev in _wan_ipv4_devices():
        try:
            ok, out = system.run_shell(f"ip -4 -o addr show dev {dev} 2>/dev/null", timeout=5)
            if not ok:
                continue
            for line in out.splitlines():
                m = re.search(r"\binet\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})", line)
                if not m:
                    continue
                ip = m.group(1)
                if ip.startswith(("127.", "169.254.", "0.")):
                    continue
                return ip, dev
        except Exception:
            continue
    return "", ""


def _get_wan_ipv4():
    """实时读取 WAN 接口当前 IPv4(运营商下发), 读不到返回空串。"""
    return _get_wan_ipv4_info()[0]


def _collect_ipv4_candidates():
    """IPv4 来源候选(仅运营商下发 WAN IPv4, 供前端 IPv4 下拉框)。"""
    ip, dev = _get_wan_ipv4_info()
    if not ip:
        return []
    return [{
        "source": "wan",
        "id": "_wan4_",
        "label": f"WAN IPv4（运营商下发，{dev}）",
        "ipv4": ip,
        "iface": dev,
    }]


def _resolve_ipv4(rec):
    """解析记录要绑定的 IPv4: wan(实时读 WAN 下发地址) / manual(手写) / 其他返回空串。"""
    source = _norm_stack_source(rec.get("ipv4_source", ""))
    if source == "wan":
        return _get_wan_ipv4()
    if source == "manual":
        return (rec.get("ipv4") or "").strip()
    return ""


@router.get("/ipv4-candidates")
async def ddns_ipv4_candidates():
    """供前端 IPv4 地址选择框: 运营商下发的 WAN IPv4。"""
    return {"success": True, "data": _collect_ipv4_candidates()}


def _stack_enabled(rec, family):
    """判断记录的 IPv4/IPv6 是否启用。兼容旧记录: 旧记录无 ipv4_source → IPv4 禁用;
    IPv6 来源为空但保留了 ipv6/ipv6_item_id 的旧记录仍视为启用。"""
    if family == "v4":
        return bool(_norm_stack_source(rec.get("ipv4_source", "")))
    src = _norm_stack_source(rec.get("ipv6_source", ""))
    if src:
        return True
    # 显式禁用(空来源) 与 旧记录兼容: 旧记录会有 ipv6/ipv6_item_id
    # 新前端禁用时会清空这些字段, 因此不会误判为启用
    return bool((rec.get("ipv6") or "").strip() or (rec.get("ipv6_item_id") or "").strip())


def _collect_candidates():
    """收集所有可用 IPv6 候选(供 tasks 快照比较 + 前端下拉) 含多IPv6条目 + WAN公网地址"""
    cands = []
    # WAN 公网地址(重拨/租期到期/运营商变化会变,须纳入快照)
    wan_ip = _get_wan_ipv6()
    if wan_ip:
        cands.append({"source": "wan", "id": "_wan_", "label": "_wan_", "ipv6": wan_ip})
    # 多IPv6条目
    for e in _multiipv6_entries():
        ipv6 = _build_ipv6_from_entry(e)
        cands.append({
            "source": "virtmac",
            "id": e.get("id", ""),
            "label": e.get("name", "") or e.get("id", ""),
            "ipv6": ipv6,
        })
    return cands


def _resolve_ipv6(rec):
    """解析记录要绑定的IPv6: 来源 -> wan(动态读WAN) / iface(指定接口第N条,自动跟随) /
    manual(固写IP) / item(多IPv6条目)。返回带地址或空串。"""
    source = rec.get("ipv6_source", "")
    # WAN 动态来源: 每次更新实时读网卡,重拨/租约变化自动跟随
    if source == "wan":
        return _get_wan_ipv6()
    # 指定接口第N条: 读该接口当前地址列表取同顺序第 index 条(地址变动自动跟随,同DDNS-GO"取第几条")
    if source == "iface":
        inm = (rec.get("ipv6_iface") or "").strip()
        # 注意: 不能用 `rec.get(...) or -1`(0是falsy会把第0条误判成-1), 必须判None
        _idx = rec.get("ipv6_index")
        idx = int(_idx) if _idx is not None else -1
        if inm and idx >= 0:
            try:
                ok2, out2 = system.run_shell(
                    "ip -6 -o addr show dev " + inm + " 2>/dev/null | awk '{print $4}'",
                    timeout=5,
                )
                if ok2:
                    alist = [a.split("/")[0].strip() for a in out2.splitlines() if a.strip()]
                    # 过滤掉 fe80 link-local 前的顺序? 保持和候选一致: 候选含 link-local 按 ip -o -6 全列
                    # 但候选的序号是按 ip -o -6 addr show 全序; 这里 ip -6 -o addr show dev 同接口顺序一致
                    if idx < len(alist):
                        return alist[idx]
                    # 越界: 地址条数变了, 无法按序号跟随, 返回空由调用方提示重选
                    log.warning(f"iface {inm} 地址列表长度 {len(alist)} 不含第 {idx} 条,需重选")
                    return ""
            except Exception as ex:
                log.warning(f"读取接口 {inm} 第 {idx} 条失败: {ex}")
        return ""
    # 手动指定(固写 IP)
    if rec.get("ipv6"):
        return rec["ipv6"].strip()
    # 多IPv6条目
    item_id = rec.get("ipv6_item_id", "")
    if not item_id:
        return ""
    for e in _multiipv6_entries():
        if e.get("id") == item_id:
            return _build_ipv6_from_entry(e)
    return ""


# ==================================================================
# 各服务商驱动
# 统一签名:update_dns(account, domain, ipv6) -> (ok:bool, msg:str)
# msg 里需区分: 账密错误 / 记录不存在 / 成功 / 其他
# ==================================================================
def _get_sub(account_domain, full_domain):
    """从完整域名拆出 main 域名和 sub 主机记录。account_domain 为主域名。"""
    main = (account_domain or "").strip().lower()
    full = (full_domain or "").strip().lower()
    if not main:
        # 没填主域名时:取最后两段当主域名
        parts = full.split(".")
        if len(parts) >= 2:
            main = ".".join(parts[-2:])
    if full == main:
        return main, "@"
    if full.endswith("." + main):
        return main, full[: -(len(main) + 1)]
    # 兜底:取完整域名本身当 main,无 sub
    return full, "@"


# ---------- 阿里云 ----------
def _aliyun_sign(params, access_key, access_secret):
    """阿里云 RPC 签名"""
    params = dict(params)
    params["AccessKeyId"] = access_key
    params["Format"] = "JSON"
    params["SignatureMethod"] = "HMAC-SHA1"
    params["SignatureVersion"] = "1.0"
    params["SignatureNonce"] = str(int(time.time() * 1000)) + str(hash(str(params)))
    params["Timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    params["Version"] = "2015-01-09"
    # 排序
    sorted_keys = sorted(params.keys())
    canonical = "&".join(f"{urlparse.quote(str(k), safe='')}={urlparse.quote(str(params[k]), safe='')}" for k in sorted_keys)
    string_to_sign = "GET&%2F&" + urlparse.quote(canonical, safe='')
    sig = base64.b64encode(hmac.new((access_secret + "&").encode(), string_to_sign.encode(), hashlib.sha1).digest()).decode()
    params["Signature"] = sig
    return params


def _aliyun_call(params, account):
    params = _aliyun_sign(params, account.get("access_key", ""), account.get("access_secret", ""))
    qs = urlparse.urlencode(params)
    url = "https://alidns.aliyuncs.com/?" + qs
    st, body = _http_request(url, "GET")
    j = _json_decode(body)
    if not st == 200:
        return j or {}, st
    return j or {}, st


def _aliyun_update(account, domain, record_type, value):
    main, sub = _get_sub(account.get("domain", ""), domain)
    # 1. 查记录 ID
    #    注意: 不能带 RRKeyWord 过滤(阿里云是前向模糊匹配, RRKeyWord="jnas" 会命中 jnasmini),
    #    否则精确匹配 RR==sub 找不到 target -> 误走 AddDomainRecord 重复添加/更新错记录。
    q, st = _aliyun_call({
        "Action": "DescribeDomainRecords",
        "DomainName": main,
        "TypeKeyWord": record_type,
        # 必须一次拉全: 该接口默认 PageSize=20, 记录数超 20 后目标记录可能落到第二页,
        # 本地精确匹配找不到 target 就会误走 AddDomainRecord 触发 DomainRecordDuplicate。
        "PageSize": 500,
    }, account)
    code = q.get("Code", "")
    if code:
        msg = q.get("Message") or q.get("Message", "")
        if code in ("InvalidAccessKeyId.NotFound", "SignatureDoesNotMatch", "Forbidden", "InvalidSecurityToken.Expired"):
            return False, f"账密错误({code}:{msg})"
        return False, f"查询失败({code}:{msg})"
    recs = q.get("DomainRecords", {}).get("Record", [])
    target = None
    for r in recs:
        if r.get("RR", "").lower() == sub and r.get("Type", record_type) == record_type:
            target = r
            break
    # 2. 更新或创建
    if target:
        # 若现存 Value 与目标一致, 跳过更新(阿里云拒绝重复相同值,报 DomainRecordDuplicate)
        if (target.get("Value") or "").strip() == str(value).strip():
            return True, f"已是最新 {domain} ({record_type}) -> {value} (无需更新)"
        up, st = _aliyun_call({
            "Action": "UpdateDomainRecord",
            "RecordId": target["RecordId"],
            "RR": sub,
            "Type": record_type,
            "Value": value,
            # 阿里云 TTL 允许范围 600~86400, 用现有记录 TTL(默认600)
        }, account)
    else:
        up, st = _aliyun_call({
            "Action": "AddDomainRecord",
            "DomainName": main,
            "RR": sub,
            "Type": record_type,
            "Value": value,
        }, account)
    code = up.get("Code", "")
    if code:
        if code in ("InvalidAccessKeyId.NotFound", "SignatureDoesNotMatch", "Forbidden"):
            return False, f"账密错误({code})"
        return False, f"更新失败({code}:{up.get('Message','')})"
    if up.get("RecordId"):
        return True, f"已更新/创建 {domain} ({record_type}) -> {value}"
    return False, f"更新失败: {up}"


# ---------- DNSPod ----------
def _dnspod_call(api, account, params):
    user = {k: v for k, v in account.items() if k in ("login_token", "format", "lang", "error_on_empty")}
    data = dict(user)
    data.update(params)
    data["format"] = "json"
    url = f"https://dnsapi.cn/{api}"
    st, body = _http_request(url, "POST", data=data)
    return _json_decode(body) or {}, st


def _dnspod_update(account, domain, record_type, value):
    login_token = f"{account.get('id','')},{account.get('token','')}"
    main, sub = _get_sub(account.get("domain", ""), domain)
    # 1. 查记录
    q, st = _dnspod_call("Record.List", account, {
        "login_token": login_token, "domain": main, "sub_domain": sub, "record_type": record_type,
    })
    if q.get("status", {}).get("code") != "1":
        code = q.get("status", {}).get("code")
        msg = q.get("status", {}).get("message", "")
        if code in ("7", "6", "-7"):
            return False, f"账密错误({code}:{msg})"
        return False, f"查询失败({code}:{msg})"
    recs = q.get("records", [])
    target = next((r for r in recs if r.get("name", "").lower() == sub and r.get("type") == record_type), None)
    if not target:
        return False, f"未找到 {record_type} 记录 {sub}.{main} (请先创建)"
    # 2. 修改
    up, _ = _dnspod_call("Record.Modify", account, {
        "login_token": login_token, "domain": main, "record_id": target["id"],
        "sub_domain": sub, "record_type": record_type, "record_line": "默认", "value": value,
    })
    if up.get("status", {}).get("code") == "1":
        return True, f"已更新 {domain} ({record_type}) -> {value}"
    return False, f"更新失败({up.get('status',{}).get('code')}:{up.get('status',{}).get('message','')})"


# ---------- Cloudflare ----------
def _cf_request(account, method, path, data=None):
    token = account.get("api_token", "")
    url = f"https://api.cloudflare.com/client/v4{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    body = json.dumps(data).encode() if data is not None else None
    # 路由器自身请求可能偶发超时(OpenClash/代理链路抖动); GET/PUT 幂等, 失败重试一次
    attempts = 2 if method in ("GET", "PUT") else 1
    st, raw = 0, b""
    for _ in range(attempts):
        st, raw = _http_request(url, method, headers=headers, data=body, timeout=10)
        if st != 0:
            break
    return _json_decode(raw) or {}, st


def _cf_errors(q):
    return "; ".join(str(e.get("message", "")) for e in (q.get("errors") or []) if e.get("message"))


def _cf_auth_error(st, msg):
    m = (msg or "").lower()
    return st in (401, 403) or any(k in m for k in ("auth", "token", "permission", "forbidden", "invalid"))


def _cf_zone_id(account, domain):
    """返回 (zone_id, err)。填了 zone_id 直接用; 留空则按主域名查询(/zones?name=,需要 Zone:Read)。"""
    zone_id = (account.get("zone_id") or "").strip()
    if zone_id:
        return zone_id, None
    main, _ = _get_sub("", domain)
    q, st = _cf_request(account, "GET", "/zones?name=" + urlparse.quote(main))
    if st == 200 and q.get("success") and q.get("result"):
        return q["result"][0].get("id", ""), None
    msg = _cf_errors(q) or f"HTTP {st}"
    if _cf_auth_error(st, msg):
        return "", "缺少 Zone:Read 权限或 Token 无效（请填写 Zone ID，或给 Token 增加 Zone:Read 权限）"
    return "", f"查询 Zone 失败({msg})"


def _cloudflare_update(account, domain, record_type, value):
    zone_id, zerr = _cf_zone_id(account, domain)
    if zerr:
        return False, zerr
    # 1. 查记录
    q, st = _cf_request(account, "GET",
        f"/zones/{zone_id}/dns_records?type={urlparse.quote(record_type)}&name={urlparse.quote(domain)}")
    if st != 200 or not q.get("success"):
        msg = _cf_errors(q) or f"HTTP {st}"
        if _cf_auth_error(st, msg):
            return False, f"账密/权限错误({msg})"
        return False, f"查询失败({msg})"
    recs = q.get("result") or []
    existing = recs[0] if recs else None
    payload = {"type": record_type, "name": domain, "content": value, "ttl": 1, "proxied": False}
    if existing:
        # 已存在且地址一致、且为 DNS only → 不必调用更新
        if (str(existing.get("content", "")).strip() == str(value).strip()
                and existing.get("proxied") is False):
            return True, f"已是最新 {domain} ({record_type}) -> {value} (无需更新)"
        up, ust = _cf_request(account, "PUT", f"/zones/{zone_id}/dns_records/{existing['id']}", payload)
    else:
        up, ust = _cf_request(account, "POST", f"/zones/{zone_id}/dns_records", payload)
    if up.get("success"):
        return True, f"已更新/创建 {domain} ({record_type}) -> {value}"
    msg = _cf_errors(up) or f"HTTP {ust}"
    if _cf_auth_error(ust, msg):
        return False, f"账密/权限错误({msg})"
    return False, f"更新失败({msg})"


# ---------- 其他驱动(未在界面展示, 保留兼容) ----------
def _porkbun_update(account, domain, record_type, value):
    main, sub = _get_sub(account.get("domain", ""), domain)
    data = {
        "secretapikey": account.get("secret_key", ""),
        "apikey": account.get("api_key", ""),
        "name": sub, "type": record_type, "content": value, "ttl": "600",
    }
    st, raw = _http_request(
        f"https://api.porkbun.com/api/json/v3/dns/editByNameType/{main}/{record_type}/{sub}",
        "POST", data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"})
    j = _json_decode(raw) or {}
    if j.get("status") == "SUCCESS":
        return True, f"已更新 {domain} ({record_type}) -> {value}"
    return False, f"更新失败: {j.get('message','') or j}"

def _godaddy_update(account, domain, record_type, value):
    main, sub = _get_sub(account.get("domain", ""), domain)
    headers = {
        "Authorization": f"sso-key {account.get('api_key','')}:{account.get('secret_key','')}",
        "Content-Type": "application/json",
    }
    st, raw = _http_request(
        f"https://api.godaddy.com/v1/domains/{main}/records/{record_type}/{sub}",
        "PUT", headers=headers, data=json.dumps([{"data": value, "ttl": 600}]).encode())
    if st == 200:
        return True, f"已更新 {domain} ({record_type}) -> {value}"
    j = _json_decode(raw) or {}
    return False, f"更新失败(HTTP {st}): {j}"


# ==================================================================
# 调度引擎
# ==================================================================
_DRIVERS = {
    "aliyun": _aliyun_update,
    "dnspod": _dnspod_update,
    "cloudflare": _cloudflare_update,
    "porkbun": _porkbun_update,
    "godaddy": _godaddy_update,
}


def _update_provider(provider, account, domain, record_type, value):
    """按服务商调用驱动更新指定记录类型(A=IPv4 / AAAA=IPv6)。"""
    fn = _DRIVERS.get(provider)
    if not fn:
        return False, f"未支持服务商 {provider}"
    try:
        return fn(account, domain, record_type, value)
    except Exception as e:
        log.error(f"更新 {domain} ({provider}/{record_type}) 异常: {e}")
        return False, f"异常: {e}"


def _read_cloud_value(provider, account, domain, record_type):
    """从服务商官方 API 读取域名的云端当前记录值(A 或 AAAA) (最权威, 绕开公网 DNS 被劫持问题)。
    返回云端值字符串, 查不到/出错返回 None。
    修复: 三方比对原先用 _resolve_authoritative(公网UDP DNS)读云端值, 但真实机(路由器)
    出站53端口会被自身 dnsmasq/Clash 透明劫持, 返回本机期望值而非公网真实值, 导致比对误判"一致"跳过更新 → 云端永远错(假成功)。改用官方 API 读值后从根上杜绝。
    """
    try:
        main, sub = _get_sub(account.get("domain", ""), domain)
        if provider == "aliyun":
            # 注意: 不能用 RRKeyWord 过滤(阿里云是前向模糊匹配, RRKeyWord="jnas" 会命中
            # "jnasmini" 等前缀记录); 直接按类型查, 再按 RR 精确匹配 sub。
            q, _ = _aliyun_call({
                "Action": "DescribeDomainRecords", "DomainName": main,
                "TypeKeyWord": record_type, "PageSize": 500,
            }, account)
            code = q.get("Code", "")
            if code:
                return None
            for r in q.get("DomainRecords", {}).get("Record", []):
                if ((r.get("RR", "") or "").lower() == sub
                        and r.get("Type", record_type) == record_type):
                    return (r.get("Value") or "").strip()
            return None
        elif provider == "dnspod":
            token = f"{account.get('id','')},{account.get('token','')}"
            q, _ = _dnspod_call("Record.List", account, {
                "login_token": token, "domain": main, "sub_domain": sub, "record_type": record_type,
            })
            if q.get("status", {}).get("code") != "1":
                return None
            for r in q.get("records", []):
                if r.get("name", "").lower() == sub and r.get("type") == record_type:
                    return (r.get("value") or "").strip()
            return None
        elif provider == "cloudflare":
            zone_id, zerr = _cf_zone_id(account, domain)
            if zerr:
                return None
            q, st = _cf_request(account, "GET",
                f"/zones/{zone_id}/dns_records?type={urlparse.quote(record_type)}&name={urlparse.quote(domain)}")
            if st != 200 or not q.get("success"):
                return None
            recs = q.get("result") or []
            if not recs:
                return None
            # 开着小云朵(proxied=true)不算已同步: 返回 None 触发更新, 强制改回 DNS only
            if recs[0].get("proxied") is not False:
                return None
            return (recs[0].get("content", "") or "").strip()
        # 其他服务商暂不支持 API 读值, 返回 None(不参与"相等跳过"判定, 强制走更新)
        return None
    except Exception as e:
        log.error(f"读取云端值失败({domain}/{record_type}): {e}")
        return None


def _resolve_authoritative(domain, servers=("223.5.5.5", "114.114.114.114", "8.8.8.8")):
    """从权威 DNS 直接解析域名的 AAAA 记录(绕开本地缓存/Clash), 返回地址列表。
    用原生 UDP DNS 报文查询, 不依赖 dig/nslookup 文本格式; 多服务器依次尝试。"""
    domain = (domain or "").strip().rstrip(".")
    if not domain or not re.match(r"^[A-Za-z0-9.-]+$", domain):
        return []
    for server in servers:
        try:
            # 构造 DNS AAAA(28) 查询报文
            tid = random.randint(0, 65535)
            header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
            qname = b"".join(bytes([len(x)]) + x.encode() for x in domain.split(".")) + b"\x00"
            query = header + qname + struct.pack(">HH", 28, 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(5)
            try:
                s.sendto(query, (server, 53))
                data, _ = s.recvfrom(4096)
            finally:
                s.close()
            if len(data) < 12:
                continue
            ancount = struct.unpack(">H", data[6:8])[0]
            if not ancount:
                continue
            res = []
            i = 12
            # 跳过 question 区
            while i < len(data) and data[i] != 0:
                i += 1
            i += 5
            for _ in range(ancount):
                if i >= len(data):
                    break
                if data[i] & 0xC0 == 0xC0:  # 压缩指针
                    i += 2
                else:
                    while i < len(data) and data[i] != 0:
                        i += 1
                    i += 1
                if i + 10 > len(data):
                    break
                typ, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[i:i + 10])
                i += 10
                if typ == 28 and rdlen == 16 and i + 16 <= len(data):
                    try:
                        a = str(ipaddress.IPv6Address(data[i:i + 16]))
                        if a not in res:
                            res.append(a)
                    except Exception:
                        pass
                i += rdlen
            if res:
                return res
        except Exception:
            continue
    return []


def _update_all():
    """更新所有启用记录。每条记录优先用自身凭据,否则回退到 accounts.json。
    支持 IPv4(A) / IPv6(AAAA) 双栈, 可单独禁用任一协议。
    日志区分: 地址真变了才调 provider 更新; 地址未变(与云端一致)则跳过, 不重复调 API。"""
    records = _load_json(RECORDS_FILE, [])
    accounts = get_accounts()
    updated = 0
    skipped = 0
    failed = 0
    for i, rec in enumerate(records):
        if not rec.get("enabled"):
            continue
        pkey = rec.get("provider", "")
        dom = rec.get("domain", "")
        # 凭据:优先记录自带,回退到全局账号
        account = rec.get("account") or accounts.get(pkey, {})
        if not account or not _account_has_creds(pkey, account):
            rec["status"] = "no-account"
            rec["last_msg"] = "缺少凭据(请在记录中填写)"
            rec["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
            records[i] = rec
            _log(f"[{dom}] 缺少凭据,跳过")
            skipped += 1
            continue

        stacks = []
        missing = []
        if _stack_enabled(rec, "v4"):
            ip4 = _resolve_ipv4(rec)
            if ip4:
                stacks.append(("A", ip4))
            else:
                missing.append("IPv4")
        if _stack_enabled(rec, "v6"):
            ip6 = _resolve_ipv6(rec)
            if ip6:
                stacks.append(("AAAA", ip6))
            else:
                missing.append("IPv6")

        if not stacks and not missing:
            rec["status"] = "disabled"
            rec["last_msg"] = "IPv4/IPv6 均未启用"
            rec["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
            records[i] = rec
            _log(f"[{dom}] IPv4/IPv6 均未启用,跳过")
            skipped += 1
            continue
        if not stacks:
            reason = "/".join(missing)
            rec["status"] = "no-ip"
            rec["last_msg"] = f"未解析到本机 {reason}"
            rec["last_update"] = time.strftime("%Y-%m-%d %H:%M:%S")
            records[i] = rec
            _log(f"[{dom}] 未解析到本机 {reason},跳过")
            skipped += 1
            continue

        now = time.strftime("%Y-%m-%d %H:%M:%S")
        msgs = []
        rec_failed = False
        for rtype, ip in stacks:
            # 从服务商官方 API 读取云端当前值(最权威, 绕开公网 DNS 被真实机劫持问题)
            cloud_val = _read_cloud_value(pkey, account, dom, rtype)
            # 关键: 读到空/None 视为云端记录缺失(如被删除/从未创建)——必须强制走更新(创建/补建),
            # 绝不能回退到公网 DNS 判断(可能被劫持返回假值导致误判"一致"跳过, 云端永远缺记录)。
            if cloud_val is not None and str(cloud_val).strip() == str(ip).strip():
                if rtype == "A":
                    rec["last_ipv4"] = ip
                else:
                    rec["last_ipv6"] = ip
                msgs.append(f"{rtype} 已是最新 {ip}")
                _log(f"[{dom}] {rtype} 地址未变(本机==云端),跳过")
                skipped += 1
                continue
            if cloud_val is None:
                _log(f"[{dom}] {rtype} 云端记录缺失或读取失败(API返回空), 强制更新创建")
            ok, msg = _update_provider(pkey, account, dom, rtype, ip)
            msgs.append(msg)
            if ok:
                if rtype == "A":
                    rec["last_ipv4"] = ip
                else:
                    rec["last_ipv6"] = ip
                updated += 1
                _log(f"[{dom}] {rtype} 更新成功 -> {ip}")
            else:
                rec_failed = True
                failed += 1
                _log(f"[{dom}] {rtype} 更新失败: {msg}")

        if missing:
            # 某协议启用但本机无地址: 标记失败提示, 已完成项保留
            rec_failed = True
            msgs.append("未解析到本机 " + "/".join(missing))
            _log(f"[{dom}] 未解析到本机 {'/'.join(missing)},跳过")
        rec["status"] = "fail" if rec_failed else "ok"
        rec["last_msg"] = "; ".join(msgs)
        rec["last_update"] = now
        records[i] = rec
    _save_json(RECORDS_FILE, records)
    _log(f"本轮完毕: 共{len(records)}条, 更新{updated}项, 跳过{skipped}项{', 失败%d项' % failed if failed else ''}")
    return updated


def _account_has_creds(provider, account):
    """检查某服务商账号是否具备必需凭据字段"""
    required = {
        "aliyun": ["access_key", "access_secret"],
        "dnspod": ["id", "token"],
        # zone_id 可选: 留空时按域名自动查询(需要 Token 有 Zone:Read 权限)
        "cloudflare": ["api_token"],
        "porkbun": ["api_key", "secret_key"],
        "godaddy": ["api_key", "secret_key"],
    }
    need = required.get(provider, [])
    if not need:
        return True
    return all(account.get(k) for k in need)


def _test_account(provider):
    """测试账号:查询该主域名的 AAAA/A 记录列表,判断账密是否有效"""
    account = get_account(provider)
    if not account:
        return {"success": False, "message": f"服务商 {provider} 未配置账号"}
    try:
        if provider == "aliyun":
            main = account.get("domain", "")
            q, st = _aliyun_call({"Action": "DescribeDomainRecords", "DomainName": main}, account)
            code = q.get("Code")
            if code:
                msg = q.get("Message", "")
                if code in ("InvalidAccessKeyId.NotFound", "SignatureDoesNotMatch", "Forbidden", "InvalidAccessKeyId.Inactive", "InvalidSecurityToken.Expired"):
                    return {"success": False, "message": f"❌ 账密错误: {code} - {msg}"}
                return {"success": False, "message": f"❌ 查询失败: {code} - {msg}"}
            recs = q.get("DomainRecords", {}).get("Record", [])
            return {"success": True, "message": f"✅ 账号有效,域名 {main} 下共 {len(recs)} 条记录"}
        elif provider == "cloudflare":
            zone = (account.get("zone_id") or "").strip()
            if zone:
                q, st = _cf_request(account, "GET", f"/zones/{zone}/dns_records?per_page=5")
            else:
                q, st = _cf_request(account, "GET", "/zones?per_page=5")
            if st == 200 and q.get("success"):
                if zone:
                    return {"success": True, "message": f"✅ Token 有效,Zone 可用,查到 {len(q.get('result', []))} 条记录"}
                return {"success": True, "message": f"✅ Token 有效,可访问 {len(q.get('result', []))} 个域名"}
            errs = _cf_errors(q) or f"HTTP {st}"
            return {"success": False, "message": f"❌ {errs}"}
        elif provider == "dnspod":
            main = account.get("domain", "")
            q, st = _dnspod_call("Record.List", account, {
                "login_token": f"{account.get('id','')},{account.get('token','')}",
                "domain": main, "length": "5",
            })
            if q.get("status", {}).get("code") == "1":
                return {"success": True, "message": f"✅ 账号有效,查到 {len(q.get('records',[]))} 条记录"}
            c = q.get("status", {}).get("code")
            m = q.get("status", {}).get("message", "")
            if c in ("7", "6", "-7"):
                return {"success": False, "message": f"❌ 账密错误: {c} - {m}"}
            return {"success": False, "message": f"❌ 查询失败: {c} - {m}"}
        else:
            return {"success": False, "message": f"{provider}: 该服务商暂不支持在线测试(实现中)"}
    except Exception as e:
        return {"success": False, "message": f"❌ 异常: {e}"}


# ==================================================================
# 定时
# ==================================================================
_update_lock = threading.Lock()

def _flush_clash_dns():
    """有 DNS 记录更新时, 调用 mihomo/clash API 清除 DNS / fake-ip 缓存。
    背景(2026-08-16): 即使 .baidu.com 在 fake-ip-filter(走真实解析), mihomo 重启后可能从
    cache.db/DNS 缓存恢复旧解析结果, 导致域名仍指旧 IP。DDNS 更新成功后主动清缓存,
    让豁免域名立即用真实解析。API: POST /cache/dns/flush + /cache/fakeip/flush (HTTP 204=成功)。"""
    try:
        # 读 openclash api 端口 + secret
        args = ["uci", "get", "openclash.config.cn_port"]
        try:
            import subprocess
            port = subprocess.run(args, capture_output=True, text=True, timeout=5).stdout.strip() or "9090"
            secret = subprocess.run(["uci", "get", "openclash.config.dashboard_password"],
                                    capture_output=True, text=True, timeout=5).stdout.strip()
        except Exception:
            port, secret = "9090", ""
        if not port.isdigit():
            port = "9090"
        api = f"http://127.0.0.1:{port}"
        headers = {}
        if secret:
            headers = {"Authorization": f"Bearer {secret}"}
        for path in ("/cache/dns/flush", "/cache/fakeip/flush"):
            try:
                req = urllib.request.Request(api + path, method="POST", headers=headers)
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass
        log.info("已清除 mihomo/clash DNS+fakeip 缓存(DDNS更新后)")
    except Exception as e:
        log.warning(f"清除 clash DNS 缓存失败: {e}")


def run_ddns_once():
    """供 tasks 调用的单次全量更新(加锁防重)"""
    if _update_lock.acquire(blocking=False):
        try:
            n = _update_all()
            log.info(f"DDNS 定时更新完成,共更新 {n} 条")
            # 有更新(域名 IP 变化)时顺带清 clash DNS 缓存, 避免域名仍指旧 IP
            if n and n > 0:
                try:
                    _flush_clash_dns()
                except Exception:
                    pass
        finally:
            _update_lock.release()
