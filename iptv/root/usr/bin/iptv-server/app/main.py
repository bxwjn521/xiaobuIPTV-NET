"""iptv-server EPG 管理系统主应用"""
import asyncio
import datetime
import gzip
import io
import json
import os
import re
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, HTTPException, Query, Body
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import (
    HTMLResponse, JSONResponse, FileResponse, Response, StreamingResponse
)
from fastapi.staticfiles import StaticFiles

from . import config
from . import downloader
from . import xml_builder
from . import epg_parser
from . import m3u_handler
from . import proxy_handler as _proxy_handler
from .logger import logger
from .scheduler import scheduler
from .auth import router as auth_router
from .ku9_api import router as ku9_router

app = FastAPI(title="iptv-server EPG 管理系统")
app.add_middleware(GZipMiddleware, minimum_size=1000)

# ===================== 鉴权中间件 =====================
# 原则：改配置（POST/PUT/DELETE）必须登录；对外资源直链（台标/M3U/EPG/代理/端口转发读）放行
# 播放器实际流量走 nginx stream(端口映射) / :8888(代理转发) 纯C直连，不经过本中间件

_AUTH_WHITELIST = (
    # 页面与静态资源
    "/",
    "/static",
    # 登录相关
    "/api/auth/login",
    "/api/auth/check",
    "/api/auth/username",
    # 台标直链（播放器读图）
    "/api/icons/file",
    # M3U 直链（播放器拉列表/文件）
    "/api/m3u/channel-options",
    "/api/m3u/",  # 具体文件直链 /api/m3u/{filename}(GET 内容) + /download
    # EPG/XML 直链
    "/api/xml",
    "/api/xml/url",
    "/api/xml/epg.xml",
    "/api/xml/epg.xml.gz",
    "/api/xml/build",
    # 对外地址前缀（M3U/台标等拼接绝对地址用）
    "/api/public/prefix",
    # 端口转发：读规则列表放行（配合流量通道）
    "/api/port-maps",
)

# 代理转发流量：/proxy/* 全部放行（管理台自动追重定向代理，可能被播放器使用）
_PROXY_PREFIX = "/proxy/"

# 以下 GET 管理读接口需要登录（敏感配置/列表/状态/日志）
_AUTH_PROTECTED_GET_PREFIXES = (
    "/api/settings",
    "/api/m3u",
    "/api/icons",
    "/api/status",
    "/api/logs",
    "/api/channels",
    "/api/epg",
    "/api/ku9",
    "/api/column-widths",
    "/api/download",
    "/api/policyroute",
    "/api/udpxy",
    "/api/igmpproxy",
    "/api/proxy/",
    "/api/port-maps",
)

from starlette.middleware.base import BaseHTTPMiddleware
from .auth import is_authenticated

class _AuthMiddleware(BaseHTTPMiddleware):
    """统一鉴权：改配置/敏感读取需登录，资源直链放行"""
    async def dispatch(self, request, call_next):
        # 剥掉 root_path 前缀（--root-path /iptv-server 时 request.url.path 带前缀）
        path = request.url.path
        root_path = request.scope.get("root_path", "") or ""
        if root_path and path.startswith(root_path):
            path = path[len(root_path):] or "/"
        method = request.method
        is_api = path.startswith("/api/")

        # 完全放行：非 API 路径（根页面/静态资源）
        if not is_api:
            return await call_next(request)

        # 完全放行：代理转发流量
        if path.startswith(_PROXY_PREFIX):
            return await call_next(request)

        # 完全放行：登录相关
        if path in ("/api/auth/login", "/api/auth/check", "/api/auth/username"):
            return await call_next(request)

        # 写操作（改配置）必须登录
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            if is_authenticated(request):
                return await call_next(request)
            return JSONResponse({"error": "未登录"}, status_code=401)

        # GET 读操作：白名单前缀 / 精确直链放行，其余需登录
        for p in _AUTH_WHITELIST:
            if p == "/" or p == "/static":
                continue
            if path.startswith(p):
                return await call_next(request)
        # 敏感管理读需登录
        for p in _AUTH_PROTECTED_GET_PREFIXES:
            if path.startswith(p):
                if is_authenticated(request):
                    return await call_next(request)
                return JSONResponse({"error": "未登录"}, status_code=401)
        # 兜底：其余 GET 也需登录（管理读接口都是 /api 下）
        if is_authenticated(request):
            return await call_next(request)
        return JSONResponse({"error": "未登录"}, status_code=401)

app.add_middleware(_AuthMiddleware)

# 挂载静态文件
static_dir = Path(__file__).parent.parent / "static"
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

# 注册独立模块路由
app.include_router(auth_router, prefix="")
app.include_router(ku9_router)
from .udpxy import router as udpxy_router
from .udpxy import apply_udpxy_service as _apply_udpxy_service
from .udpxy import get_config as _udpxy_get_config
from .igmpproxy import router as igmpproxy_router
from .igmpproxy import apply_igmpproxy_service as _apply_igmpproxy_service
from .igmpproxy import get_config as _igmpproxy_get_config
from .igmpproxy import IGMPProxyConfig as _IGMPProxyConfig
from .policy_route import router as policy_route_router
app.include_router(udpxy_router)
app.include_router(igmpproxy_router)
app.include_router(policy_route_router)
from .updater import router as update_router
app.include_router(update_router)

# ===================== 下载进度管理 =====================

class DownloadProgress:
    def __init__(self):
        self._messages = []
        self._running = False
        self._paused = False
        self._stopped = False
        self._current = {"current": 0, "total": 0, "message": ""}
        self._task_name = ""
        self._status = "idle"  # idle / running / done / error
        self._error = ""
        self._started_at = 0.0
        self._finished_at = 0.0

    async def add_message(self, msg: str):
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        self._messages.append(f"[{timestamp}] {msg}")
        self._current["message"] = msg

    def get_messages(self):
        return list(self._messages)

    def start_task(self, task_name: str = ""):
        self._messages.clear()
        self._current = {"current": 0, "total": 0, "message": ""}
        self._running = True
        self._paused = False
        self._stopped = False
        self._task_name = task_name
        self._status = "running"
        self._error = ""
        self._started_at = time.time()
        self._finished_at = 0.0

    def finish_task(self, status: str = "done", error: str = ""):
        if status == "done" and (self._current.get("total") or 0) > 0:
            self._current["current"] = self._current["total"]
        self._running = False
        self._paused = False
        self._stopped = False
        self._status = status
        self._error = error or ""
        self._finished_at = time.time()

    def clear(self):
        self._messages.clear()
        self._current = {"current": 0, "total": 0, "message": ""}
        self._task_name = ""
        self._status = "idle"
        self._error = ""
        self._started_at = 0.0
        self._finished_at = 0.0

    def set_progress(self, current: int, total: int):
        self._current["current"] = current
        self._current["total"] = total

    def to_dict(self):
        return {
            "running": self._running,
            "paused": self._paused,
            "stopped": self._stopped,
            "status": self._status,
            "task": self._task_name,
            "error": self._error,
            "started_at": self._started_at,
            "finished_at": self._finished_at,
            "indeterminate": bool(self._running and (self._current.get("total") or 0) <= 0),
            "current": dict(self._current),
            "messages": self.get_messages()[-200:],  # 最近200条
        }

    def is_paused(self):
        return self._paused

    def is_stopped(self):
        return self._stopped


download_progress = DownloadProgress()

# 后台任务引用集合：防止 asyncio 任务被垃圾回收导致后台任务静默停止
_background_tasks: set = set()


def _spawn(coro):
    """创建后台任务并持有引用，结束自动移除。"""
    task = asyncio.create_task(coro)
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
    return task

# ===================== 页面路由 =====================

@app.get("/", response_class=HTMLResponse)
async def index():
    html_path = static_dir / "index.html"
    if html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>EPG 管理界面</h1><p>请确保 index.html 存在</p>")


@app.get("/api/status")
async def api_status():
    """系统状态"""
    settings = config.get_settings()
    channels = config.get_channels()
    extracts = config.get_epg_extracts()
    channel_total = len(channels) + len(extracts)
    # JSON 文件数
    json_count = len(list(config.JSON_DIR.glob("*.json")))
    # 台标文件数
    icon_count = len([f for f in config.ICONS_DIR.iterdir() if f.is_file()]) if config.ICONS_DIR.exists() else 0
    # XML 文件大小
    xml_path = config.XML_DIR / "epg.xml"
    xml_size = "0 KB"
    if xml_path.exists():
        size_kb = xml_path.stat().st_size / 1024
        xml_size = f"{size_kb:.1f} KB" if size_kb < 1024 else f"{size_kb/1024:.1f} MB"

    return {
        "status": "running",
        "time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "cron_time": settings.get("cron_time", "11:00"),
        "cron_enabled": settings.get("cron_enabled", True),
        "downloading": download_progress._running,
        "stats": {
            "channel_total": channel_total,
            "json_count": json_count,
            "icon_count": icon_count,
            "xml_size": xml_size,
        },
    }

# ===================== 频道管理 API =====================

@app.get("/api/channels")
async def get_channels():
    return {"channels": config.get_channels()}


@app.post("/api/channels")
async def add_channel(data: dict = Body(...)):
    channels = config.get_channels()
    name = data.get("name", "").strip()
    url = data.get("url", "").strip()
    tvg_id = data.get("tvg_id", "")

    if not name or not url:
        raise HTTPException(400, "频道名称和链接不能为空")

    # 自动检测日期并替换为 {date}
    url = re.sub(r'_\d{8}\.json', '_{date}.json', url)

    # 自动生成 TVG-ID（递增到未使用为止，避免与已有手动设置的 id 冲突）
    if not tvg_id:
        used = set(ch.get("tvg_id", "") for ch in channels)
        max_id = 0
        for eid in used:
            try:
                max_id = max(max_id, int(eid))
            except ValueError:
                pass
        candidate = max_id + 1
        while str(candidate) in used:
            candidate += 1
        tvg_id = str(candidate)

    channel = {
        "name": name,
        "url": url,
        "tvg_id": tvg_id,
        "logic_id": str(uuid.uuid4()),
        "enabled": True,
        "sort_order": len(channels),
    }
    channels.append(channel)
    config.save_channels(channels)
    return {"success": True, "channel": channel}


@app.put("/api/channels/{index}")
async def update_channel(index: int, data: dict = Body(...)):
    channels = config.get_channels()
    if index < 0 or index >= len(channels):
        raise HTTPException(404, "频道不存在")

    ch = channels[index]
    if "name" in data:
        ch["name"] = data["name"]
    if "url" in data:
        url = data["url"]
        url = re.sub(r'_\d{8}\.json', '_{date}.json', url)
        ch["url"] = url
    if "tvg_id" in data:
        ch["tvg_id"] = data["tvg_id"]
    if "enabled" in data:
        ch["enabled"] = data["enabled"]
    if "sort_order" in data:
        ch["sort_order"] = data["sort_order"]

    channels[index] = ch
    config.save_channels(channels)
    return {"success": True}


@app.delete("/api/channels/{index}")
async def delete_channel(index: int):
    channels = config.get_channels()
    if index < 0 or index >= len(channels):
        raise HTTPException(404, "频道不存在")
    deleted = channels.pop(index)
    config.save_channels(channels)
    return {"success": True, "deleted": deleted}


@app.post("/api/channels/clear")
async def clear_channels():
    config.save_channels([])
    return {"success": True}


@app.post("/api/channels/reorder")
async def reorder_channels(data: dict = Body(...)):
    """拖拽排序后更新顺序"""
    indices = data.get("indices", [])
    channels = config.get_channels()
    # 校验：indices 必须恰好是 0..n-1 的排列，否则会丢元素，直接拒绝
    if len(indices) != len(channels) or sorted(indices) != list(range(len(channels))):
        raise HTTPException(400, "排序数据无效，未保存")
    reordered = [channels[i] for i in indices]
    for idx, ch in enumerate(reordered):
        ch["sort_order"] = idx
    config.save_channels(reordered)
    return {"success": True}


@app.post("/api/channels/replace-url")
async def replace_url(data: dict = Body(...)):
    """一键替换链接中的域名"""
    old_part = data.get("old", "")
    new_part = data.get("new", "")
    if not old_part:
        raise HTTPException(400, "请填写需要替换的内容")

    channels = config.get_channels()
    count = 0
    for ch in channels:
        if old_part in ch.get("url", ""):
            ch["url"] = ch["url"].replace(old_part, new_part)
            count += 1

    config.save_channels(channels)
    return {"success": True, "count": count}


@app.get("/api/channels/export")
@app.post("/api/channels/export")
async def export_channels():
    channels = config.get_channels()
    content = json.dumps(channels, ensure_ascii=False, indent=2)
    content = content.replace("\r\n", "\n")
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="channels_{datetime.date.today().strftime("%Y%m%d")}.json"'},
    )


@app.post("/api/channels/import")
async def import_channels(request: Request):
    body = await request.body()
    try:
        data = json.loads(body)
        if isinstance(data, list):
            channels = data
        elif isinstance(data, dict) and "channels" in data:
            channels = data["channels"]
        else:
            raise HTTPException(400, "无效的导入格式")
        # 确保每条记录都有 logic_id
        for ch in channels:
            if not ch.get("logic_id"):
                ch["logic_id"] = str(uuid.uuid4())
        config.save_channels(channels)
        return {"success": True, "count": len(channels)}
    except json.JSONDecodeError:
        raise HTTPException(400, "无效的 JSON 格式")


# ===================== EPG 频道管理 API =====================

@app.get("/api/epg-channels")
async def get_epg_channels_list():
    return {"channels": config.get_epg_channels()}


@app.post("/api/epg-channels")
async def add_epg_channel(data: dict = Body(...)):
    channels = config.get_epg_channels()
    name = data.get("name", "").strip()
    tvg_id = data.get("tvg_id", "")
    if not name:
        raise HTTPException(400, "频道名称不能为空")
    tvg_name = data.get("tvg_name", name)
    channel = {"name": name, "tvg_id": tvg_id, "tvg_name": tvg_name, "logic_id": data.get("logic_id", ""), "enabled": True, "sort_order": len(channels)}
    channels.append(channel)
    config.save_epg_channels(channels)
    return {"success": True, "channel": channel}


@app.put("/api/epg-channels/{index}")
async def update_epg_channel(index: int, data: dict = Body(...)):
    channels = config.get_epg_channels()
    if index < 0 or index >= len(channels):
        raise HTTPException(404, "频道不存在")
    ch = channels[index]
    if "name" in data:
        ch["name"] = data["name"]
    if "tvg_id" in data:
        ch["tvg_id"] = data["tvg_id"]
    if "tvg_name" in data:
        ch["tvg_name"] = data["tvg_name"]
    if "logic_id" in data:
        ch["logic_id"] = data["logic_id"]
    if "enabled" in data:
        ch["enabled"] = data["enabled"]
    if "sort_order" in data:
        ch["sort_order"] = data["sort_order"]
    channels[index] = ch
    config.save_epg_channels(channels)
    return {"success": True}


@app.delete("/api/epg-channels/{index}")
async def delete_epg_channel(index: int):
    channels = config.get_epg_channels()
    if index < 0 or index >= len(channels):
        raise HTTPException(404, "频道不存在")
    channels.pop(index)
    config.save_epg_channels(channels)
    return {"success": True}


@app.post("/api/epg-channels/clear")
async def clear_epg_channels():
    config.save_epg_channels([])
    return {"success": True}


@app.post("/api/epg-channels/reorder")
async def reorder_epg_channels(data: dict = Body(...)):
    indices = data.get("indices", [])
    channels = config.get_epg_channels()
    # 校验 indices 必须恰好是 0..n-1 的排列，否则会丢元素
    if len(indices) != len(channels) or sorted(indices) != list(range(len(channels))):
        raise HTTPException(400, "排序数据无效，未保存")
    reordered = [channels[i] for i in indices]
    for idx, ch in enumerate(reordered):
        ch["sort_order"] = idx
    config.save_epg_channels(reordered)
    return {"success": True}


@app.post("/api/epg-channels/sync-all")
async def sync_all_epg_channels(data: dict = Body(...)):
    """按 logic_id 同步 EPG 管理列表（增删不动已有）"""
    channels = config.get_epg_channels()
    source_ids = set(data.get("logic_ids", []))
    source_ids.discard("")

    source_info = {}
    for src in data.get("sources", []):
        lid = src.get("logic_id", "")
        if lid:
            source_info[lid] = {
                "source_type": src.get("source_type", "channel"),
                "source_remark": src.get("source_remark", ""),
                "extract_name": src.get("extract_name", ""),
            }

    keep = []
    for ch in channels:
        lid = ch.get("logic_id", "")
        if not lid:
            # 手动添加、无 logic_id 的频道：不参与同步删除，原样保留
            keep.append(ch)
            continue
        if lid in source_ids:
            info = source_info.get(lid, {})
            if info.get("source_type"):
                ch["source_type"] = info["source_type"]
            if info.get("source_remark"):
                ch["source_remark"] = info["source_remark"]
            ch["extract_name"] = info.get("extract_name", "")
            keep.append(ch)

    existing_ids = {ch.get("logic_id", "") for ch in keep if ch.get("logic_id")}
    for src in data.get("sources", []):
        lid = src.get("logic_id", "")
        if lid and lid not in existing_ids:
            existing_ids.add(lid)
            keep.append({
                "name": src.get("name", ""),
                "tvg_id": src.get("tvg_id", ""),
                "tvg_name": src.get("tvg_name", src.get("name", "")),
                "logic_id": lid,
                "source_type": src.get("source_type", "channel"),
                "source_remark": src.get("source_remark", ""),
                "extract_name": src.get("extract_name", ""),
                "enabled": True,
                "sort_order": len(keep),
            })

    config.save_epg_channels(keep)
    return {"success": True, "count": len(keep)}


# ===================== XML 管理 =====================

@app.get("/api/xml")
async def get_xml():
    """获取生成的 XML 文件"""
    xml_path = config.XML_DIR / "epg.xml"
    if not xml_path.exists():
        return Response(content='<?xml version="1.0" encoding="UTF-8"?><tv></tv>', media_type="application/xml")
    return FileResponse(str(xml_path), media_type="application/xml")


STUN_CONFIG_FILE = Path("/app/data/xiaobu-net/stun/config.json")


def _current_request_prefix(request: Request) -> str:
    """从当前请求推导访问前缀（旧逻辑, 项目2 不存在/读不到入口规则时回退使用）"""
    host = request.headers.get("host", "localhost:5673")
    scheme = request.headers.get("x-forwarded-proto", "http")
    # IPv6 地址需用方括号包裹, 否则冒号被当端口分隔截断。
    # 已是 [v6]:port 则保持; bare IPv6(含冒号但无方括号)加方括号。
    if ":" in host and not host.startswith("["):
        if host.count(":") > 1:
            # 裸 IPv6：整体加方括号，不把结尾数字误当端口
            host = f"[{host}]"
        # 仅单个冒号的是 host:port（IPv4/域名:端口），保持原样
    return f"{scheme}://{host}"


def _stun_entry_prefix() -> str:
    """从项目2 STUN 配置读取指向本项目页面端口的稳定入口前缀。
    优先 https, 其次入口端口 443/较小端口; 未安装项目2、配置不存在或无匹配规则时返回空串。
    """
    try:
        data = json.loads(STUN_CONFIG_FILE.read_text(encoding="utf-8"))
    except Exception:
        return ""
    try:
        from .firewall_mgr import _service_port
        web_port = _service_port()
    except Exception:
        web_port = 1232
    candidates = []
    for t in (data.get("tunnels") or []):
        try:
            if not isinstance(t, dict) or t.get("enabled") is False:
                continue
            domain = str(t.get("domain") or "").strip().rstrip("/")
            if not domain:
                continue
            if int(t.get("target_port") or 0) != web_port:
                continue
            entry_port = int(t.get("entry_port") or 0)
            if not (1 <= entry_port <= 65535):
                continue
            is_https = bool(t.get("https"))
            candidates.append((0 if is_https else 1, 0 if entry_port == 443 else 1, entry_port, domain, is_https))
        except Exception:
            continue
    if not candidates:
        return ""
    candidates.sort()
    _, _, entry_port, domain, is_https = candidates[0]
    if ":" in domain and not domain.startswith("["):
        domain = f"[{domain}]"
    scheme = "https" if is_https else "http"
    if (is_https and entry_port == 443) or ((not is_https) and entry_port == 80):
        return f"{scheme}://{domain}"
    return f"{scheme}://{domain}:{entry_port}"


def _public_base_prefix(request: Request) -> str:
    """对外地址前缀: 优先项目2 STUN 稳定入口域名, 读取失败/未安装则回退当前请求地址"""
    return _stun_entry_prefix() or _current_request_prefix(request)


@app.get("/api/xml/url")
async def get_xml_url(request: Request):
    """获取可复制的 XML 直链（优先稳定入口前缀, 无项目2时跟随访问地址）"""
    return {"url": f"{_public_base_prefix(request)}/api/xml/epg.xml"}


@app.get("/api/public/prefix")
async def get_public_prefix(request: Request):
    """获取对外地址前缀（M3U/台标等所有需要拼接绝对地址的地方统一使用）"""
    return {"prefix": _public_base_prefix(request)}


@app.api_route("/api/xml/epg.xml", methods=["GET", "HEAD"])
async def get_xml_file():
    """返回原始 XML 文件（非压缩）"""
    xml_path = config.XML_DIR / "epg.xml"
    if not xml_path.exists():
        return Response(content='<?xml version="1.0" encoding="UTF-8"?><tv></tv>', media_type="application/xml")
    return FileResponse(str(xml_path), media_type="application/xml", headers={
        "Cache-Control": "public, max-age=300",
    })


@app.api_route("/api/xml/epg.xml.gz", methods=["GET", "HEAD"])
async def get_xml_gz():
    """返回 gzip 压缩的 XML（与 nginx 静态 .gz 文件返回一致）"""
    xml_path = config.XML_DIR / "epg.xml"
    if not xml_path.exists():
        # 返回空 gzip，保证客户端解压不报错（而非裸 XML）
        empty_xml = b'<?xml version="1.0" encoding="UTF-8"?><tv></tv>'
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
            gz.write(empty_xml)
        return Response(content=buf.getvalue(), media_type="application/gzip")
    xml_bytes = xml_path.read_bytes()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
        gz.write(xml_bytes)
    return Response(content=buf.getvalue(), media_type="application/gzip")


@app.post("/api/xml/build")
async def build_xml():
    """手动生成 XML"""
    if download_progress._running:
        return {"success": False, "error": "下载任务正在进行中，请等待完成"}

    download_progress.start_task("生成 XML")
    task_error = ""
    try:
        await download_progress.add_message("正在生成 XML...")
        result = await asyncio.to_thread(
            xml_builder.build_xml,
            log_callback=lambda msg: logger.log(msg),
        )
        if result and result.get("success"):
            await download_progress.add_message(
                f"XML 生成完成: {result.get('channel_count', 0)} 频道, {result.get('programme_count', 0)} 节目"
            )
        else:
            task_error = str((result or {}).get("error") or "XML 生成失败")
            await download_progress.add_message(f"XML 生成失败: {task_error}")
        return result
    except Exception as e:
        task_error = str(e)
        await download_progress.add_message(f"XML 生成失败: {task_error}")
        return {"success": False, "error": task_error}
    finally:
        download_progress.finish_task("error" if task_error else "done", task_error)

# ===================== 下载管理 API =====================

@app.post("/api/download/start")
async def start_download():
    """开始下载（今天+明天+后天）"""
    if download_progress._running:
        return {"success": False, "error": "已有下载任务正在运行"}

    download_progress.start_task("下载频道（今明后）")

    today = datetime.date.today()
    dates = [
        today.strftime("%Y%m%d"),
        (today + datetime.timedelta(days=1)).strftime("%Y%m%d"),
        (today + datetime.timedelta(days=2)).strftime("%Y%m%d"),
    ]

    _spawn(_run_download(dates))
    return {"success": True, "message": "下载任务已启动"}


@app.post("/api/download/history")
async def download_history():
    """下载过去6天的数据"""
    if download_progress._running:
        return {"success": False, "error": "已有下载任务正在运行"}

    download_progress.start_task("下载历史频道（近6天）")

    today = datetime.date.today()
    dates = [(today - datetime.timedelta(days=i)).strftime("%Y%m%d") for i in range(6, 0, -1)]

    _spawn(_run_download(dates))
    return {"success": True, "message": "历史下载任务已启动"}


async def _run_download(dates):
    """执行下载任务（支持暂停/继续/停止）"""
    task_error = ""
    try:
        channels = config.get_channels()
        epg_channels = config.get_epg_channels()
        # 按 logic_id 建立 EPG 名称映射（logic_id → name），无 logic_id 的按原名称匹配
        epg_name_map = {}
        for ech in epg_channels:
            lid = ech.get("logic_id", "")
            if lid:
                epg_name_map[lid] = ech.get("name", "")

        total_channels = sum(1 for ch in channels if ch.get("enabled", True))
        total_units = total_channels * max(1, len(dates))
        done_units = 0
        download_progress.set_progress(0, total_units)

        await download_progress.add_message(f"开始下载，共 {len(dates)} 天，{total_channels} 个频道")

        async def _progress_cb(msg: str):
            nonlocal done_units
            await download_progress.add_message(msg)
            # 一个频道×日期完成（成功/跳过/失败）推进一个进度单位
            if msg.startswith("[下载] 完成 ") or msg.startswith("[下载] 跳过 ") or msg.startswith("[失败]"):
                done_units += 1
                download_progress.set_progress(min(done_units, total_units), total_units)

        stopped = False
        for ch in channels:
            if not ch.get("enabled", True):
                continue

            # 检查停止
            if download_progress._stopped:
                await download_progress.add_message("下载已停止")
                stopped = True
                break

            # 检查暂停
            while download_progress._paused and not download_progress._stopped:
                await asyncio.sleep(0.5)

            if download_progress._stopped:
                await download_progress.add_message("下载已停止")
                stopped = True
                break

            # 使用 EPG 管理列表的频道名作为保存文件名
            save_name = epg_name_map.get(ch.get("logic_id", ""), ch.get("name", ""))
            ch_copy = dict(ch)
            if save_name:
                ch_copy["name"] = save_name

            await downloader.download_channel_json(
                ch_copy, dates,
                progress_callback=_progress_cb,
                log_callback=lambda msg: logger.log(msg),
            )

        # 清理旧文件
        downloader.cleanup_old_files()

        if not stopped:
            await download_progress.add_message("下载任务完成")
    except Exception as e:
        task_error = str(e)
        await download_progress.add_message(f"下载出错: {str(e)}")
    finally:
        download_progress.finish_task("error" if task_error else "done", task_error)


@app.get("/api/download/progress")
async def get_download_progress():
    return download_progress.to_dict()

# ===================== 外部 EPG 管理 API =====================

@app.get("/api/epg/sources")
async def get_epg_sources():
    return {"sources": config.get_epg_sources()}


@app.post("/api/epg/sources")
async def add_epg_source(data: dict = Body(...)):
    sources = config.get_epg_sources()
    url = data.get("url", "").strip()
    rule = data.get("rule", "auto")
    remark = data.get("remark", "").strip()

    if not url:
        raise HTTPException(400, "URL 不能为空")

    # 去重：禁止添加相同 URL 的源
    for s in sources:
        if s.get("url", "").strip() == url:
            raise HTTPException(400, "该 EPG 源已存在")

    source = {
        "url": url,
        "rule": rule,
        "enabled": True,
    }
    if remark:
        source["remark"] = remark
    sources.append(source)
    config.save_epg_sources(sources)
    return {"success": True, "source": source}


@app.put("/api/epg/sources/{index}")
async def update_epg_source(index: int, data: dict = Body(...)):
    sources = config.get_epg_sources()
    if index < 0 or index >= len(sources):
        raise HTTPException(404, "源不存在")
    src = sources[index]
    old_url = str(src.get("url", "")).strip()
    new_url = old_url
    if "url" in data:
        new_url = str(data.get("url", "")).strip()
        if not new_url:
            raise HTTPException(400, "URL 不能为空")
        src["url"] = new_url
    if "rule" in data:
        src["rule"] = data["rule"]
    if "enabled" in data:
        src["enabled"] = data["enabled"]
    if "remark" in data:
        src["remark"] = str(data.get("remark", "")).strip()
    sources[index] = src
    config.save_epg_sources(sources)

    # 换源自动同步：把引用旧 URL 的提取记录一起指向新 URL
    # 否则提取记录仍按旧 URL 找缓存文件，换源后会全部提取不到。
    updated_extracts = 0
    if new_url and new_url != old_url:
        extracts = config.get_epg_extracts()
        new_remark = str(src.get("remark", "")).strip()
        for ext in extracts:
            if str(ext.get("source_url", "")).strip() == old_url:
                ext["source_url"] = new_url
                if new_remark:
                    ext["source"] = new_remark
                updated_extracts += 1
        if updated_extracts:
            config.save_epg_extracts(extracts)

    return {"success": True, "updated_extracts": updated_extracts}


@app.delete("/api/epg/sources/{index}")
async def delete_epg_source(index: int):
    sources = config.get_epg_sources()
    if index < 0 or index >= len(sources):
        raise HTTPException(404, "源不存在")
    sources.pop(index)
    config.save_epg_sources(sources)
    return {"success": True}


@app.post("/api/epg/download")
async def download_epg():
    """下载所有外部 EPG 源"""
    if download_progress._running:
        return {"success": False, "error": "已有任务运行中"}

    download_progress.start_task("下载外部 EPG 源")
    _spawn(_run_epg_download())
    return {"success": True, "message": "EPG 下载已启动"}


async def _run_epg_download():
    task_error = ""
    try:
        sources = config.get_epg_sources()
        src_total = len([s for s in sources if s.get("enabled", True)])
        download_progress.set_progress(0, src_total)

        async def _epg_cb(msg: str):
            await download_progress.add_message(msg)
            m = re.search(r"EPG源\((\d+)/(\d+)\)", msg)
            if m and ("完成 " in msg or "失败:" in msg):
                idx = int(m.group(1))
                total = int(m.group(2)) or src_total
                download_progress.set_progress(min(idx, total), total)

        await downloader.download_all_epg_sources(
            progress_callback=_epg_cb,
            log_callback=lambda msg: logger.log(msg),
        )
        # 下载完成后自动合并（重活放线程，避免阻塞事件循环）
        await download_progress.add_message("EPG 下载完成，正在合并...")
        download_progress.set_progress(0, 0)  # 合并阶段总数未知 → 前端显示不确定进度
        await asyncio.to_thread(scheduler.run_merge)
        await download_progress.add_message("EPG 合并完成")
    except Exception as e:
        task_error = str(e)
        await download_progress.add_message(f"❌ EPG 下载出错: {str(e)}")
    finally:
        download_progress.finish_task("error" if task_error else "done", task_error)


@app.get("/api/epg/channels")
async def search_epg_channels(keyword: str = ""):
    """搜索外部 EPG 中的频道（包含来源URL）"""
    epg_cache = config.CONFIG_DIR / "epg_cache"
    all_channels = []
    seen = set()

    if epg_cache.exists():
        sources = config.get_epg_sources()
        for f in sorted(epg_cache.glob("*.xml")):
            try:
                text = f.read_text(encoding="utf-8")
                # 找到该源文件的原始 URL
                source_url = ""
                for s in sources:
                    sname = s.get("url", "").split("/")[-1].replace(".gz", "").replace(".xml", "")
                    if sname and sname in f.name:
                        source_url = s.get("url", "")
                        break

                channels = epg_parser.get_channel_list(text)
                for ch in channels:
                    key = ch.get("id", "") + ch.get("name", "") + source_url
                    if key not in seen:
                        seen.add(key)
                        ch["source_url"] = source_url
                        all_channels.append(ch)
            except Exception as e:
                logger.warning(f"解析 EPG 频道列表失败: {e}")

    if keyword:
        all_channels = [c for c in all_channels if keyword.lower() in c["name"].lower() or keyword.lower() in c["id"].lower()]

    return {"channels": all_channels}


# ===================== EPG 提取记录 API =====================

@app.get("/api/epg/extracts")
async def get_epg_extracts():
    return {"extracts": config.get_epg_extracts()}


@app.post("/api/epg/extracts")
async def add_epg_extract(data: dict = Body(...)):
    extracts = config.get_epg_extracts()
    name = data.get("name", "").strip()
    source = data.get("source", "").strip()
    source_url = data.get("source_url", "").strip()
    tvg_id = data.get("tvg_id", "")
    rule = data.get("rule", "auto")

    if not name or not source:
        raise HTTPException(400, "名称和来源不能为空")

    if not tvg_id:
        used_ids = set(e.get("tvg_id", "") for e in extracts)
        max_id = 9999
        for eid in used_ids:
            try:
                max_id = max(max_id, int(eid))
            except ValueError:
                pass
        candidate = max_id + 1
        while str(candidate) in used_ids:
            candidate += 1
        tvg_id = str(candidate)

    extract = {
        "name": name,
        "source": source,
        "source_url": source_url,
        "tvg_id": tvg_id,
        "rule": rule,
        "logic_id": str(uuid.uuid4()),
    }
    extracts.append(extract)
    config.save_epg_extracts(extracts)

    # 同步到 EPG 管理列表（使用 EPG 管理列表自身的 TVG-ID 递增）；名称大小写不敏感去重
    epg_channels = config.get_epg_channels()
    exists = any(ch.get("name", "").strip().lower() == name.lower() for ch in epg_channels)
    if not exists:
        used_ids = {str(ch.get("tvg_id", "")) for ch in epg_channels if ch.get("tvg_id")}
        n = len(epg_channels) + 1
        while str(n) in used_ids:
            n += 1
        epg_tvg_id = str(n)
        epg_channels.append({
            "name": name,
            "tvg_id": epg_tvg_id,
            "logic_id": extract["logic_id"],  # 与提取记录同 logic_id，保证 sync_all_epg_channels 能按 id 同步/不误删
            "enabled": True,
            "sort_order": len(epg_channels),
        })
        config.save_epg_channels(epg_channels)

    return {"success": True, "extract": extract}


@app.put("/api/epg/extracts/{index}")
async def update_epg_extract(index: int, data: dict = Body(...)):
    extracts = config.get_epg_extracts()
    if index < 0 or index >= len(extracts):
        raise HTTPException(404, "记录不存在")
    ext = extracts[index]
    for key in ["name", "source", "tvg_id", "rule", "source_url"]:
        if key in data:
            ext[key] = data[key]
    extracts[index] = ext
    config.save_epg_extracts(extracts)
    return {"success": True}


@app.delete("/api/epg/extracts/{index}")
async def delete_epg_extract(index: int):
    extracts = config.get_epg_extracts()
    if index < 0 or index >= len(extracts):
        raise HTTPException(404, "记录不存在")
    extracts.pop(index)
    config.save_epg_extracts(extracts)
    return {"success": True}


@app.post("/api/epg/extracts/import")
async def import_epg_extracts(data: list = Body(...)):
    """批量导入提取记录"""
    extracts = config.get_epg_extracts()
    added = 0
    skipped = 0
    duplicates = 0
    for item in data:
        name = item.get("name", "").strip()
        source = item.get("source", "").strip()
        if not name or not source:
            skipped += 1
            continue
        exists = any(e.get("name", "").strip().lower() == name.lower() for e in extracts)
        if exists:
            duplicates += 1
            continue
        source_url = item.get("source_url", "")
        tvg_id = item.get("tvg_id", "")
        rule = item.get("rule", "auto")
        if not tvg_id:
            # 递增分配不重复的 tvg_id(避免固定 len+1000 多次导入/已有记录时重复)
            used_ids = set(e.get("tvg_id", "") for e in extracts)
            max_id = 9999
            for eid in used_ids:
                try:
                    max_id = max(max_id, int(eid))
                except ValueError:
                    pass
            candidate = max_id + 1
            while str(candidate) in used_ids:
                candidate += 1
            tvg_id = str(candidate)
        logic_id = item.get("logic_id", "") or str(uuid.uuid4())
        extract = {
            "name": name,
            "source": source,
            "source_url": source_url,
            "tvg_id": tvg_id,
            "rule": rule,
            "logic_id": logic_id,
        }
        extracts.append(extract)
        added += 1
    if added > 0:
        config.save_epg_extracts(extracts)
    return {"success": True, "added": added, "skipped": skipped, "duplicates": duplicates}


@app.post("/api/epg/extract-to-json")
async def extract_epg_to_json():
    """下载外部EPG并提取到JSON文件"""
    if download_progress._running:
        return {"success": False, "error": "有任务正在运行"}
    download_progress.start_task("外部 EPG 提取到 JSON")
    _spawn(_run_extract_to_json())
    return {"success": True, "message": "外部EPG提取已启动"}


async def _run_extract_to_json():
    import time as _time
    _start = _time.time()
    task_error = ""
    try:
        await download_progress.add_message("===== 外部EPG提取到JSON =====")
        logger.log("[任务] 外部EPG提取到JSON: 开始", category="EPG")

        # 1. 下载外部 EPG 源
        await download_progress.add_message("[第1步] 下载外部 EPG 源...")
        epg_sources = config.get_epg_sources()
        src_total = len([s for s in epg_sources if s.get("enabled", True)])
        extracts_pre = config.get_epg_extracts()
        total_steps = src_total + len(extracts_pre)
        finished_src = 0
        download_progress.set_progress(0, total_steps)

        async def _epg_cb(msg: str):
            nonlocal finished_src
            await download_progress.add_message(msg)
            m = re.search(r"EPG源\((\d+)/(\d+)\)", msg)
            if m and ("完成 " in msg or "失败:" in msg):
                finished_src = max(finished_src, int(m.group(1)))
                download_progress.set_progress(finished_src, total_steps)

        epg_results = await downloader.download_all_epg_sources(
            progress_callback=_epg_cb,
            log_callback=lambda msg: logger.log(msg),
        )
        epg_ok = sum(1 for r in epg_results if r and r.get("success"))
        epg_fail = sum(1 for r in epg_results if r and not r.get("success"))
        logger.log(f"[任务] EPG 源下载完成: 成功{epg_ok}个, 失败{epg_fail}个", category="下载")
        await download_progress.add_message(f"[第1步] EPG 源下载完成 (成功{epg_ok}/失败{epg_fail})")

        # 2. 按提取记录提取节目
        extracts = config.get_epg_extracts()
        total_steps = src_total + len(extracts)
        download_progress.set_progress(finished_src, total_steps)
        epg_cache = config.CONFIG_DIR / "epg_cache"
        today = datetime.date.today()
        extract_dates = [
            today.strftime("%Y%m%d"),
            (today + datetime.timedelta(days=1)).strftime("%Y%m%d"),
            (today + datetime.timedelta(days=2)).strftime("%Y%m%d"),
        ]
        json_dir = config.JSON_DIR

        logger.log(f"[任务] [第2步] 开始提取，共 {len(extracts)} 条记录", category="EPG")
        await download_progress.add_message(f"[第2步] 提取节目，共 {len(extracts)} 条记录...")

        # 按 logic_id 建立 EPG 名称映射
        epg_name_map = {}
        for ech in config.get_epg_channels():
            lid = ech.get("logic_id", "")
            if lid:
                epg_name_map[lid] = ech.get("name", "")

        extract_count = 0
        fail_count = 0
        for idx, ext in enumerate(extracts, 1):
            download_progress.set_progress(min(finished_src + idx, total_steps), total_steps)
            raw_name = ext.get("name", "")
            rule = ext.get("rule", "auto")
            if not raw_name:
                continue
            # 用原始提取名称搜索 EPG 缓存
            search_name = raw_name
            # 用 EPG 管理列表的频道名作为 JSON 保存文件名
            save_name = epg_name_map.get(ext.get("logic_id", ""), raw_name)

            # 在所有已下载的 EPG 缓存中搜索该频道名
            programmes = []
            # 严格按提取记录指定的源(source_url)提取, 不兜底遍历
            for cf in epg_parser.resolve_cache_files(epg_cache, ext.get("source_url", "")):
                try:
                    cache_text = epg_parser.read_cache_text(cf)
                except Exception:
                    continue
                if not cache_text:
                    continue
                progs = epg_parser.extract_programmes(cache_text, rule, search_name)
                if progs:
                    programmes.extend(progs)
                    break

            date_progs = defaultdict(list)

            if programmes:
                for prog in programmes:
                    start = prog.get("start", "")
                    d = start[:8] if len(start) >= 8 else ""
                    if d in extract_dates:
                        date_progs[d].append(prog)

            # 只保留实际提取到的日期（在 extract_dates 范围内），不再生成"暂无节目单"占位
            got_dates = sorted(set(d for d in date_progs if date_progs[d]))
            if not programmes:
                fail_count += 1
                logger.log(f"[任务]   [{idx}/{len(extracts)}] {raw_name}: ❌ 未提取到节目（源内无该频道或源文件缺失）", category="EPG")
            else:
                logger.log(f"[任务]   [{idx}/{len(extracts)}] {raw_name}: 已提取到（{', '.join(got_dates)}）", category="EPG")

            for d, progs in date_progs.items():
                save_filename = f"{config.safe_filename(save_name, 'unknown')}_{d}.json"
                save_path = json_dir / save_filename
                prog_list = [{"name": raw_name, "start": p.get("start", ""), "stop": p.get("stop", ""), "title": p.get("title", "")} for p in progs]
                try:
                    json_dir.mkdir(parents=True, exist_ok=True)
                    with open(save_path, "w", encoding="utf-8") as f:
                        json.dump({"programmes": prog_list}, f, ensure_ascii=False)
                    extract_count += 1
                except Exception as e:
                    logger.log(f"[任务] 保存 {save_name} 失败: {e}", category="失败")

            if idx % 10 == 0 or idx == len(extracts):
                await download_progress.add_message(f"  [{idx}/{len(extracts)}] 成功{extract_count}个JSON, 失败{fail_count}条")

        total_elapsed = int(_time.time() - _start)
        logger.log(f"[任务] 外部EPG提取到JSON完成: 新增{extract_count}个JSON, 失败{fail_count}条, 耗时{total_elapsed}秒", category="EPG")
        await download_progress.add_message(f"[第2步] 提取完成: 成功{extract_count}个JSON, 失败{fail_count}条")
        await download_progress.add_message(f"===== 外部EPG提取到JSON完成，耗时 {total_elapsed}秒 =====")

    except Exception as e:
        task_error = str(e)
        logger.log(f"[任务] 提取到JSON失败: {str(e)}", category="失败")
        await download_progress.add_message(f"❌ 错误: {str(e)}")
        import traceback
        await download_progress.add_message(traceback.format_exc())
    finally:
        download_progress.finish_task("error" if task_error else "done", task_error)


@app.post("/api/epg/extract-and-merge")
async def extract_and_merge_all():
    """提取所有外部 EPG 记录并合并到 XML"""
    if download_progress._running:
        return {"success": False, "error": "有任务正在运行"}

    download_progress.start_task("外部 EPG 提取并合并")
    _spawn(_run_extract_and_merge())
    return {"success": True, "message": "提取合并任务已启动"}


async def _run_extract_and_merge():
    task_error = ""
    try:
        import time
        start_time = time.time()
        logger.log("[EPG] ===== 开始外部EPG提取合并流程 =====", category="EPG")
        await download_progress.add_message("===== 开始外部EPG提取合并流程 =====")

        # 1. 下载外部 EPG 文件
        logger.log("[EPG] [第1步] 下载外部 EPG 源文件...", category="下载")
        await download_progress.add_message("[第1步] 下载外部 EPG 源文件...")
        epg_sources = config.get_epg_sources()
        src_total = len([s for s in epg_sources if s.get("enabled", True)])
        extracts_pre = config.get_epg_extracts()
        total_steps = src_total + len(extracts_pre) + 1  # 最后一步：生成 XML
        finished_src = 0
        download_progress.set_progress(0, total_steps)

        async def _epg_cb(msg: str):
            nonlocal finished_src
            await download_progress.add_message(msg)
            m = re.search(r"EPG源\((\d+)/(\d+)\)", msg)
            if m and ("完成 " in msg or "失败:" in msg):
                finished_src = max(finished_src, int(m.group(1)))
                download_progress.set_progress(finished_src, total_steps)

        epg_results = await downloader.download_all_epg_sources(
            progress_callback=_epg_cb,
            log_callback=lambda msg: logger.log(msg),
        )
        epg_success = sum(1 for r in epg_results if r and r.get("success"))
        epg_fail = sum(1 for r in epg_results if r and not r.get("success"))
        logger.log(f"[EPG] [第1步] EPG 源下载完成: 成功 {epg_success} 个, 失败 {epg_fail} 个", category="下载")
        await download_progress.add_message(f"[第1步] EPG 源文件下载完成 (成功{epg_success}/失败{epg_fail})")

        # 2. 遍历提取记录，逐条从原始 EPG 文件提取节目单
        extracts = config.get_epg_extracts()
        total_steps = src_total + len(extracts) + 1
        download_progress.set_progress(finished_src, total_steps)
        epg_cache = config.CONFIG_DIR / "epg_cache"
        today = datetime.date.today()
        extract_dates = [
            today.strftime("%Y%m%d"),
            (today + datetime.timedelta(days=1)).strftime("%Y%m%d"),
            (today + datetime.timedelta(days=2)).strftime("%Y%m%d"),
        ]
        # logic_id -> EPG 管理列表频道名（JSON 保存文件名要与 build_xml 读取的一致）
        epg_name_map = {}
        for ech in config.get_epg_channels():
            lid = ech.get("logic_id", "")
            if lid:
                epg_name_map[lid] = ech.get("name", "")
        logger.log(f"[EPG] [第2步] 开始逐条提取节目单（共 {len(extracts)} 条记录）...", category="EPG")
        await download_progress.add_message(f"[第2步] 开始逐条提取节目单（共 {len(extracts)} 条记录）...")

        total_programmes = 0
        extract_success = 0
        extract_fail = 0
        for idx, ext in enumerate(extracts, 1):
            download_progress.set_progress(min(finished_src + idx, total_steps), total_steps)
            name = ext.get("name", "未知")
            source = ext.get("source", "")
            rule = ext.get("rule", "auto")
            source_url = ext.get("source_url", "")

            # 找到对应的 EPG 缓存文件(兼容 .xml 和 .gz, 按内容自动解压)
            cache_text = ""
            if source_url and epg_cache.exists():
                cache_name = source_url.split("/")[-1].replace(".gz", "")
                for cf in epg_cache.iterdir():
                    if not cf.is_file():
                        continue
                    if not (cf.name.endswith(".xml") or cf.name.endswith(".gz")):
                        continue
                    if cache_name in cf.name or cf.name.startswith(cache_name):
                        cache_text = epg_parser.read_cache_text(cf) or ""
                        break

            if not cache_text:
                logger.log(f"[EPG]   [{idx}/{len(extracts)}] {name}: ⚠️ 未找到EPG缓存文件，跳过", category="EPG")
                await download_progress.add_message(f"  [{idx}/{len(extracts)}] {name}: 未找到对应的 EPG 缓存文件")
                extract_fail += 1
                continue

            programmes = epg_parser.extract_programmes(cache_text, rule, name)

            # 落盘到 JSON（与 /extract-to-json 一致），供后续 build_xml 读取合并
            save_name = epg_name_map.get(ext.get("logic_id", ""), name)
            date_progs = defaultdict(list)
            for prog in programmes:
                _start = prog.get("start", "")
                _d = _start[:8] if len(_start) >= 8 else ""
                if _d in extract_dates:
                    date_progs[_d].append(prog)
            for _d, _progs in date_progs.items():
                save_filename = f"{config.safe_filename(save_name, 'unknown')}_{_d}.json"
                save_path = config.JSON_DIR / save_filename
                prog_list = [{"name": name, "start": p.get("start", ""), "stop": p.get("stop", ""), "title": p.get("title", "")} for p in _progs]
                try:
                    config.JSON_DIR.mkdir(parents=True, exist_ok=True)
                    with open(save_path, "w", encoding="utf-8") as f:
                        json.dump({"programmes": prog_list}, f, ensure_ascii=False)
                except Exception as e:
                    logger.log(f"[EPG] 保存 {save_name} 失败: {e}", category="失败")

            count = len(programmes)
            total_programmes += count
            remaining = len(extracts) - idx
            if count > 0:
                extract_success += 1
                logger.log(f"[EPG]   [{idx}/{len(extracts)}] ✓ {name}: 提取到 {count} 条节目 (剩余 {remaining} 条)", category="EPG")
            else:
                extract_fail += 1
                logger.log(f"[EPG]   [{idx}/{len(extracts)}] ⚠️ {name}: 未提取到节目 (剩余 {remaining} 条)", category="EPG")
            await download_progress.add_message(f"  [{idx}/{len(extracts)}] {name}: 从 {source_url.split('/')[-1][:30]} 提取到 {count} 条节目")

        elapsed = int(time.time() - start_time)
        logger.log(f"[EPG] [第2步] 提取完成: 成功 {extract_success} 条, 失败 {extract_fail} 条, 共 {total_programmes} 条节目, 耗时 {elapsed}秒", category="EPG")
        await download_progress.add_message(f"[第2步] 提取完成，共 {total_programmes} 条节目")

        # 3. 生成 XML（整合所有数据）
        logger.log("[EPG] [第3步] 生成自建 XML 文件...", category="EPG")
        await download_progress.add_message("[第3步] 生成自建 XML 文件...")
        download_progress.set_progress(min(finished_src + len(extracts), total_steps), total_steps)
        result = await asyncio.to_thread(
            xml_builder.build_xml,
            log_callback=lambda msg: logger.log(msg),
        )
        if result["success"]:
            msg = f"[EPG] ✅ XML 生成完成: {result['channel_count']} 频道, {result['programme_count']} 节目"
            logger.log(msg)
            await download_progress.add_message(f"✅ XML 生成完成: {result['channel_count']} 频道, {result['programme_count']} 节目")
            download_progress.set_progress(total_steps, total_steps)
        else:
            task_error = str(result.get("error") or "XML 生成失败")
            msg = f"[EPG] ❌ XML 生成失败: {task_error}"
            logger.log(msg)
            await download_progress.add_message(f"❌ XML 生成失败: {task_error}")

        total_elapsed = int(time.time() - start_time)
        logger.log(f"[EPG] ===== 外部EPG提取合并流程完成，共耗时 {total_elapsed}秒 =====", category="EPG")
        await download_progress.add_message("===== 外部EPG提取合并流程完成 =====")

    except Exception as e:
        task_error = str(e)
        logger.log(f"[EPG] ❌ 提取流程异常: {str(e)}", category="失败")
        await download_progress.add_message(f"❌ 错误: {str(e)}")
        import traceback
        await download_progress.add_message(traceback.format_exc())
    finally:
        download_progress.finish_task("error" if task_error else "done", task_error)


# ===================== 设置 API =====================

@app.get("/api/settings")
async def get_settings():
    return config.get_settings()


@app.post("/api/settings")
async def update_settings(data: dict = Body(...)):
    settings = config.get_settings()
    # 代理端口变更需同步重建 nginx(与 /api/proxy/port 一致)，否则界面显示保存成功但实际未生效。
    if "proxy_port" in data:
        try:
            from .port_map_api import _set_proxy_port_in_conf
            new_port = int(str(data["proxy_port"]).strip())
            if not (1 <= new_port <= 65535):
                raise HTTPException(400, "端口范围 1-65535")
            if not _set_proxy_port_in_conf(new_port):
                raise HTTPException(500, "修改 nginx 配置失败（nginx reload 失败或未找到代理 listen）")
        except ValueError:
            raise HTTPException(400, "端口必须是数字")
    for key in ["cron_time", "cron_enabled", "proxy_port", "share_xml_path", "xml_gz_enabled"]:
        if key in data:
            settings[key] = data[key]
    config.save_settings(settings)

    # 重设定时任务
    if "cron_time" in data or "cron_enabled" in data:
        scheduler.reschedule()
        # 改动: 保存定时设置后自动重启服务, 让新定时立即生效(延时1s先返回响应)
        import threading as _th, subprocess as _sp, time as _tm
        def _auto_restart_after_save():
            _tm.sleep(1)
            try:
                _sp.run(["/etc/init.d/iptv-server", "restart"])
            except Exception:
                pass
        _th.Thread(target=_auto_restart_after_save, daemon=True).start()

    return {"success": True}

# ===================== 端口映射 API（独立文件） =====================
from . import port_map_api
app.include_router(port_map_api.router)

@app.get("/api/m3u")
async def list_m3u_files():
    """列出 M3U 文件"""
    files = []
    for f in sorted(config.M3U_DIR.glob("*.m3u")):
        try:
            content = f.read_text(encoding="utf-8")
            parsed = m3u_handler.parse_m3u(content)
            files.append({
                "name": f.name,
                "path": str(f),
                "size": f.stat().st_size,
                "mtime": datetime.datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "channel_count": len(parsed["entries"]),
            })
        except Exception as e:
            logger.warning(f"读取 M3U 文件 {f.name} 失败: {e}")
    # 同时也支持 m3u8 后缀
    for f in sorted(config.M3U_DIR.glob("*.m3u8")):
        try:
            content = f.read_text(encoding="utf-8")
            parsed = m3u_handler.parse_m3u(content)
            files.append({
                "name": f.name,
                "path": str(f),
                "size": f.stat().st_size,
                "mtime": datetime.datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "channel_count": len(parsed["entries"]),
            })
        except Exception:
            pass
    return {"files": files}


@app.post("/api/m3u/upload")
async def upload_m3u(request: Request):
    """上传 M3U 文件"""
    body = await request.body()
    content = body.decode("utf-8", errors="replace")
    content = content.replace("\r\n", "\n")

    # 从 Content-Disposition 获取文件名（安全处理：去路径穿越、限制后缀）
    filename = f"m3u_{int(time.time())}.m3u"
    content_type = request.headers.get("content-type", "")
    if "filename=" in request.headers.get("content-disposition", ""):
        cd = request.headers.get("content-disposition", "")
        m = re.search(r'filename="?([^";]*)"?', cd)
        if m:
            raw = m.group(1)
            try:
                from urllib.parse import unquote
                raw = unquote(raw)
            except Exception:
                pass
            basename = os.path.basename(raw.strip())
            if basename and basename not in (".", ".."):
                # 只允许 .m3u/.m3u8，否则加 .m3u
                low = basename.lower()
                if low.endswith(".m3u8") or low.endswith(".m3u"):
                    filename = basename
                else:
                    filename = basename + ".m3u"

    save_path = config.M3U_DIR / filename
    with open(save_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)

    return {"success": True, "filename": filename, "path": str(save_path)}


@app.get("/api/m3u/channel-options")
async def get_m3u_channel_options():
    """获取用于匹配的频道选项"""
    options = m3u_handler.get_channel_options()
    # 包含调试信息
    debug = {
        "xml_exists": config.XML_DIR.joinpath("epg.xml").exists(),
        "base_xml_exists": config.BASE_EPG_XML.exists(),
        "channel_count": len(config.get_channels()),
        "option_count": len(options),
    }
    return {"options": options, "debug": debug}

# ===================== 日志 API =====================


def _m3u_safe_name(filename: str) -> str:
    """对 M3U 文件名做安全处理：去路径穿越，仅保留文件名"""
    name = os.path.basename(filename or "")
    if not name or name in (".", ".."):
        raise HTTPException(400, "非法的文件名")
    return name


@app.get("/api/m3u/{filename}")
async def get_m3u_content(filename: str, merge: bool = Query(True)):
    """获取 M3U 文件内容"""
    path = config.M3U_DIR / _m3u_safe_name(filename)
    if not path.exists():
        raise HTTPException(404, "文件不存在")

    content = path.read_text(encoding="utf-8")
    parsed = m3u_handler.parse_m3u(content, merge_duplicates=merge)
    return {"content": content, "parsed": parsed}


@app.post("/api/m3u/{filename}/save")
async def save_m3u_content(filename: str, data: dict = Body(...)):
    """保存 M3U 文件内容"""
    path = config.M3U_DIR / _m3u_safe_name(filename)
    entries = data.get("entries", [])
    header = data.get("header", "")

    content = m3u_handler.rebuild_m3u(entries, header)
    path.write_text(content, encoding="utf-8")

    return {"success": True}


@app.delete("/api/m3u/{filename}")
async def delete_m3u(filename: str):
    path = config.M3U_DIR / _m3u_safe_name(filename)
    if path.exists():
        path.unlink()
    return {"success": True}


@app.get("/api/m3u/{filename}/download")
async def download_m3u(filename: str):
    path = config.M3U_DIR / _m3u_safe_name(filename)
    if not path.exists():
        raise HTTPException(404, "文件不存在")
    return FileResponse(str(path), filename=os.path.basename(filename), media_type="audio/x-mpegurl")

@app.get("/api/logs")
async def get_log_files():
    return {"logs": logger.get_log_files()}


@app.get("/api/logs/global")
async def get_global_logs(category: str = "", limit: int = 200):
    """获取全局日志，可按分类筛选"""
    entries = logger.get_global(category=category, limit=limit)
    categories = logger.get_categories()
    return {"entries": entries, "categories": categories}


@app.get("/api/logs/{date}")
async def get_log_content(date: str):
    entries = logger.get_logs(date)
    return {"date": date, "entries": entries}


@app.get("/api/logs/{date}/download")
async def download_log(date: str):
    entries = logger.get_logs(date)
    content = "\n".join(entries)
    return Response(
        content=content,
        media_type="text/plain",
        headers={"Content-Disposition": f'attachment; filename="download_{date}.log"'},
    )

@app.post("/api/logs/clear")
async def clear_all_logs():
    """清空所有项目1日志(内存 + 磁盘所有 download_*.log 文件)"""
    removed = logger.clear_all()
    return {"success": True, "cleared": len(removed), "files": removed}

# ===================== 列宽配置 API =====================

@app.get("/api/column-widths")
async def get_column_widths():
    """获取保存的列宽配置"""
    return config.get_column_widths()


@app.post("/api/column-widths")
async def save_column_widths(data: dict = Body(...)):
    """保存列宽配置"""
    config.save_column_widths(data)
    return {"success": True}


# ===================== 清理 API =====================

@app.post("/api/cleanup")
async def manual_cleanup():
    logs = []
    def log_msg(msg):
        logger.log(msg)
        logs.append(msg)
    downloader.cleanup_old_files(log_callback=log_msg)
    downloader.cleanup_project_logs(log_callback=log_msg)
    return {"success": True, "logs": logs}

# ===================== ICON 管理 API =====================

@app.get("/api/icons")
async def list_icons():
    """列出所有图标文件"""
    files = []
    for f in sorted(config.ICONS_DIR.glob("*")):
        if f.is_file():
            ext = f.suffix.lower()
            if ext in [".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico"]:
                try:
                    files.append({
                        "name": f.name,
                        "size": f.stat().st_size,
                        "mtime": datetime.datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                        "url": f"/api/icons/file/{f.name}",
                    })
                except OSError:
                    pass
    return {"files": files}


@app.get("/api/icons/file/{filename}")
async def get_icon_file(filename: str):
    """获取图标文件（外网可访问）"""
    file_path = config.ICONS_DIR / filename
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(404, "文件不存在")
    return FileResponse(str(file_path))


@app.post("/api/icons/upload")
async def upload_icon(request: Request):
    """上传图标文件"""
    filename = request.headers.get("X-Filename", "")
    import urllib.parse
    if filename:
        filename = urllib.parse.unquote(filename)
    # 只取 basename 并净化，防止 ../ 或绝对路径写出图标目录
    filename = config.safe_filename(filename, f"icon_{int(time.time())}")
    
    body = await request.body()
    import base64
    try:
        body = base64.b64decode(body)
    except Exception:
        pass
    save_path = config.ICONS_DIR / filename
    
    if save_path.exists():
        name_stem = save_path.stem
        suffix = save_path.suffix
        save_path = config.ICONS_DIR / f"{name_stem}_{int(time.time())}{suffix}"
    
    try:
        with open(save_path, "wb") as f:
            f.write(body)
        return {"success": True, "filename": save_path.name}
    except OSError as e:
        return {"success": False, "error": str(e)}


@app.delete("/api/icons/{filename}")
async def delete_icon(filename: str):
    """删除图标文件"""
    file_path = config.ICONS_DIR / filename
    if not file_path.exists():
        return {"success": False, "error": "文件不存在"}
    try:
        file_path.unlink()
        return {"success": True}
    except OSError as e:
        return {"success": False, "error": str(e)}


# ===================== 文件查看 API =====================

# ===================== 短路径 EPG URL 别名（兼容 IPTV 播放器） =====================

@app.api_route("/epg.xml", methods=["GET", "HEAD"])
async def short_epg_xml():
    """返回 gzip 压缩的 XML（兼容 IPTV 播放器）"""
    xml_path = config.XML_DIR / "epg.xml"
    if not xml_path.exists():
        return Response(content='<?xml version="1.0" encoding="UTF-8"?><tv></tv>', media_type="text/xml")
    xml_bytes = xml_path.read_bytes()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
        gz.write(xml_bytes)
    gz_data = buf.getvalue()
    async def gz_iter():
        yield gz_data
    return StreamingResponse(gz_iter(), media_type="application/gzip", headers={
        "Content-Disposition": "attachment; filename='epg.xml.gz'",
        "Cache-Control": "public, max-age=300",
        "Connection": "keep-alive",
    })

@app.api_route("/epg.xml.gz", methods=["GET", "HEAD"])
async def short_epg_gz():
    """简洁路径的 gzip XML"""
    xml_path = config.XML_DIR / "epg.xml"
    if not xml_path.exists():
        # 返回空 gzip，保证客户端按 gzip 解压不报错（而非裸 XML）
        empty_xml = b'<?xml version="1.0" encoding="UTF-8"?><tv></tv>'
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
            gz.write(empty_xml)
        return Response(content=buf.getvalue(), media_type="application/gzip")
    xml_bytes = xml_path.read_bytes()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as gz:
        gz.write(xml_bytes)
    return Response(content=buf.getvalue(), media_type="application/gzip", headers={
        "Cache-Control": "public, max-age=300",
        "Access-Control-Allow-Origin": "*",
    })




# ===================== 代理服务（自动追重定向） =====================

@app.api_route("/proxy/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE"])
async def proxy_handler_route(path: str, request: Request):
    """代理服务：工作台自动追重定向，不返回 302 给客户端"""
    status, headers, body, media_type = await _proxy_handler.proxy_forward(request, path)

    if body is None:
        # 3xx（超出最大重定向次数时返回给客户端，极少出现）
        return Response(status_code=status, headers=headers)
    elif isinstance(body, str):
        # 错误信息
        return Response(status_code=status, content=body, media_type=media_type)
    else:
        # 流式返回
        return StreamingResponse(content=body, status_code=status, headers=headers, media_type=media_type)


async def _ipv6_listen_watchdog():
    """IPv6 监听实时跟随(10s):
    - 项目2 服务不可用(连续 2 次) → 回退不监听; 恢复立即生效
    - 条目地址/wan 地址/前缀变化 → 重新生成并 reload nginx(不重启后端)
    - ui_access 占用了目标地址 → 只跳过 80, 保留服务端口
    """
    from .ipv6_helper import multiipv6_entries, build_ipv6_from_entry, get_wan_ipv6
    import subprocess, urllib.request, re as _re

    def _uci_get(k):
        try:
            r = subprocess.run(["uci", "get", k], capture_output=True, text=True, timeout=5)
            return (r.stdout or "").strip() if r.returncode == 0 else ""
        except Exception:
            return ""

    def _resolve(v):
        v = (v or "").strip()
        if v in ("", "none", "all"):
            return ""
        if v == "wan":
            return get_wan_ipv6() or ""
        if v.startswith("item:"):
            eid = v[5:]
            for e in multiipv6_entries():
                if str(e.get("id", "")) == eid:
                    return build_ipv6_from_entry(e) or ""
            return ""
        return v.strip("[]")

    def _xb_available():
        port = _uci_get("xiaobunet.config.port") or "1235"
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/virtmac/list", timeout=2) as r:
                return r.status == 200
        except Exception:
            return False

    def _conf_listen_addrs():
        try:
            with open("/etc/nginx/iptv-stream.conf") as f:
                conf = f.read()
        except Exception:
            return set(), set()
        pairs = _re.findall(r"listen\s+\[([0-9a-fA-F:]+)\]:(\d+);", conf)
        return ({ip for ip, p in pairs if p != "80"},
                {ip for ip, p in pairs if p == "80"})

    def _listening(ip, port):
        """实际监听校验: 防止 conf 已写成新地址、但 nginx reload 失败(当时地址还没绑上)
        导致守护误判"已生效"而永不重试。"""
        if not ip:
            return True
        try:
            r = subprocess.run(["netstat", "-lnt"], capture_output=True, text=True, timeout=5)
            return f"{ip}:{port}" in (r.stdout or "")
        except Exception:
            return True

    fails = 0
    while True:
        try:
            val = _uci_get("iptvserver.config.ipv6_listen") or "none"
            addr = ""
            if val not in ("none", "all", ""):
                if val.startswith("item:"):
                    if _xb_available():
                        if fails >= 2:
                            try:
                                import os as _os
                                _os.remove("/tmp/iptv-xb-unavailable")
                            except Exception:
                                pass
                        fails = 0
                    else:
                        fails += 1
                        if fails >= 2:
                            # 让 init.d 的 get_ipv6_listen 也回退, 否则 refresh 会重新解析出旧地址
                            try:
                                open("/tmp/iptv-xb-unavailable", "w").close()
                            except Exception:
                                pass
                    addr = "" if fails >= 2 else _resolve(val)
                else:
                    addr = _resolve(val)
            addr80 = ""
            if addr and val.startswith("item:"):
                uhttp = _uci_get("uhttpd.main.listen_http")
                if f"[{addr}]:80" not in uhttp and "[::]:80" not in uhttp:
                    addr80 = addr
            cur6, cur80 = _conf_listen_addrs()
            web_port = _uci_get("iptvserver.config.port") or "1232"
            stale = (cur6 != ({addr} if addr else set())) or (cur80 != ({addr80} if addr80 else set()))
            # 配置一致但实际没在监听 -> 也触发修复(reload 失败留下的僵局)
            if not stale and not _listening(addr, web_port):
                stale = True
            if not stale and not _listening(addr80, "80"):
                stale = True
            if stale:
                subprocess.run(["/etc/init.d/iptv-server", "refresh_nginx"],
                               capture_output=True, text=True, timeout=30)
                try:
                    from .firewall_mgr import sync_firewall
                    sync_firewall()
                except Exception:
                    pass
        except Exception:
            pass
        await asyncio.sleep(10)


@app.on_event("startup")
async def startup():
    # 单 uvicorn 进程(--workers 1, 后端绑 127.0.0.1:12320) → 无多进程竞争,
    # 不再需要跨进程文件锁(flock)。直接无条件启动定时任务和所有后台任务。
    scheduler.start()
    # 启动自动应用 IP 分流(路由+SNAT), 重启后分流规则自动恢复
    try:
        from .policy_route import _apply_saved_config
        await asyncio.to_thread(_apply_saved_config)
    except Exception:
        pass
    # 启动 DHCP 变化监控: wan2 断连重拨/租期换IP/网关时自动重新应用分流
    try:
        from .policy_route import _start_dhcp_watchdog
        await asyncio.to_thread(_start_dhcp_watchdog)
    except Exception:
        pass
    # 启动 udpxy 日志收集后台任务
    _spawn(_ip_service_log_collector())
    # [2026-08-28] udpxy 进程存活守护(纯进程不读日志, 进程消失才拉起, 不掐在线连接);
    # 替代被禁用的日志判定守护(_udpxy_auto_restart_watchdog), 避免误判 Buffer timed out 导致黑屏。
    _spawn(_udpxy_proc_watchdog())
    # 项目1 启动时主动拉起 udpxy（仅配置启用时）——走项目接管(start_project_udpxy,
    # 会先停系统 init.d 托管的 udpxy 再起项目子进程，避免端口冲突/双开，pid 写 /var/run/iptv_udpxy.pid)
    try:
        _udpxy_cfg = _udpxy_get_config()
        if _udpxy_cfg.get("enabled"):
            from .udpxy import UDPXYConfig as _UDPXYConfigCls
            _udpxy_inst = _UDPXYConfigCls.model_validate(_udpxy_cfg)
            _udpxy_start_ok, _udpxy_start_msg = await asyncio.to_thread(_apply_udpxy_service, _udpxy_inst)
            # 2026-08-28: 不再静默吞错, 启动结果写入 UDPXY 日志(便于排查拉起失败原因)
            if _udpxy_start_ok:
                logger.log("udpxy 启动拉起: %s" % _udpxy_start_msg, category="UDPXY")
            else:
                logger.log("udpxy 启动拉起失败: %s(将由进程守护自动重试)" % _udpxy_start_msg,
                           category="UDPXY")
    except Exception as e:
        try:
            logger.log("udpxy 启动拉起异常: %s(将由进程守护自动重试)" % e, category="UDPXY")
        except Exception:
            pass
    # IGMP 代理进程存活守护（配置启用时进程消失/开机未拉起则自动拉起；后台执行不阻塞启动）
    _spawn(_igmpproxy_proc_watchdog())
    # 项目1 启动时自动应用已保存的端口映射规则（重新生成 stream nginx 配置 + reload），
    # 否则重启后 port_maps.conf 保持旧/空占位, 已存规则不生效（同项目2 端口转发同类 bug）
    try:
        from . import port_map_api as _port_map_api
        _maps = _port_map_api.config.get_port_maps()
        await asyncio.to_thread(_port_map_api._write_and_reload, _maps)
    except Exception:
        pass
    # IPv6 监听实时跟随(10s): 项目2 可用性/条目地址/wan 地址/前缀变化
    _spawn(_ipv6_listen_watchdog())
    # 后台静默自动升级(手动弹窗仍可随时检查/更新)
    try:
        from .updater import start_auto_loop as _start_auto_update
        _start_auto_update()
    except Exception as e:
        try:
            logger.log("启动静默自动升级线程失败: %s" % e, category="UPDATE")
        except Exception:
            pass


def _is_udpxy_poll_noise(line: str) -> bool:
    """判断 udpxy 日志行是否属于状态轮询噪音(项目自身每5秒轮询udpxy:/status/产生)，过滤不显示"""
    s = line
    # 特征关键词：这些行都是 udpxy 响应状态轮询时的调度/HTTP/连接噪音
    noise_kw = [
        "GET /status/ HTTP/1.1",
        "Reading command from socket",
        "HTTP buffer [",
        " bytes] received",
        "Waiting for input from [",
        " fd's, NO timeout",
        "All accepted sockets processed",
        "Processed [",
        " accepted sockets",
        "newly-accepted sockets",
        "closing accepted socket",
        "acting on accepted socket",
        "Command [status] with params",
        "Request=[status/], length=",
        "User-Agent: iptv-server/1.0",
        "Host: ",
        "Connection: close",
        "Accept-Encoding: identity",
        "\tS(",  # 带 PID 的调度行: xxx CST\tS(PID)\t...
        "S(\t",  # 兼容无 CST 前缀
        # udpxy 运行噪音: read_data 缓冲区超时(无组播数据时的正常调试输出, 会持续刷屏)
        "Buffer timed out",
        "read_data:",
    ]
    for kw in noise_kw:
        if kw in s:
            return True
    # 带 CST 时间戳的调度行首(形如 “xxxx CST\tS(” 已被上面 \tS( 覆盖)
    return False


_udpxy_ts_re = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)\s+CST\s*\t?(.*)$")


def _parse_udpxy_time(line: str):
    """从 udpxy 日志行解析真实发生时间戳。
    行格式形如: 2026-08-10 19:21:41.000494 CST\tc(10576)\tread_data: ...
    返回 (timestamp, body)：timestamp 为 "YYYY-MM-DD HH:MM:SS.ffffff"(真实发生时间，
    保留微秒供全局日志精确排序)；body 为去掉行首时间戳的剩余内容。
    无法解析时返回 (None, line)。
    """
    m = _udpxy_ts_re.match(line.strip())
    if m:
        ts = m.group(1)
        if "." in ts:
            base, frac = ts.split(".", 1)
            ts = base + "." + (frac + "000000")[:6]
        else:
            ts = ts + ".000000"
        return ts, m.group(2)
    return None, line.strip()


async def _ip_service_log_collector():
    """定期把项目托管的 udpxy 日志文件追加到 logger（分类UDPXY）"""
    targets = [
        ("/var/log/udpxy.log", "UDPXY"),
    ]
    # 从当前文件末尾开始采(不重读历史旧日志), 只采新增行。避免项目重启后把 udpxy 历史日志
    # 大量灌入项目日志(曾导致 download 日志被 8 月 10 日的 Buffer timed out 刷屏 1.8 万行)
    positions = {}
    for path, _ in targets:
        try:
            positions[path] = os.path.getsize(path) if os.path.exists(path) else 0
        except Exception:
            positions[path] = 0
    while True:
        try:
            for path, category in targets:
                try:
                    if os.path.exists(path):
                        # 保护性截断: udpxy 原始日志超过 5MB 时清空老日志，控制文件大小(内存盘)
                        try:
                            if os.path.getsize(path) > 5 * 1024 * 1024:
                                with open(path, "w") as f:
                                    f.truncate(0)
                                positions[path] = 0
                        except Exception:
                            pass
                        size = os.path.getsize(path)
                        pos = positions[path]
                        if size < pos:
                            pos = 0  # 文件被清空/轮转，重头读
                            positions[path] = 0
                        if size > pos:
                            with open(path, "r", errors="replace") as f:
                                f.seek(pos)
                                new_data = f.read()
                                positions[path] = f.tell()
                            if new_data:
                                for ln in new_data.splitlines():
                                    if ln.strip() and not _is_udpxy_poll_noise(ln):
                                        # 用 udpxy 真实发生时间作为日志时间戳(而非采集器写入时间)
                                        ts, body = _parse_udpxy_time(ln)
                                        logger.log(
                                            f"[{category.lower()}] {body}",
                                            category=category,
                                            timestamp=ts,
                                            date_str=ts[:10].replace("-", "") if ts else None,
                                        )
                except Exception:
                    pass
        except Exception:
            pass
        await asyncio.sleep(2)


# ===================== udpxy 失败自动重启（自愈） =====================
# 机制：客户端访问组播(udpxy)时，若有请求进来但上游没给组播数据（udpxy 返回 500 / Buffer timed out），
#       说明上游 IGMP 会话失效，自动重启一次 udpxy 重新发 IGMP join 恢复；带冷却时间防循环重启。
_UDPXY_LOG_PATH = "/var/log/udpxy.log"
# 失败特征（真的没流→可重启）
_UDPXY_FAIL_KW = [
    "Sent HTTP response code=[500]",   # udpxy 返回 500 Service error（上游无流）
    "Service error",                    # 兜底匹配 500 原因
]
_UDPXY_TIMEOUT_KW = [
    "Buffer timed out",                 # 连接后无组播数据（read_data 超时）
]
# 超客户端数限制特征（被 -c max_clients 拒绝→重启无用且会断在线用户，必须拦截不重启）
_UDPXY_LIMIT_KW = [
    "Client limit",                     # udpxy: "Client limit [%d] has been reached."
    "Cannot accept sockets beyond the limit",  # 超限拒绝新连接
    "Accept limit max=",                 # 接受连接上限
]
_UDPXY_RESTART_COOLDOWN = 60            # 重启冷却（秒），防循环重启


def _udpxy_scan_new_data(new_data: str):
    """扫描 udpxy 新增日志，判定是否触发自动重启。
    返回 (restart:bool, reason:str)。
    关键：被 max_clients 限制(Client limit/Cannot accept)时**绝不重启**(重启无用且会断在线用户)，
          且本次扫描窗口内即使同时出现 500/超时也抑制重启(超限时会伴随大量连接失败)。
    仅当出现“真的没流”(500/Service error) 或 “连接后无数据”(Buffer timed out) 才重启。
    """
    lines = new_data.splitlines()
    # 先整窗扫描超限特征：一旦超限，整个窗口抑制重启
    for ln in lines:
        if any(k in ln for k in _UDPXY_LIMIT_KW):
            return False, ""
    # 再扫描失败/超时特征
    for ln in lines:
        if any(k in ln for k in _UDPXY_FAIL_KW) or any(k in ln for k in _UDPXY_TIMEOUT_KW):
            return True, ln.strip()[:120]
    return False, ""


async def _udpxy_restart_once(reason: str):
    """重启一次项目托管的 udpxy（带冷却保护）。reason 供日志记录。"""
    try:
        cfg = _udpxy_get_config()
        if not cfg.get("enabled"):
            logger.log("udpxy 自愈: 未启用配置，跳过重启", category="UDPXY")
            return False
        # get_config 返回 dict，apply 需要 UDPXYConfig 实例：用 model_validate 转换
        from .udpxy import UDPXYConfig as _UDPXYConfig
        inst = _UDPXYConfig.model_validate(cfg)
        ok, msg = _apply_udpxy_service(inst)
        status = "成功" if ok else "失败"
        logger.log("udpxy 自愈: 自动重启(%s)（原因: %s）→ %s" % (status, reason, msg),
                   category="UDPXY")
        return ok
    except Exception as e:
        try:
            logger.log(f"udpxy 自愈: 自动重启异常: {e}", category="UDPXY")
        except Exception:
            pass
        return False


# ===================== udpxy 进程存活守护（纯进程，不读日志） =====================
# 2026-08-28: 原 _udpxy_auto_restart_watchdog(读日志判定失败重启) 已因误判 Buffer timed out
#   导致掐断在线连接黑屏而被禁用。现改为"纯进程存活守护"：只检查项目 udpxy 进程是否存活，
#   进程消失才拉起；绝不因日志内容(Buffer timed out / 500等)重启，绝不干预存活中的连接。
#   仅在配置 enabled=1 时守护。带失败冷却防端口异常时疯狂重试造日志。
_UDPXY_PROC_CHECK_INTERVAL = 15      # 进程存活检查周期(秒)
_UDPXY_PROC_START_COOLDOWN = 60      # 连续拉起失败后的冷却(秒)：防端口异常/接口异常时疯狂重试刷日志
_UDPXY_PROC_MAX_CONSEC_FAIL = 3      # 连续失败次数达到后触发冷却
_UDPXY_PROC_START_TIMEOUT = 95       # 单次拉起的硬超时(秒)：防底层阻塞把守护卡死(adpxy 源接口等待最多60s + 余量)

async def _udpxy_proc_watchdog():
    """纯进程存活守护：udpxy 进程消失时自动拉起，不读日志、不因内容重启、不掐在线连接。

    2026-09-04 根治加固：
      1) 旧版直接 await asyncio.to_thread(_apply_udpxy_service)，若底层 stop_system_udpxy /
         udpxy 启动逻辑偶发阻塞，守护 task 会被永久卡住 → 出现『udpxy 掉了却再也没人拉起、
         且日志再无新记录』的静默停摆(本次实测复现)。这里用 asyncio.wait_for 给每次拉起
         加硬超时，绝不因单次阻塞让守护整体停摆。
      2) 尝试前先探测关键接口是否就绪(快速，不等待)；未就绪则本轮记一句并重试，避免
         反复触发需要等待的启动流程。
      3) 失败/就绪与否均有日志去向，杜绝无声停摆。
    """
    import asyncio as _asyncio
    consec_fail = 0
    last_start_t = 0.0
    while True:
        try:
            cfg = _udpxy_get_config()
            if not cfg.get("enabled"):
                # 配置未启用则不守护（尊重用户关闭），重置统计后空转等下一周期
                consec_fail = 0
                await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)
                continue
            from .udpxy import _udpxy_pids  # 复用精确匹配函数
            alive = bool(_udpxy_pids())
            if alive:
                # 进程健在：正常守护，周期检查（不打扰在线连接，不写日志防刷屏）
                consec_fail = 0
                await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)
                continue
            # 进程不在 -> 冷却保护，防疯狂重试
            now = time.time()
            if now - last_start_t < _UDPXY_PROC_START_COOLDOWN:
                await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)
                continue
            # 尝试拉起前先快速看关键接口是否就绪（避免每轮都进需要等待的启动流程）
            try:
                from .udpxy import get_interface_ip
                sifc = (cfg.get("source_ifc") or "").strip()
                bifc = (cfg.get("bind_ifc") or "").strip()
                if sifc and not get_interface_ip(sifc):
                    logger.log("udpxy 进程守护: 源接口 %s 尚无IPv4地址(等待DHCP)，本轮暂不拉起" % sifc,
                               category="UDPXY")
                    await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)
                    continue
                if bifc and not get_interface_ip(bifc):
                    logger.log("udpxy 进程守护: 绑定接口 %s 尚无IPv4地址(等待DHCP)，本轮暂不拉起" % bifc,
                               category="UDPXY")
                    await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)
                    continue
            except Exception:
                pass
            # 拉起 udpxy（带硬超时，防止底层阻塞把守护卡死而静默停摆）
            try:
                from .udpxy import UDPXYConfig as _UDPXYConfig_cls
                inst = _UDPXYConfig_cls.model_validate(cfg)
                ok, msg = await _asyncio.wait_for(
                    asyncio.to_thread(_apply_udpxy_service, inst),
                    timeout=_UDPXY_PROC_START_TIMEOUT,
                )
                last_start_t = time.time()
                if ok:
                    consec_fail = 0
                    logger.log("udpxy 进程守护: 检测到进程消失，已自动拉起 → %s" % msg,
                               category="UDPXY")
                    continue
                consec_fail += 1
                logger.log("udpxy 进程守护: 拉起失败(%d/%d) → %s" % (consec_fail, _UDPXY_PROC_MAX_CONSEC_FAIL, msg),
                           category="UDPXY")
                if consec_fail >= _UDPXY_PROC_MAX_CONSEC_FAIL:
                    consec_fail = 0
                    await _asyncio.sleep(_UDPXY_PROC_START_COOLDOWN)
            except _asyncio.TimeoutError:
                # 单次拉起超时：绝不卡死守护。冷却后下一轮再试
                last_start_t = time.time()
                logger.log("udpxy 进程守护: 单次拉起超时(>%ds)，已跳过本轮，稍后重试" % _UDPXY_PROC_START_TIMEOUT,
                           category="UDPXY")
        except Exception as e:
            try:
                logger.log("udpxy 进程守护异常: %s" % e, category="UDPXY")
            except Exception:
                pass
        await _asyncio.sleep(_UDPXY_PROC_CHECK_INTERVAL)


# ===================== IGMP 代理进程存活守护（纯进程，不读日志） =====================
_IGMP_PROXY_CHECK_INTERVAL = 15
_IGMP_PROXY_START_COOLDOWN = 60
_IGMP_PROXY_MAX_CONSEC_FAIL = 3
_IGMP_PROXY_START_TIMEOUT = 95


async def _igmpproxy_proc_watchdog():
    """IGMP 代理进程存活守护：配置启用时进程消失才拉起，不打扰存活中的连接。"""
    import asyncio as _asyncio
    consec_fail = 0
    last_start_t = 0.0
    while True:
        try:
            cfg = _igmpproxy_get_config()
            if not cfg.get("enabled"):
                consec_fail = 0
                await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)
                continue
            from .igmpproxy import _igmpproxy_pids, get_interface_ip
            if _igmpproxy_pids():
                consec_fail = 0
                await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)
                continue
            now = time.time()
            if now - last_start_t < _IGMP_PROXY_START_COOLDOWN:
                await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)
                continue
            try:
                sifc = (cfg.get("source_ifc") or "").strip()
                bifc = (cfg.get("bind_ifc") or "").strip()
                if sifc and not get_interface_ip(sifc):
                    logger.log("IGMP 代理进程守护: 上游接口 %s 尚无IPv4地址(等待DHCP)，本轮暂不拉起" % sifc,
                               category="IGMP")
                    await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)
                    continue
                if bifc and not get_interface_ip(bifc):
                    logger.log("IGMP 代理进程守护: 局域网接口 %s 尚无IPv4地址，本轮暂不拉起" % bifc,
                               category="IGMP")
                    await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)
                    continue
            except Exception:
                pass
            try:
                inst = _IGMPProxyConfig.model_validate(cfg)
                ok, msg = await _asyncio.wait_for(
                    asyncio.to_thread(_apply_igmpproxy_service, inst),
                    timeout=_IGMP_PROXY_START_TIMEOUT,
                )
                last_start_t = time.time()
                if ok:
                    consec_fail = 0
                    logger.log("IGMP 代理进程守护: 检测到进程消失，已自动拉起 → %s" % msg,
                               category="IGMP")
                else:
                    consec_fail += 1
                    logger.log("IGMP 代理进程守护: 拉起失败(%d/%d) → %s" % (
                        consec_fail, _IGMP_PROXY_MAX_CONSEC_FAIL, msg), category="IGMP")
                    if consec_fail >= _IGMP_PROXY_MAX_CONSEC_FAIL:
                        consec_fail = 0
                        await _asyncio.sleep(_IGMP_PROXY_START_COOLDOWN)
            except _asyncio.TimeoutError:
                last_start_t = time.time()
                logger.log("IGMP 代理进程守护: 单次拉起超时(>%ds)，已跳过本轮，稍后重试" % _IGMP_PROXY_START_TIMEOUT,
                           category="IGMP")
        except Exception as e:
            try:
                logger.log("IGMP 代理进程守护异常: %s" % e, category="IGMP")
            except Exception:
                pass
        await _asyncio.sleep(_IGMP_PROXY_CHECK_INTERVAL)


async def _udpxy_auto_restart_watchdog():
    """[DISABLED 20260823] 旧日志判定守护：会误判 Buffer timed out 为失败导致黑屏，改用 _udpxy_proc_watchdog。
    读取 /var/log/udpxy.log 新增行，从文件末尾开始（不重读历史）。
    判定：出现客户端访问(Added client/GET /rtp/)，且随后出现失败特征(500/Service error/超时)→ 触发重启。
    """
    import asyncio as _asyncio
    pos = 0
    last_restart = 0.0
    try:
        pos = os.path.getsize(_UDPXY_LOG_PATH) if os.path.exists(_UDPXY_LOG_PATH) else 0
    except Exception:
        pos = 0
    while True:
        try:
            if os.path.exists(_UDPXY_LOG_PATH):
                size = os.path.getsize(_UDPXY_LOG_PATH)
                if size < pos:
                    pos = 0  # 文件被清空/轮转，重头读
                if size > pos:
                    with open(_UDPXY_LOG_PATH, "r", errors="replace") as f:
                        f.seek(pos)
                        new_data = f.read()
                        pos = f.tell()
                    if new_data:
                        # 只找失败特征即可（客户端访问失败即触发）；冷却期跳过
                        now = time.time()
                        if now - last_restart >= _UDPXY_RESTART_COOLDOWN:
                            hit, reason = _udpxy_scan_new_data(new_data)
                            if hit:
                                last_restart = now
                                await _udpxy_restart_once(f"客户端访问组播失败: {reason}")
        except Exception:
            pass
        await _asyncio.sleep(3)


@app.on_event("shutdown")
async def shutdown():
    scheduler.stop()
    await downloader.close_client()
