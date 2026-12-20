"""小布的网络设置 - 主入口
OpenWrt/iStoreOS 网络配置管理器后端
复用项目1架构:FastAPI + 前端 + 独立服务
认证:本地账密(默认 666/666), 与项目1 同一套 auth.json/签名 token
"""
import os
import sys
import argparse
from pathlib import Path

# 确保可 import 本包
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse, JSONResponse

from . import config as config_mod
from .logger import get_logger

log = get_logger("main")

app = FastAPI(
    title="小布的网络设置",
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)


# ==================================================================
# 端口隔离已迁移到 nginx 层: 下载专用端口(download_port)只放行 /dl 分享页
# 由 init.d 生成的 nginx 配置对 download_port 做 location 级别的 403 拦截,
# 后端统一只监听一个回环端口,不再按 request.url.port 区分。
# ==================================================================

# ==================================================================
# 静态文件
# ==================================================================

# ==================================================================
# 静态文件
# ==================================================================
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    """入口页"""
    idx = STATIC_DIR / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    return RedirectResponse("/static/index.html")


# ==================================================================
# 注册各功能路由(每个功能独立文件,互不影响迭代)
# 在模块加载时立即注册,保证无论用什么方式启动都能拿到全部路由
# ==================================================================
def register_routers():
    from .lan_modem import router as lan_modem_router
    from .dhcp_bind import router as dhcp_router
    from .gateway import router as gateway_router
    from .dhcp_service import router as dhcp_service_router
    from .virt_mac import router as virtmac_router
    from .ddns import router as ddns_router
    from .port_forward import router as portfwd_router
    from .ipv6_mode import router as ipv6_mode_router
    from .share import router as share_router
    from .share import dl_router as share_dl_router
    from .openclash import router as openclash_router
    from .firewall_auto import router as fw_router
    from .system import router as sys_router
    from .smb_ctrl import router as smbctrl_router
    from .ui_access import router as ui_access_router
    from .cert import router as cert_router
    from .reverse_proxy import router as rp_router
    from .backup import router as backup_router
    from .stun import router as stun_router
    from .wireguard import router as wg_router
    from .updater import router as update_router

    app.include_router(lan_modem_router, prefix="/api/dhcp")
    app.include_router(dhcp_router, prefix="/api/dhcp")
    app.include_router(gateway_router, prefix="/api/dhcp")
    app.include_router(dhcp_service_router, prefix="/api/dhcp")
    app.include_router(virtmac_router, prefix="/api/virtmac")
    app.include_router(ddns_router, prefix="/api/ddns")
    app.include_router(portfwd_router, prefix="/api/portfwd")
    app.include_router(ipv6_mode_router, prefix="/api/ipv6")
    app.include_router(share_router, prefix="/api/share")
    app.include_router(openclash_router, prefix="/api/openclash")
    app.include_router(fw_router, prefix="/api/fw")
    app.include_router(sys_router, prefix="/api/sys")
    app.include_router(smbctrl_router, prefix="/api/smbctrl")
    app.include_router(ui_access_router, prefix="/api/multiipv6")
    app.include_router(cert_router, prefix="/api/cert")
    app.include_router(rp_router, prefix="/api/rp")
    app.include_router(backup_router, prefix="/api/backup")
    app.include_router(stun_router, prefix="/api/stun")
    app.include_router(wg_router, prefix="/api/wg")
    app.include_router(update_router)
    # 认证:登录/登出/改账密(与项目1 同一套)
    from .auth import router as auth_router
    app.include_router(auth_router)
    # 公开下载/分享页:不带前缀,直接挂根路径(/dl/{token})
    app.include_router(share_dl_router)
    log.info("已注册全部功能路由")


# 模块加载即注册路由
register_routers()


# ==================================================================
# 鉴权中间件(与项目1 同一套)
# - 页面/静态资源/分享下载(/dl) 放行
# - 登录相关接口放行
# - /api/virtmac/list 只读放行(LuCI 80 端口跨源读取条目列表)
# - 其余 API 必须登录(cookie auth_token)
# ==================================================================
from starlette.middleware.base import BaseHTTPMiddleware
from .auth import is_authenticated

_AUTH_WHITELIST = ("/api/auth/login", "/api/auth/check", "/api/auth/username")
_AUTH_PUBLIC_GET = ("/api/virtmac/list",)


class _AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        path = request.url.path
        # 内部回环请求放行: init.d 的 apply_reverse_proxy_async 会 curl
        # POST http://127.0.0.1:<backend>/api/rp/apply, 不能被登录拦截。
        # 注意: nginx 转发的外部请求 client 也是 127.0.0.1, 必须用 X-Real-IP 区分:
        #   - 直接访问后端(无 X-Real-IP, client=127.0.0.1) → 内部
        #   - 经过 nginx 的外部请求(X-Real-IP=真实客户端 IP) → 不是内部
        # nginx 的 proxy_set_header X-Real-IP $remote_addr 会覆盖外部伪造值。
        real_ip = (request.headers.get("X-Real-IP") or "").strip()
        client = request.client.host if request.client else ""
        if (not real_ip and client in ("127.0.0.1", "::1")) or (real_ip in ("127.0.0.1", "::1")):
            return await call_next(request)
        if not path.startswith("/api/"):
            return await call_next(request)
        if path in _AUTH_WHITELIST:
            return await call_next(request)
        if request.method == "GET" and path in _AUTH_PUBLIC_GET:
            return await call_next(request)
        if is_authenticated(request):
            return await call_next(request)
        return JSONResponse({"error": "未登录"}, status_code=401)


app.add_middleware(_AuthMiddleware)


@app.on_event("startup")
async def startup():
    config_mod.load()
    log.info(f"小布的网络设置启动,端口 {config_mod.get('port', 1235)}")

    # 新装首次启动: 强制 DHCP 地址池默认 100-254(仅首次, 之后双向自由同步)
    from . import dhcp_service
    dhcp_service.init_default_dhcp_pool_if_new()

    # 启动时同步防火墙放行规则(重启后自动重建, 避免端口映射/下载/DDNS端口火墙规则丢失)
    # 与项目1(init.d 调 firewall_mgr.sync_firewall)对齐; 端口转发 nginx 重放见 tasks.start_all
    try:
        from .firewall_auto import sync_firewall as _fw_sync
        _fw_sync()
    except Exception as e:
        log.error(f"启动同步防火墙失败: {e}")

    # 启动各功能后台任务(如 DDNS 定时检测、共享目录刷新)
    from . import tasks
    tasks.start_all()

    # 后台静默自动升级(手动弹窗仍可随时检查/更新)
    try:
        from .updater import start_auto_loop as _start_auto_update
        _start_auto_update()
    except Exception as e:
        log.error(f"启动静默自动升级线程失败: {e}")


def main():
    parser = argparse.ArgumentParser(description="小布的网络设置")
    parser.add_argument("--port", type=int, default=None, help="监听端口(默认取配置,LuCI可改)")
    parser.add_argument("--host", default=None)
    args, _ = parser.parse_known_args()
    port = args.port or config_mod.get("port", 1235)

    import uvicorn
    # 双栈监听;用模块路径加载以便自动发现
    uvicorn.run(
        "xiaobu_net.app.main:app",
        host=args.host or "0.0.0.0",
        port=port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
