"""认证模块 - 独立于主应用

token 采用无状态签名方式(跨进程/双 uvicorn worker 可共同验证):
- token = base64url(user, exp_epoch).HMAC签名
- 校验只验签+过期, 不依赖单进程内存 _active_tokens
- 密钥存 auth.json(sign_secret), 双进程读同一文件 → 都可验证同一 token
  解决双进程各持独立 _active_tokens 导致登录落一个进程、查询落另一个进程就"未登录"的问题
"""
import base64
import datetime
import hashlib
import hmac
import secrets
import json
import os
import time
from pathlib import Path

from fastapi import APIRouter, Request, HTTPException, Body
from fastapi.responses import JSONResponse

from .logger import logger
from . import config

log = logger

router = APIRouter(prefix="/api/auth", tags=["auth"])

# 默认凭据
DEFAULT_USERNAME = os.environ.get("AUTH_USERNAME", "666")
DEFAULT_PASSWORD = os.environ.get("AUTH_PASSWORD", "666")

# 兼容旧字段: 仍保留(登出黑名单用, 无状态 token 无法跨进程作废)
_active_tokens: dict = {}


class AuthConfigError(Exception):
    """认证配置文件存在但损坏/字段缺失（拒绝静默回退默认口令）。"""
_TOKEN_MAX_AGE = 86400 * 7  # 7 天


def _get_auth_file() -> Path:
    return config.CONFIG_DIR / "auth.json"


def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def _verify_password(password: str, password_hash: str) -> bool:
    return _hash_password(password) == password_hash


def _generate_token() -> str:
    """生成无状态签名 token: token = b64(user)\x00b64(exp).hex(hmac)
    跨进程可验证(密钥存 auth.json), 不依赖单进程内存。"""
    auth = _load_auth()
    secret = auth.get("sign_secret") or _ensure_sign_secret(auth)
    payload = {
        "u": auth.get("username", DEFAULT_USERNAME),
        "e": int(time.time()) + _TOKEN_MAX_AGE,
        "v": int(auth.get("token_version", 0) or 0),
    }
    raw = json.dumps(payload, separators=(",", ":"))
    b64 = base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")
    sig = hmac.new(secret.encode(), b64.encode(), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _ensure_sign_secret(auth: dict) -> str:
    """确保 auth.json 里有稳定的 sign_secret(跨进程共用); 没有则生成写入"""
    secret = auth.get("sign_secret")
    if not secret:
        secret = secrets.token_hex(32)
        auth["sign_secret"] = secret
        _save_auth(auth)
    return secret


def _parse_token(token: str):
    """验签解析 token; 无效/过期/签名不符返回 None"""
    if not token:
        return None
    try:
        b64, sig = token.rsplit(".", 1)
        auth_data = _load_auth()
        secret = auth_data.get("sign_secret")
        if not secret:
            return None
        expected = hmac.new(secret.encode(), b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).decode()
        data = json.loads(raw)
        if int(data.get("e", 0)) < int(time.time()):
            return None
        # token 版本参与校验：改密码后旧 token 自动失效
        cur_ver = int(auth_data.get("token_version", 0) or 0)
        if int(data.get("v", 0) or 0) != cur_ver:
            return None
        return data
    except Exception:
        return None


def _save_auth(data: dict) -> bool:
    """写入 auth.json，忽略权限错误"""
    path = _get_auth_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except OSError as e:
        log.warning(f"保存认证配置失败: {e}")
        return False


def _load_auth() -> dict:
    """加载认证配置：文件不存在/为空用默认值；文件存在但损坏或字段缺失则抛 AuthConfigError，
    拒绝静默回退默认口令（避免损坏后变回默认账号密码）。"""
    path = _get_auth_file()
    if path.exists() and path.stat().st_size > 0:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            log.error(f"认证配置文件损坏，拒绝使用默认口令: {e}")
            raise AuthConfigError(f"认证配置文件损坏: {path}") from e
        if not data.get("username") or not data.get("password_hash"):
            log.error("认证配置文件缺少 username/password_hash，拒绝使用默认口令")
            raise AuthConfigError(f"认证配置文件缺少必要字段: {path}")
        return data
    # 文件不存在或为空 → 首次安装默认值
    return {"username": DEFAULT_USERNAME, "password_hash": _hash_password(DEFAULT_PASSWORD)}


def _ensure_auth_file():
    """确保 auth.json 存在，不存在则创建（启动时调用一次）"""
    path = _get_auth_file()
    if not path.exists() or path.stat().st_size == 0:
        creds = {"username": DEFAULT_USERNAME, "password_hash": _hash_password(DEFAULT_PASSWORD)}
        _save_auth(creds)


# 启动时确保 auth.json 存在
_ensure_auth_file()


# ─── 认证依赖 ──────────────────────────────────────────────────

async def require_auth(request: Request):
    """依赖注入：验证请求是否已登录（签名 token）"""
    token = request.cookies.get("auth_token") or request.headers.get("X-Auth-Token", "")
    if not token or not _parse_token(token):
        raise HTTPException(401, "未登录")
    return token


def is_authenticated(request: Request) -> bool:
    """纯函数：校验当前请求是否已登录（签名 token, 跨进程可验, 供中间件使用）"""
    token = request.cookies.get("auth_token") or request.headers.get("X-Auth-Token", "")
    return bool(token and _parse_token(token))


# ─── 路由 ──────────────────────────────────────────────────────

@router.post("/login")
async def login(data: dict = Body(...)):
    """登录"""
    username = data.get("username", "").strip()
    password = data.get("password", "")

    try:
        auth = _load_auth()
    except AuthConfigError as e:
        raise HTTPException(500, f"认证配置损坏，请修复 /app/data/config/auth.json: {e}")

    if username != auth.get("username", ""):
        raise HTTPException(401, "用户名或密码错误")
    if not _verify_password(password, auth.get("password_hash", "")):
        raise HTTPException(401, "用户名或密码错误")

    # 生成签名 Token(无状态, 跨进程可验)
    token = _generate_token()

    # 兼容旧字段：仍记录活跃(本进程), 供非关键路径参考
    _active_tokens[token] = {
        "username": username,
        "created_at": datetime.datetime.now().isoformat(),
    }

    resp = JSONResponse({"success": True, "token": token, "message": "登录成功"})
    resp.set_cookie(
        key="auth_token",
        value=token,
        httponly=True,
        max_age=86400 * 7,  # 7 天
        path="/",
        samesite="lax",
    )
    return resp


@router.post("/logout")
async def logout(request: Request):
    """登出"""
    token = request.cookies.get("auth_token") or request.headers.get("X-Auth-Token", "")
    _active_tokens.pop(token, None)
    resp = JSONResponse({"success": True, "message": "已登出"})
    resp.delete_cookie("auth_token", path="/")
    return resp


@router.get("/check")
async def check_auth(request: Request):
    """检查登录状态"""
    token = request.cookies.get("auth_token") or request.headers.get("X-Auth-Token", "")
    payload = _parse_token(token) if token else None
    if payload:
        return {"logged_in": True, "username": payload.get("u")}
    return {"logged_in": False}


@router.post("/change-username")
async def change_username(request: Request, data: dict = Body(...)):
    """修改用户名（仅需登录状态）"""
    await require_auth(request)

    new_username = data.get("new_username", "").strip()
    if not new_username:
        raise HTTPException(400, "用户名不能为空")
    if len(new_username) > 20:
        raise HTTPException(400, "用户名最多20个字符")

    try:
        auth = _load_auth()
    except AuthConfigError as e:
        raise HTTPException(500, f"认证配置损坏，请修复 /app/data/config/auth.json: {e}")
    auth["username"] = new_username
    if not _save_auth(auth):
        raise HTTPException(500, "保存失败，请检查磁盘/权限")
    return {"success": True, "message": "用户名已修改"}


@router.post("/change-password")
async def change_password(request: Request, data: dict = Body(...)):
    """修改密码"""
    await require_auth(request)

    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    if len(new_password) < 4:
        raise HTTPException(400, "新密码至少4位")

    try:
        auth = _load_auth()
    except AuthConfigError as e:
        raise HTTPException(500, f"认证配置损坏，请修复 /app/data/config/auth.json: {e}")
    if not _verify_password(old_password, auth.get("password_hash", "")):
        raise HTTPException(403, "旧密码错误")

    auth["password_hash"] = _hash_password(new_password)
    # 改密码后递增 token 版本，使所有旧 token 立即失效
    auth["token_version"] = int(auth.get("token_version", 0) or 0) + 1
    if not _save_auth(auth):
        raise HTTPException(500, "保存失败，请检查磁盘/权限")
    return {"success": True, "message": "密码已修改"}


@router.get("/username")
async def get_username(request: Request):
    """获取当前用户名"""
    token = request.cookies.get("auth_token") or request.headers.get("X-Auth-Token", "")
    payload = _parse_token(token) if token else None
    if payload:
        return {"username": payload.get("u")}
    return {"username": None}
