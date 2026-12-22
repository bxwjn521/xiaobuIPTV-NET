"""小布的网络设置 - 在线升级模块(手动弹窗 + 后台静默自动升级)

设计:
- 从 GitHub Releases 固定地址获取 latest.json + latest.json.sig
- Ed25519 验签 + 包 SHA256 校验
- 只更新当前已安装的项目, 不会重装已卸载的项目
- 下载/校验/解压由后端线程完成; 替换/重启/回滚由独立 update_runner.py 进程完成,
  避免服务重启时把升级进程自己杀掉
- 升级过程中数据目录(/app/data)与 UCI 配置完全不动
"""
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

from fastapi import APIRouter

router = APIRouter(prefix="/api/update", tags=["update"])

# ===================== 项目配置(项目2 同步修改常量) =====================
PROJECT_ID = "net"
PROJECT_NAME = "小布的网络设置"
APP_DIR = Path(__file__).resolve().parent.parent
VERSION_FILE = APP_DIR / "VERSION"
DEFAULT_VERSION = "2026.12.20"
SERVICE_SCRIPT = "/etc/init.d/xiaobu-net"
SERVICE_PORT_UCI = "xiaobunet.config.port"
DEFAULT_SERVICE_PORT = 1235

# 在线升级只允许替换这些受管路径(相对 /)
REPLACE_DIRS = [
    "usr/bin/xiaobu-net/app",
    "usr/bin/xiaobu-net/bin",
    "usr/bin/xiaobu-net/static/js",
    "usr/bin/xiaobu-net/static/tutorial",
    "usr/lib/lua/luci/model/cbi/xiaobunet",
    "usr/lib/lua/luci/view/xiaobunet",
]
REPLACE_FILES = [
    "usr/bin/xiaobu-net/VERSION",
    "usr/bin/xiaobu-net/nginx.conf",
    "usr/bin/xiaobu-net/requirements.txt",
    "usr/bin/xiaobu-net/uninstall.sh",
    "usr/bin/xiaobu-net/static/index.html",
    "usr/bin/xiaobu-net/static/file.html",
    "usr/bin/xiaobu-net/static/favicon.svg",
    "usr/bin/xiaobu-net/static/stun-tutorial.html",
    "usr/bin/xiaobu-net/static/stun-app-guide.html",
    "etc/init.d/xiaobu-net",
    "usr/lib/lua/luci/controller/xiaobunet.lua",
]
ASSET_DIRS = [
    "usr/bin/xiaobu-net/static/wg",
]
ASSET_VERSION_MARKERS = {
    "usr/bin/xiaobu-net/static/wg": ".xiaobu_assets_version",
}

# ===================== 发布/校验配置 =====================
REPO_SLUG = "bxwjn521/xiaobuIPTV-NET"
MANIFEST_URL = f"https://github.com/{REPO_SLUG}/releases/latest/download/latest.json"
SIGNATURE_URL = MANIFEST_URL + ".sig"
# Ed25519 公钥(私钥只保存在本地构建环境, 不入库)
UPDATE_PUBKEY_HEX = "9e26820705368d668f876c17ece9805cf8276ddbb84312e49c252e6fb0ea011b"
ALLOWED_HOSTS = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
}

# ===================== 运行路径 =====================
UPDATE_BASE_DIR = Path("/app/data/xiaobu-update") / PROJECT_ID
STATUS_FILE = UPDATE_BASE_DIR / "status.json"
LOG_FILE = UPDATE_BASE_DIR / "update.log"
SETTINGS_FILE = UPDATE_BASE_DIR / "settings.json"
TMP_BASE = Path("/tmp/xiaobu-update") / PROJECT_ID
BACKUP_DIR = UPDATE_BASE_DIR / "backup"

DEFAULT_SETTINGS = {
    "auto_upgrade": True,
    "interval_hours": 6,
    "first_delay_seconds": 120,
}

ACTIVE_STATES = (
    "checking", "downloading", "verifying", "extracting",
    "installing", "restarting", "healthcheck",
)
ALLOWED_TAR_PREFIXES = tuple(REPLACE_DIRS) + tuple(REPLACE_FILES) + tuple(ASSET_DIRS)
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_CORE_BYTES = 128 * 1024 * 1024
MAX_ASSETS_BYTES = 600 * 1024 * 1024

_status_lock = threading.Lock()
_run_lock = threading.Lock()
_run_thread = None
_last_auto_error = ""


# ==================================================================
# Ed25519 验证(纯标准库, 避免依赖 cryptography/openssl)
# ==================================================================
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_ED_BY = 4 * pow(5, _P - 2, _P) % _P
_ED_BX = _ed_xrecover(_ED_BY)
_ED_B = (_ED_BX % _P, _ED_BY % _P, 1, (_ED_BX * _ED_BY) % _P)


def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    dd = z1 * 2 * z2 % _P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _ed_mul(P, e):
    Q = (0, 1, 1, 0)
    while e:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


def _ed_enc(P):
    x, y, z, _t = P
    zi = pow(z, _P - 2, _P)
    x = x * zi % _P
    y = y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_dec(s):
    v = int.from_bytes(s, "little")
    y = v & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = v >> 255
    x = _ed_xrecover(y)
    if (x & 1) != sign:
        x = _P - x
    P = (x, y, 1, x * y % _P)
    if (-x * x + y * y - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return P


def verify_ed25519(sig, msg, pubkey):
    if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
        return False
    if not isinstance(pubkey, (bytes, bytearray)) or len(pubkey) != 32:
        return False
    try:
        A = _ed_dec(pubkey)
        R = _ed_dec(sig[:32])
        if A is None or R is None:
            return False
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(bytes(sig[:32]) + bytes(pubkey) + msg).digest(), "little") % _L
        return _ed_enc(_ed_mul(_ED_B, S)) == _ed_enc(_ed_add(R, _ed_mul(A, h)))
    except Exception:
        return False


# ==================================================================
# 基础工具
# ==================================================================
def _ensure_dirs():
    UPDATE_BASE_DIR.mkdir(parents=True, exist_ok=True)


def _now():
    return int(time.time())


def _read_json(path, default):
    try:
        p = Path(path)
        if p.exists() and p.stat().st_size:
            return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def _write_json_atomic(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(p))


def _log(msg):
    _ensure_dirs()
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        try:
            if LOG_FILE.stat().st_size > 2 * 1024 * 1024:
                lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                LOG_FILE.write_text("\n".join(lines[-1000:]) + "\n", encoding="utf-8")
        except Exception:
            pass
    except Exception:
        pass
    return line


def _tail_log(n=30):
    try:
        if not LOG_FILE.exists():
            return ""
        lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except Exception:
        return ""


def _run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return False, str(e)


def get_current_version():
    try:
        if VERSION_FILE.exists():
            v = VERSION_FILE.read_text(encoding="utf-8").strip()
            if v:
                return v
    except Exception:
        pass
    return DEFAULT_VERSION


def _get_service_port():
    ok, out = _run(["uci", "get", SERVICE_PORT_UCI], timeout=5)
    if ok and out.strip().isdigit():
        return int(out.strip())
    return DEFAULT_SERVICE_PORT


def _detect_arch():
    m = (platform.machine() or "").lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    raise RuntimeError(f"不支持的设备架构: {m}")


def _ver_key(v):
    nums = [int(x) for x in re.findall(r"\d+", str(v or ""))]
    return tuple(nums) if nums else (0,)


def _assets_version_rel(asset_rel):
    marker = ASSET_VERSION_MARKERS.get(asset_rel, ".xiaobu_assets_version")
    return f"{asset_rel.rstrip('/')}/{marker}"


def _get_local_assets_version(asset_rel):
    try:
        p = Path("/") / _assets_version_rel(asset_rel)
        if p.exists():
            return p.read_text(encoding="utf-8").strip()
    except Exception:
        pass
    return ""


def _read_status_raw():
    return _read_json(STATUS_FILE, {})


def _status_active(st=None):
    st = st if st is not None else _read_status_raw()
    state = str(st.get("state") or "")
    if state not in ACTIVE_STATES:
        return False
    updated = int(st.get("updated_at") or 0)
    # 进程异常退出留下的陈旧状态: 超过 20 分钟视为失效
    if updated and (_now() - updated) > 20 * 60:
        return False
    return True


def _patch_status(**patch):
    _ensure_dirs()
    with _status_lock:
        cur = _read_status_raw()
        cur.update(patch)
        cur["current_version"] = get_current_version()
        cur["updated_at"] = _now()
        _write_json_atomic(STATUS_FILE, cur)
        return cur


def _cleanup_tmp():
    shutil.rmtree(TMP_BASE, ignore_errors=True)


# ==================================================================
# 读取/校验发布清单
# ==================================================================
def _fetch_url(url, max_bytes=MAX_MANIFEST_BYTES, timeout=20):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or (u.hostname or "").lower() not in ALLOWED_HOSTS:
        raise RuntimeError(f"不允许的更新地址: {u.scheme}://{u.hostname}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"xiaobu-updater/{get_current_version()}",
            "Accept": "application/octet-stream, application/json, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        final = urllib.parse.urlparse(resp.geturl())
        if (final.hostname or "").lower() not in ALLOWED_HOSTS:
            raise RuntimeError(f"更新地址重定向到不允许的主机: {final.hostname}")
        chunks = []
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError("更新清单/签名文件过大")
            chunks.append(chunk)
        return b"".join(chunks)


def fetch_manifest():
    last_err = None
    for attempt in range(2):
        try:
            raw = _fetch_url(MANIFEST_URL, MAX_MANIFEST_BYTES, timeout=25)
            sig_raw = _fetch_url(SIGNATURE_URL, 256, timeout=25)
            break
        except Exception as e:
            last_err = e
            if attempt == 0:
                time.sleep(1)
    else:
        raise last_err
    try:
        sig = bytes.fromhex(sig_raw.decode("ascii").strip())
    except Exception:
        sig = sig_raw
    pub = bytes.fromhex(UPDATE_PUBKEY_HEX)
    if not verify_ed25519(sig, raw, pub):
        raise RuntimeError("更新清单签名校验失败")
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as e:
        raise RuntimeError(f"更新清单格式错误: {e}")
    if not isinstance(data, dict):
        raise RuntimeError("更新清单格式错误")
    return data


def _project_from_manifest(manifest):
    projects = manifest.get("projects") or {}
    proj = projects.get(PROJECT_ID)
    if not isinstance(proj, dict):
        raise RuntimeError("更新清单中没有当前项目的发布信息")
    return proj


def _assets_meta(proj):
    assets = proj.get("assets")
    if not isinstance(assets, dict) or not assets.get("url"):
        return None
    version = str(assets.get("version") or proj.get("version") or "")
    if not version:
        return None
    for rel in ASSET_DIRS:
        local_v = _get_local_assets_version(rel)
        if local_v != version:
            return {
                "version": version,
                "url": str(assets.get("url") or ""),
                "sha256": str(assets.get("sha256") or "").lower(),
                "size": int(assets.get("size") or 0),
            }
    return None


def check_update():
    """请求并验证 latest.json, 返回当前项目更新信息(不抛异常, 返回 dict)。"""
    cur = get_current_version()
    result = {
        "success": False,
        "current_version": cur,
        "latest_version": cur,
        "has_update": False,
        "full_required": False,
        "blocked": False,
        "message": "",
        "changelog": "",
        "published_at": "",
        "size": 0,
        "assets_size": 0,
        "core": None,
        "assets": None,
    }
    try:
        manifest = fetch_manifest()
        proj = _project_from_manifest(manifest)
    except Exception as e:
        result["message"] = f"检查更新失败: {e}"
        return result
    latest = str(proj.get("version") or "")
    result["latest_version"] = latest or cur
    result["changelog"] = str(proj.get("changelog") or manifest.get("changelog") or "")
    result["published_at"] = str(proj.get("published_at") or manifest.get("published_at") or "")
    result["success"] = True
    if not latest:
        result["message"] = "更新清单未提供版本号"
        return result
    has_update = _ver_key(latest) > _ver_key(cur)
    result["has_update"] = has_update
    if not has_update:
        result["message"] = "当前已是最新版本"
        return result

    # 已卸载的项目绝不更新/重装: 本模块运行在当前项目服务中, 同时再校验关键路径
    if not APP_DIR.exists() or not Path(SERVICE_SCRIPT).exists():
        result["blocked"] = True
        result["message"] = "当前项目未安装，跳过升级"
        return result

    if proj.get("full_required"):
        result["full_required"] = True
        result["blocked"] = True
        result["message"] = "新版本需要完整安装包，请从 GitHub Releases 下载单文件安装包更新"
        return result
    min_v = str(proj.get("min_version") or "")
    if min_v and _ver_key(cur) < _ver_key(min_v):
        result["full_required"] = True
        result["blocked"] = True
        result["message"] = f"当前版本过低（最低 {min_v}），需要完整安装包升级"
        return result
    try:
        arch = _detect_arch()
    except Exception as e:
        result["blocked"] = True
        result["message"] = str(e)
        return result
    core_map = proj.get("core") or {}
    core = core_map.get(arch)
    if not isinstance(core, dict) or not core.get("url"):
        result["blocked"] = True
        result["message"] = f"更新清单中没有 {arch} 架构的更新包"
        return result
    result["core"] = {
        "url": str(core.get("url") or ""),
        "sha256": str(core.get("sha256") or "").lower(),
        "size": int(core.get("size") or 0),
        "arch": arch,
    }
    result["size"] = int(core.get("size") or 0)
    assets = _assets_meta(proj)
    if assets:
        result["assets"] = assets
        result["assets_size"] = int(assets.get("size") or 0)
    return result


# ==================================================================
# 下载 / 解压
# ==================================================================
def _download_file(url, sha256_expected, size_expected, dest, progress_cb):
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        if dest.exists():
            dest.unlink()
    except Exception:
        pass
    u = urllib.parse.urlparse(url)
    if u.scheme != "https" or (u.hostname or "").lower() not in ALLOWED_HOSTS:
        raise RuntimeError("不允许的更新包地址")
    req = urllib.request.Request(url, headers={"User-Agent": f"xiaobu-updater/{get_current_version()}"})
    h = hashlib.sha256()
    got = 0
    cap = max(size_expected * 2, 1024 * 1024) if size_expected > 0 else MAX_ASSETS_BYTES * 2
    with urllib.request.urlopen(req, timeout=30) as resp:
        final = urllib.parse.urlparse(resp.geturl())
        if (final.hostname or "").lower() not in ALLOWED_HOSTS:
            raise RuntimeError("更新包地址重定向到不允许的主机")
        with open(dest, "wb") as f:
            while True:
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                got += len(chunk)
                if got > cap:
                    raise RuntimeError("更新包大小超过预期上限")
                h.update(chunk)
                f.write(chunk)
                if progress_cb and size_expected > 0:
                    progress_cb(min(99, int(got * 100 / size_expected)))
    if size_expected > 0 and got != size_expected:
        try:
            dest.unlink()
        except Exception:
            pass
        raise RuntimeError(f"更新包大小不一致: 实际 {got} / 期望 {size_expected}")
    actual_sha = h.hexdigest()
    if sha256_expected and actual_sha != sha256_expected:
        try:
            dest.unlink()
        except Exception:
            pass
        raise RuntimeError("更新包 SHA256 校验失败")
    return dest


def _safe_rel(name):
    name = str(name or "").replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise RuntimeError(f"更新包包含非法路径: {name}")
    rel = "/".join(parts)
    if not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in ALLOWED_TAR_PREFIXES):
        raise RuntimeError(f"更新包包含未允许的路径: {rel}")
    return rel


def _safe_extract(tar_path, stage_dir, max_bytes=MAX_ASSETS_BYTES * 2):
    import tarfile

    stage_dir = Path(stage_dir)
    shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    total = 0
    try:
        with tarfile.open(tar_path, "r:gz") as tf:
            for m in tf:
                rel = _safe_rel(m.name)
                if m.isdir():
                    d = stage_dir / rel
                    d.mkdir(parents=True, exist_ok=True)
                    try:
                        os.chmod(d, m.mode & 0o777)
                    except Exception:
                        pass
                    continue
                if not m.isfile():
                    raise RuntimeError(f"更新包包含不支持的条目类型: {rel}")
                if m.size > max_bytes or total + m.size > max_bytes:
                    raise RuntimeError("更新包解压后体积过大")
                total += m.size
                dst = stage_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                fsrc = tf.extractfile(m)
                if fsrc is None:
                    raise RuntimeError(f"无法读取更新包文件: {rel}")
                with open(dst, "wb") as fout:
                    shutil.copyfileobj(fsrc, fout, length=64 * 1024)
                try:
                    os.chmod(dst, m.mode & 0o777)
                except Exception:
                    pass
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise
    return stage_dir


def _download_and_prepare(info, mode):
    _ensure_dirs()
    _cleanup_tmp()
    TMP_BASE.mkdir(parents=True, exist_ok=True)
    cur = get_current_version()
    target = str(info.get("latest_version") or "")
    core = info.get("core") or {}
    assets = info.get("assets")
    total_size = int(core.get("size") or 0) + int((assets or {}).get("size") or 0)
    # /tmp 空间检查: 下载包 + 解压后大致需要 2 倍左右空间
    try:
        free = shutil.disk_usage(str(TMP_BASE)).free
        need = max(total_size * 2 + 32 * 1024 * 1024, 64 * 1024 * 1024)
        if free < need:
            raise RuntimeError(f"/tmp 可用空间不足（可用 {free // 1024 // 1024}MB，需要约 {need // 1024 // 1024}MB）")
    except OSError:
        pass

    _patch_status(state="downloading", message="正在下载更新包...", progress=0,
                  mode=mode, from_version=cur, target_version=target, to_version=target,
                  error="", rollback=None, started_at=_now(), finished_at=0)
    _log(f"[{mode}] 开始升级 {cur} -> {target}")
    downloaded = 0

    def _prog(done_pkg_bytes):
        nonlocal downloaded
        if total_size <= 0:
            return
        pct = int((downloaded + done_pkg_bytes) * 100 / total_size)
        pct = max(0, min(99, pct))
        _patch_status(state="downloading", progress=pct,
                      message=f"正在下载更新包... {pct}%")

    core_tar = TMP_BASE / "core.tar.gz"
    downloaded = 0
    _download_file(core["url"], core.get("sha256", ""), int(core.get("size") or 0), core_tar,
                   lambda p: _prog(int(core.get("size") or 0) * p / 100))
    downloaded += int(core.get("size") or 0)

    assets_tar = None
    if assets:
        _patch_status(state="downloading", message="正在下载大文件资源包...", progress=downloaded * 100 // max(total_size, 1))
        assets_tar = TMP_BASE / "assets.tar.gz"
        _download_file(assets["url"], assets.get("sha256", ""), int(assets.get("size") or 0), assets_tar,
                       lambda p: _prog(int(assets.get("size") or 0) * p / 100))
        downloaded += int(assets.get("size") or 0)

    _patch_status(state="verifying", message="SHA256 校验通过，正在解压...", progress=100)
    stage_core = _safe_extract(core_tar, TMP_BASE / "stage_core")
    stage_assets = None
    if assets_tar:
        stage_assets = _safe_extract(assets_tar, TMP_BASE / "stage_assets")

    # 校验核心包必须包含版本文件与实际版本一致
    vf = stage_core / VERSION_FILE.as_posix().lstrip("/")
    if not vf.exists():
        raise RuntimeError("更新包缺少 VERSION 文件")
    pkg_ver = vf.read_text(encoding="utf-8").strip()
    if pkg_ver != target:
        raise RuntimeError(f"更新包版本不一致: 包内 {pkg_ver} / 清单 {target}")

    runner_src = Path(__file__).resolve().parent / "update_runner.py"
    if not runner_src.exists():
        raise RuntimeError("缺少 update_runner.py")
    runner_tmp = TMP_BASE / "runner.py"
    shutil.copy2(runner_src, runner_tmp)
    os.chmod(runner_tmp, 0o755)

    job = {
        "project": PROJECT_ID,
        "project_name": PROJECT_NAME,
        "mode": mode,
        "from_version": cur,
        "to_version": target,
        "app_dir": str(APP_DIR),
        "version_path": str(VERSION_FILE),
        "service_script": SERVICE_SCRIPT,
        "health_port": _get_service_port(),
        "replace_dirs": list(REPLACE_DIRS),
        "replace_files": list(REPLACE_FILES),
        "asset_dirs": list(ASSET_DIRS),
        "stage_core": str(stage_core),
        "stage_assets": str(stage_assets) if stage_assets else "",
        "assets_version": str(assets.get("version") or "") if assets else "",
        "backup_dir": str(BACKUP_DIR),
        "status_file": str(STATUS_FILE),
        "log_file": str(LOG_FILE),
        "tmp_base": str(TMP_BASE),
        "download_files": [str(core_tar)] + ([str(assets_tar)] if assets_tar else []),
    }
    job_path = TMP_BASE / "job.json"
    _write_json_atomic(job_path, job)

    _patch_status(state="installing", message="开始安装更新...", progress=100)
    err = ""
    logf = None
    try:
        logf = open(LOG_FILE, "ab")
        proc = subprocess.Popen(
            [sys.executable, str(runner_tmp), str(job_path)],
            stdin=subprocess.DEVNULL,
            stdout=logf,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            cwd="/",
        )
    except Exception as e:
        err = f"启动升级进程失败: {e}"
    finally:
        try:
            if logf:
                logf.close()
        except Exception:
            pass
    if err:
        raise RuntimeError(err)


def _run_update_worker(info, mode):
    global _run_thread
    try:
        _download_and_prepare(info, mode)
    except Exception as e:
        _log(f"[{mode}] 升级失败: {e}")
        _patch_status(state="failed", message="升级失败", error=str(e), rollback=False, finished_at=_now())
        _cleanup_tmp()
    finally:
        with _run_lock:
            _run_thread = None


def start_update(mode="manual"):
    global _run_thread
    st = _read_status_raw()
    if _status_active(st):
        return False, "已有升级任务正在进行中"
    with _run_lock:
        if _run_thread is not None and _run_thread.is_alive():
            return False, "已有升级任务正在进行中"
    info = check_update()
    if not info.get("success"):
        return False, info.get("message") or "检查更新失败"
    if not info.get("has_update"):
        return False, "当前已是最新版本"
    if info.get("blocked"):
        return False, info.get("message") or "无法在线升级"
    cur = get_current_version()
    latest = str(info.get("latest_version") or "")
    _patch_status(state="checking", message="正在准备升级...", progress=0, mode=mode,
                  from_version=cur, target_version=latest, to_version=latest,
                  error="", rollback=None, started_at=_now(), finished_at=0)
    t = threading.Thread(target=_run_update_worker, args=(info, mode),
                         daemon=True, name=f"xiaobu-update-{PROJECT_ID}")
    with _run_lock:
        _run_thread = t
    t.start()
    return True, "升级任务已开始"


# ==================================================================
# 后台静默自动升级
# ==================================================================
def _load_settings():
    s = dict(DEFAULT_SETTINGS)
    data = _read_json(SETTINGS_FILE, {})
    if isinstance(data, dict):
        if "auto_upgrade" in data:
            s["auto_upgrade"] = bool(data.get("auto_upgrade"))
        try:
            s["interval_hours"] = max(1, min(24 * 7, int(data.get("interval_hours") or s["interval_hours"])))
        except Exception:
            pass
        try:
            s["first_delay_seconds"] = max(5, min(3600, int(data.get("first_delay_seconds") or s["first_delay_seconds"])))
        except Exception:
            pass
    # 环境变量便于调试
    if os.environ.get("XIAOBU_AUTO_UPDATE") in ("0", "false", "False"):
        s["auto_upgrade"] = False
    if os.environ.get("XIAOBU_UPDATE_FIRST_DELAY", "").isdigit():
        s["first_delay_seconds"] = max(1, int(os.environ["XIAOBU_UPDATE_FIRST_DELAY"]))
    if os.environ.get("XIAOBU_UPDATE_INTERVAL_HOURS", "").isdigit():
        s["interval_hours"] = max(1, int(os.environ["XIAOBU_UPDATE_INTERVAL_HOURS"]))
    return s


def _auto_loop():
    global _last_auto_error
    settings = _load_settings()
    if not settings.get("auto_upgrade", True):
        _log("静默自动升级已在设置中关闭")
        return
    time.sleep(settings.get("first_delay_seconds", 120))
    while True:
        failed = False
        try:
            st = _read_status_raw()
            if not _status_active(st):
                info = check_update()
                if not info.get("success"):
                    failed = True
                    msg = info.get("message") or "检查更新失败"
                    if msg != _last_auto_error:
                        _last_auto_error = msg
                        _log(f"自动检查更新失败: {msg}")
                else:
                    _last_auto_error = ""
                    if info.get("has_update") and not info.get("blocked"):
                        _log(f"自动检查发现新版本 {info.get('current_version')} -> {info.get('latest_version')}，开始静默升级")
                        ok, msg = start_update(mode="auto")
                        if not ok:
                            failed = True
                            _log(f"自动升级未启动: {msg}")
                    elif info.get("has_update") and info.get("blocked"):
                        _log(f"自动检查发现新版本但需要手动处理: {info.get('message')}")
        except Exception as e:
            failed = True
            _log(f"自动升级循环异常: {e}")
        settings = _load_settings()
        hours = max(1, int(settings.get("interval_hours", 6)))
        wait_seconds = max(3600, hours * 3600)
        if failed:
            # 网络/服务临时异常时 30 分钟后重试, 避免一失败就等 6 小时
            wait_seconds = min(wait_seconds, 1800)
        time.sleep(wait_seconds)


def start_auto_loop():
    """启动后台静默自动升级线程(每个项目进程只启动一份)。"""
    try:
        import fcntl
        lock_file = f"/tmp/xiaobu-update-auto-{PROJECT_ID}.lock"
        fd = open(lock_file, "w")
        try:
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fd.close()
            return
        globals()["_auto_lock_fd"] = fd
    except Exception:
        pass
    t = threading.Thread(target=_auto_loop, daemon=True, name=f"xiaobu-auto-update-{PROJECT_ID}")
    t.start()


# ==================================================================
# API
# ==================================================================
@router.get("/status")
def api_update_status():
    st = _read_status_raw()
    settings = _load_settings()
    return {
        "success": True,
        "data": {
            "project": PROJECT_ID,
            "project_name": PROJECT_NAME,
            "current_version": get_current_version(),
            "state": st.get("state") or "idle",
            "message": st.get("message") or "",
            "progress": int(st.get("progress") or 0),
            "mode": st.get("mode") or "",
            "from_version": st.get("from_version") or "",
            "to_version": st.get("to_version") or "",
            "error": st.get("error") or "",
            "rollback": st.get("rollback"),
            "started_at": st.get("started_at") or 0,
            "finished_at": st.get("finished_at") or 0,
            "updated_at": st.get("updated_at") or 0,
            "active": _status_active(st),
            "auto_upgrade": bool(settings.get("auto_upgrade", True)),
            "interval_hours": int(settings.get("interval_hours", 6)),
            "log_tail": _tail_log(20),
        },
    }


@router.get("/check")
def api_update_check():
    info = check_update()
    st = _read_status_raw()
    info["active"] = _status_active(st)
    info["state"] = st.get("state") or "idle"
    info["status_message"] = st.get("message") or ""
    info["status_error"] = st.get("error") or ""
    info["status_mode"] = st.get("mode") or ""
    info["status_progress"] = int(st.get("progress") or 0)
    info["status_finished_at"] = st.get("finished_at") or 0
    return {"success": bool(info.get("success")), "data": info,
            "message": info.get("message") or ""}


@router.post("/start")
def api_update_start():
    ok, msg = start_update(mode="manual")
    return {"success": ok, "message": msg}
