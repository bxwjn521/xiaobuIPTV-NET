"""小布的网络设置 - 配置管理
配置存于 LuCI uci (/etc/config/xiaobunet),端口等可任意更改。
同时支持 JSON 兜底配置。
"""
import os
import subprocess
import json
import threading
import re
from pathlib import Path

from .logger import get_logger

log = get_logger("config")

# ==================================================================
# 配置源
# ==================================================================
CONFIG_BASE = "/etc/config"
UCI_FILE = f"{CONFIG_BASE}/xiaobunet"
# 兜底 JSON(若 uci 不存在)
DATA_DIR = Path("/app/data/xiaobu-net")
JSON_FILE = DATA_DIR / "config.json"

# ==================================================================
# 默认配置
# ==================================================================
DEFAULTS = {
    "port": 1235,          # 服务监听端口(LuCI 可改)
    "download_port": 8090, # 共享目录公网下载服务端口
    "share_root": "/mnt/share",  # 共享目录根
    "ddns_interval": 180,  # DDNS 轮询间隔(秒),默认3分钟
    "lan_iface": "lan",    # 默认 LAN 接口
}

_lock = threading.Lock()
_cfg = dict(DEFAULTS)


def _run_uci(args, timeout=5):
    try:
        r = subprocess.run(["uci", *args], capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip()
    except Exception as e:
        log.debug(f"uci 失败 {args}: {e}")
        return False, ""


def load():
    """从 uci 加载配置;uci 不存在则用兜底 JSON 或默认"""
    global _cfg
    with _lock:
        merged = dict(DEFAULTS)
        # 1. uci
        if os.path.exists(UCI_FILE):
            ok, out = _run_uci(["show", "xiaobunet"])
            if ok:
                for line in out.splitlines():
                    m = re.match(r"xiaobunet\.@\w+\[0\]\.(\w+)='?([^']*)'?", line)
                    if m:
                        k, v = m.group(1), m.group(2)
                        if k in merged or k in ("enabled",):
                            merged[k] = _coerce(k, v)
        # 2. 兜底 JSON
        elif JSON_FILE.exists():
            try:
                d = json.loads(JSON_FILE.read_text())
                for k, v in d.items():
                    if k in merged and v is not None:
                        merged[k] = v
            except Exception as e:
                log.warning(f"读取兜底配置失败: {e}")
        _cfg = merged
        log.info(f"配置已加载: port={_cfg.get('port')} download_port={_cfg.get('download_port')}")
        return _cfg


def _coerce(key, val):
    if key in ("port", "download_port", "ddns_interval"):
        try:
            return int(val)
        except Exception:
            return DEFAULTS.get(key, val)
    if key == "enabled":
        return val in ("1", "true", "on", "yes")
    return val


def get(key, default=None):
    return _cfg.get(key, DEFAULTS.get(key, default))


def set_value(key, value):
    with _lock:
        _cfg[key] = value


def save_to_uci(key=None, value=None):
    """写回 uci(原子),若 uci 不存在则写 JSON 兜底"""
    if key is not None and value is not None:
        set_value(key, value)
    if os.path.exists(UCI_FILE):
        # uci set 每个需保存的项
        if key:
            _run_uci(["set", f"xiaobunet.@config[0].{key}='{value}'"])
            _run_uci(["commit", "xiaobunet"])
        return True
    else:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            JSON_FILE.write_text(json.dumps(_cfg, ensure_ascii=False, indent=2))
            return True
        except Exception as e:
            log.error(f"写兜底配置失败: {e}")
            return False


def get_status():
    """运行时状态汇总(供前端 /api/sys/status)"""
    return {
        "service": "xiaobu-net",
        "port": _cfg.get("port"),
        "download_port": _cfg.get("download_port"),
        "share_root": _cfg.get("share_root"),
        "enabled": _cfg.get("enabled", True),
    }
