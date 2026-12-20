"""小布的网络设置 - 日志
轻量日志,按类别缓冲,支持全局日志查询。
"""
import os
import time
import threading
from collections import deque
from pathlib import Path

LOG_DIR = Path("/var/log")
LOG_FILE = LOG_DIR / "xiaobu-net.log"
LOG_MAX_BYTES = 2 * 1024 * 1024   # 主日志超 2MB 自动轮转

_lock = threading.Lock()
_buf = deque(maxlen=2000)  # 全局缓冲,最新在后


def _rotate_if_needed():
    """超大上限轮转: 把当前日志改名 .1, 新建空日志; 保留 1 个备份"""
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > LOG_MAX_BYTES:
            bak = LOG_FILE.with_suffix(".log.1")
            if bak.exists():
                bak.unlink()
            LOG_FILE.rename(bak)
    except Exception:
        pass


def _write(level, category, msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] [{level}] [{category}] {msg}"
    with _lock:
        _buf.append(line)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        _rotate_if_needed()
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


class _Log:
    def __init__(self, category):
        self.category = category

    def debug(self, msg): _write("DEBUG", self.category, msg)
    def info(self, msg): _write("INFO", self.category, msg)
    def warning(self, msg): _write("WARN", self.category, msg)
    def error(self, msg): _write("ERROR", self.category, msg)


_loggers = {}


def get_logger(category):
    if category not in _loggers:
        _loggers[category] = _Log(category)
    return _loggers[category]


def get_global(limit=200, category=None):
    """返回全局日志(最新在前)。

    以磁盘文件 LOG_FILE 为完整来源(多 worker 跨进程共享写同一文件,
    append 原子, 行序即写入顺序) —— 解决多 uvicorn worker 各持独立内存
    _buf、前端轮询落到某进程只看到该进程日志导致不全/乱序的问题。
    内存 _buf 仅补充尚未写盘的最近几条, 按行内容去重。
    """
    items = []
    try:
        if LOG_FILE.exists():
            with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
                items = [ln.rstrip("\n") for ln in f if ln.strip()]
    except Exception:
        items = []
    # 补内存 _buf 中尚未写盘的(按行内容去重), 追加末尾
    with _lock:
        buf_lines = list(_buf)
    seen = set(items)
    for ln in buf_lines:
        if ln not in seen:
            items.append(ln)
            seen.add(ln)
    if category:
        items = [x for x in items if f"[{category}]" in x]
    # 最新在前(保持稳定逆序, 同秒内维持文件顺序)
    items.reverse()
    return items[:limit]
