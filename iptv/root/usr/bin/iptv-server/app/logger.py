"""日志模块 - 支持分类和全局日志"""
import datetime
import re
from pathlib import Path
from typing import Optional, List

from . import config


_TS_PARTS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?$")
_LOG_LINE_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?\]\s*(.*)$")
_DISPLAY_TS_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d{1,6}\]")


def _ts_parts(ts):
    """拆分时间戳为 (秒级显示, 6位微秒)；兼容旧的无微秒格式。"""
    if not ts or not isinstance(ts, str):
        return None
    m = _TS_PARTS_RE.match(ts.strip())
    if not m:
        return None
    frac = (m.group(2) or "") + "000000"
    return m.group(1), frac[:6]


def _normalize_ts_full(ts):
    """统一为 'YYYY-MM-DD HH:MM:SS.ffffff'，无法解析返回 None。"""
    parts = _ts_parts(ts)
    if not parts:
        return None
    return parts[0] + "." + parts[1]


def _parse_timestamp(ts):
    """把 'YYYY-MM-DD HH:MM:SS[.ffffff]' 解析为绝对秒数（浮点）; 非法返回 None。"""
    parts = _ts_parts(ts)
    if not parts:
        return None
    try:
        dt = datetime.datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S")
        return dt.timestamp() + int(parts[1]) / 1000000.0
    except Exception:
        return None


def _strip_ts_micro(line):
    """展示用: 去掉行首时间戳的微秒部分，保持原来的秒级显示样式。"""
    return _DISPLAY_TS_RE.sub(r"[\1]", line)


class Logger:
    """每日日志管理器（支持分类）"""

    # 时钟异常阈值: 当前时间相对「最近一次日志时间」单次前进超过此秒数(默认 6h)判为
    # 开机时钟未同步的错乱跳变(如跳到明天)。6h 能拦异常跳动(通常>6h), 又不误伤
    # 正常跨天写入(23:00→02:00 仅3h)。
    CLOCK_FWD_LIMIT = 6 * 3600

    # 模块级: 上次成功写入的绝对秒数(用于检测时间倒流/大幅前进即时钟错乱)
    _last_ok_ts = None

    # 分类固定顺序（下载->EPG->清理->定时任务->UDPXY->其他->失败->全部）
    CATEGORY_ORDER = ["下载", "EPG", "清理", "定时任务", "UDPXY", "IGMP", "其他", "失败", "全部"]

    # 中英文别名 -> 标准分类
    _CATEGORY_ALIAS = {
        "download": "下载", "下载": "下载",
        "epg": "EPG", "EPG": "EPG",
        "xml": "EPG", "XML": "EPG",   # 2026-08-23: 带 [XML] 标签的归入 EPG 分类
        "clean": "清理", "清理": "清理", "cleanup": "清理",
        "schedule": "定时任务", "定时任务": "定时任务", "task": "定时任务", "定时": "定时任务", "调度": "定时任务",
        "udpxy": "UDPXY", "UDPXY": "UDPXY", "udp代理": "UDPXY",
        "igmp": "IGMP", "IGMP": "IGMP", "igmpproxy": "IGMP", "igmp代理": "IGMP",
        "other": "其他", "其他": "其他", "misc": "其他",
        "fail": "失败", "失败": "失败", "error": "失败", "错误": "失败",
        "all": "全部", "全部": "全部",
    }

    # 关键词兑底检测映射（显式指定优先，仅当 category 为空时用）
    CATEGORY_MAP = {
        "失败": ["✗", "失败", "错误", "出错", "异常", "Exception", "❌"],
        "下载": ["下载", "开始下载", "APK", "进度", "Download"],
        "EPG": ["EPG", "EPG源", "提取", "节目", "合并XML", "XML生成"],
        "清理": ["清理", "过期", "删除"],
        "定时任务": [],
        "其他": [],
    }

    def __init__(self, max_global: int = 10000):
        self._logs = {}  # date -> list of messages
        self._global_buffer = []  # ring buffer of recent entries
        self._max_global = max_global

    def _get_log_path(self, date_str: str = None) -> Path:
        if date_str is None:
            date_str = datetime.datetime.now().strftime("%Y%m%d")
        return config.LOG_DIR / f"download_{date_str}.log"

    def _resolve_category(self, category: str, message: str) -> str:
        """解析分类：显式分类优先，否则按消息内 [标记] 或关键词兑底检测"""
        if category:
            # 支持中英文别名
            cat = self._CATEGORY_ALIAS.get(str(category).strip(), str(category).strip())
            if cat in self.CATEGORY_ORDER:
                return cat
        # 消息前缀 [标记] 识别（如 [udpxy]、[下载]、[EPG]、[XML]、[失败]）—— 文件行常带此标记
        m = re.match(r"\s*\[([^\]]+)\]", message)
        if m:
            tag = m.group(1).strip()
            cat = self._CATEGORY_ALIAS.get(tag.lower(), self._CATEGORY_ALIAS.get(tag, ""))
            if cat in self.CATEGORY_ORDER:
                return cat
        # 键词兜底检测（2026-08-23 主人要求: 不再因消息含"失败"字样就整体归"失败"分类;
        #   失败分类改为 get_global 里的"集中汇总(确实失败的项目)"。
        #   显式带 [失败] 标记/category=失败 的仍归失败分类, 由上方 [标记] 或入参处理。
        for cat, kws in self.CATEGORY_MAP.items():
            if cat == "失败":
                continue
            for kw in kws:
                if kw in message:
                    return cat
        return "其他"

    def _is_failure_entry(self, message: str) -> bool:
        """判定一条日志是否"确实发生失败"(2026-08-23 主人要求: 失败分类只汇总真正的失败项)。
        含失败标志(✗/❌/失败/错误/出错/异常/Exception) 且 排除"失败 0/失败0个/失败0条/失败0次/无失败"这类失败数量为0的情况。"""
        msg = message or ""
        if not msg:
            return False
        if not any(k in msg for k in self.CATEGORY_MAP.get("失败", [])):
            return False
        # 排除失败数为0的统计文案: 失败 0 / 失败0 / 失败0个 / 失败0条 / 失败0次 / 失败:无 / 失败:0 / 无失败 / 0个失败
        if re.search(r"失败[\s:：]*0(?:[个条次项位]|个)?", msg):
            return False
        if re.search(r"失败[\s:：]*[（(]?无[)）]?", msg):
            return False
        if re.search(r"失败[\s:：]*(?:0|无|没有|未失败)", msg):
            return False
        return True

    def log(self, message: str, category: str = "", date_str: str = None, timestamp: str = None):
        """写入日志

        Args:
            message: 日志内容
            category: 显式分类（"下载"/"EPG"/"清理"/"定时任务"/"其他"/"失败"），
                      为空时按关键词自动检测
            date_str: 日志日期
            timestamp: 可选，日志发生时间(如 udpxy 真实发生时间，格式 "YYYY-MM-DD HH:MM:SS")。
                      为空时用当前时间。
        """
        now = datetime.datetime.now()
        if date_str is None:
            date_str = now.strftime("%Y%m%d")
        if timestamp is None:
            ts_full = now.strftime("%Y-%m-%d %H:%M:%S.%f")
        else:
            ts_full = _normalize_ts_full(timestamp) or timestamp
        ts_display = ts_full[:19] if isinstance(ts_full, str) and len(ts_full) >= 19 else str(ts_full)
        category = self._resolve_category(category, message)
        # 改动: 写文件时带上分类标记, 便于 get_global 从文件还原显式分类(否则定时任务等
        # 无关键词的消息会因读取时重新关键词检测而被误判到"其他")
        # 若消息已以同分类的 [标记] 开头(如 [下载] xxx), 不再重复加分类前缀, 避免 [下载] [下载]
        _lead = re.match(r"\s*\[([^\]]+)\]", message)
        _lead_cat = ""
        if _lead:
            _lead_cat = self._CATEGORY_ALIAS.get(_lead.group(1).strip().lower(),
                                                 self._CATEGORY_ALIAS.get(_lead.group(1).strip(), ""))
        if category and category != "其他" and not (_lead_cat == category):
            log_line = f"[{ts_full}] [{category}] {message}"
        else:
            log_line = f"[{ts_full}] {message}"

        # 时钟异常守卫: 系统时钟在开机瞬间可能因 NTP 未同步而错乱(跳到未来/倒退),
        # 此时写入会把日志落进错误日期的文件(如 20260814)。
        # 修复(2026-08-28): 用「当前系统时间 now」作基准，只有明显跳到未来(>now+6h)
        # 才判时钟错乱；贴近当前、或在过去(静默后恢复)都正常。
        # 2026-12-19: 守卫提前到写内存缓存/缓冲区之前，避免被拦截的条目残留在内存中
        # 又被 /api/logs/global 当作未落盘新日志展示出来。
        ts = _parse_timestamp(ts_full)
        if ts is None:
            ts = now.timestamp()
        if ts > now.timestamp() + Logger.CLOCK_FWD_LIMIT:
            print(f"[日志] ⚠️ 时间戳异常(跳到未来>6h, NTP可能未同步), 本条暂缓写入: {message[:60]}")
            return

        # 记录本次成功写入的绝对秒数(供兼容其他逻辑) — 用它作为新基准(当前时间)
        Logger._last_ok_ts = ts

        # 内存缓存（按日期）
        if date_str not in self._logs:
            self._logs[date_str] = []
        self._logs[date_str].append(log_line)

        # 全局环形缓冲区
        entry = {
            "timestamp": ts_display,
            "ts_full": ts_full,
            "message": message,
            "category": category,
            "date": date_str,
            "line": log_line,
        }
        self._global_buffer.append(entry)
        if len(self._global_buffer) > self._max_global:
            self._global_buffer.pop(0)

        # 写入文件
        log_path = self._get_log_path(date_str)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "a", encoding="utf-8", newline="\n") as f:
                f.write(log_line + "\n")
        except OSError as e:
            print(f"[日志] 写入失败: {e}")

    def _clock_reference(self):
        """从最近日志文件里取最近一条「非未来」时间戳作为时钟参考基准, 返回 (epoch秒, 日期YYYYMMDD).
        用于开机首条日志无进程内 last 基准时判断时钟是否错乱; 取不到返回 (None, None)。
        注意: 跳过「时间戳在未来」的文件(时钟错乱产物, 如 download_20260814.log mtime为明天),
        避免把正常日志误判成倒流而拦截。"""
        now = datetime.datetime.now()
        now_ts = int(now.timestamp())
        try:
            logs = sorted(config.LOG_DIR.glob("download_*.log"), key=lambda p: p.stat().st_mtime, reverse=True)
            for p in logs[:10]:  # 多扫几个, 跳过未来错乱文件
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as f:
                        for line in reversed(f.readlines()[-200:]):
                            m = re.match(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
                            if m:
                                ts = _parse_timestamp(m.group(1))
                                if ts is None:
                                    continue
                                if ts > now_ts + 3600:  # 时间戳在未来 >1h => 错乱产物, 跳过此文件
                                    break
                                return ts, m.group(1)[:10].replace("-", "")
                except OSError:
                    continue
        except Exception:
            pass
        return None, None

    def get_global(self, category: str = "", limit: int = 200) -> list:
        """获取全局日志，可按分类筛选。

        以磁盘文件为完整来源（每条 log() 都会写文件，文件跨进程唯一共享）。
        所有条目（跨日期文件 + 内存中尚未落盘的补充条目）统一按完整时间戳
        （含微秒，兼容旧的无微秒日志）稳定排序；时间相同则保持原始行序。
        历史秒级时间戳无法区分同秒先后时按文件行序；新日志与 udpxy 原始日志
        都保留微秒，可准确插入同一秒内的真实位置。
        """
        today = datetime.datetime.now()
        dates = [today.strftime("%Y%m%d"),
                 (today - datetime.timedelta(days=1)).strftime("%Y%m%d")]
        records = []
        order = 0
        file_latest_ts = ""
        seen_lines = set()
        for date_str in dates:
            log_path = self._get_log_path(date_str)
            if not log_path.exists():
                continue
            try:
                with open(log_path, "r", encoding="utf-8") as f:
                    for raw_line in f:
                        line = raw_line.strip()
                        if not line:
                            continue
                        # 行格式: [YYYY-MM-DD HH:MM:SS[.ffffff]] 消息
                        m = _LOG_LINE_RE.match(line)
                        if m:
                            ts_display = m.group(1)
                            frac = (m.group(2) or "") + "000000"
                            ts_full = ts_display + "." + frac[:6]
                            msg = m.group(3)
                        else:
                            ts_display, ts_full, msg = "", "", line
                        # 改动: 优先识别行内显式 [分类] 标记(写文件时已带), 否则关键词检测
                        _cat = ""
                        _m2 = re.match(r"\[([^]]+)\]\s*(.*)", msg) if msg.startswith("[") else None
                        if _m2 and _m2.group(1) in self._CATEGORY_ALIAS and self._CATEGORY_ALIAS.get(_m2.group(1)) in self.CATEGORY_ORDER:
                            _cat = self._CATEGORY_ALIAS[_m2.group(1)]
                            msg = _m2.group(2)
                        display_line = _strip_ts_micro(line)
                        seen_lines.add(display_line)
                        if ts_full and ts_full > file_latest_ts:
                            file_latest_ts = ts_full
                        records.append({
                            "timestamp": ts_display,
                            "message": msg,
                            "category": _cat if _cat else self._resolve_category("", msg),
                            "date": date_str,
                            "line": display_line,
                            "_ts_full": ts_full,
                            "_order": order,
                        })
                        order += 1
            except OSError:
                pass

        # 内存 buffer 里真正还没写盘的条目：与文件条目一起参与统一排序，
        # 只补充属于本次日期范围、未出现在文件中、且不早于文件最新时间戳的条目。
        for e in self._global_buffer:
            ts_full = e.get("ts_full") or _normalize_ts_full(e.get("timestamp", "")) or ""
            if not ts_full:
                continue
            msg = e.get("message", "")
            e_line = e.get("line") or f"[{ts_full}] {msg}"
            display_line = _strip_ts_micro(e_line)
            if display_line in seen_lines:
                continue
            if file_latest_ts and ts_full < file_latest_ts:
                continue
            edate = e.get("date") or ts_full[:10].replace("-", "")
            if edate not in dates:
                continue
            records.append({
                "timestamp": e.get("timestamp") or ts_full[:19],
                "message": msg,
                "category": e.get("category") or self._resolve_category("", msg),
                "date": edate,
                "line": display_line,
                "_ts_full": ts_full,
                "_order": order,
            })
            order += 1

        # 统一按「完整时间戳(含微秒)」升序，稳定排序保持同时间条目的原始顺序
        records.sort(key=lambda e: (e["_ts_full"], e["_order"]))

        if category and category != "全部":
            if category == "失败":
                # 2026-08-23 主人要求: 失败分类=集中汇总各分类中"确实失败"的条目(不抢原分类)
                records = [e for e in records if self._is_failure_entry(e["message"])]
            else:
                records = [e for e in records if e["category"] == category]
        # 保留最新的 limit 条(隐藏最旧): 正序(旧→新), 取末尾 limit 条
        merged = records[-limit:] if limit > 0 else records
        for e in merged:
            e.pop("_ts_full", None)
            e.pop("_order", None)
        return merged

    def get_categories(self) -> list:
        """获取所有分类（固定顺序）"""
        return list(self.CATEGORY_ORDER)

    def get_logs(self, date_str: str = None) -> list:
        """获取指定日期的日志，统一按完整时间戳稳定正序返回。"""
        if date_str is None:
            date_str = datetime.datetime.now().strftime("%Y%m%d")

        lines = []
        log_path = self._get_log_path(date_str)
        if log_path.exists():
            try:
                with open(log_path, "r", encoding="utf-8") as f:
                    lines = [line.strip() for line in f if line.strip()]
            except OSError:
                lines = []
        if not lines and date_str in self._logs:
            lines = list(self._logs[date_str])
        if not lines:
            return []

        def _sort_key(item):
            idx, line = item
            m = _LOG_LINE_RE.match(line)
            if not m:
                return ("", idx)
            frac = (m.group(2) or "") + "000000"
            return (m.group(1) + "." + frac[:6], idx)

        indexed = list(enumerate(lines))
        indexed.sort(key=_sort_key)
        return [_strip_ts_micro(line) for _, line in indexed]

    def get_log_files(self) -> list:
        """获取所有日志文件"""
        files = []
        for f in sorted(config.LOG_DIR.glob("*.log"), reverse=True):
            try:
                files.append({
                    "name": f.name,
                    "path": str(f),
                    "size": f.stat().st_size,
                    "date": f.name.replace("download_", "").replace(".log", ""),
                })
            except OSError:
                pass
        return files


    def clear_all(self) -> list:
        """清空所有项目1日志: 内存缓存 + 磁盘所有 download_*.log 文件。
        返回已清空的文件路径列表。
        """
        removed = []
        # 1) 清内存缓存
        self._logs.clear()
        self._global_buffer.clear()
        # 2) 清磁盘所有日志文件
        if config.LOG_DIR.exists():
            for f in sorted(config.LOG_DIR.glob("download_*.log")):
                try:
                    f.unlink()
                    removed.append(str(f))
                except OSError:
                    pass
        return removed

    def info(self, msg, category=""):
        self.log(msg, category=category)
    def debug(self, msg, category=""):
        self.log(msg, category=category)
    def error(self, msg, category="失败"):
        self.log(msg, category=category)
    def warning(self, msg, category=""):
        self.log(msg, category=category)

# 全局日志实例
logger = Logger()
