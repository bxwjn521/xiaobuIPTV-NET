"""小布的网络设置 - STUN打洞(独立功能模块)

功能:
- 用户只填: 外网访问域名 + 内网地址 + 内网端口 (+ 备注/启用/HTTPS)
- 程序自动:
  * Cloudflare: 获取 Account ID / 创建 KV / 部署 Worker / 创建入口路由与 DNS
  * 本机: 自动分配绑定端口 / 防火墙放行 / 启动 natmap / OpenClash 绕过
  * 同步: 当前公网 IP:端口 -> 动态直连域名 A 记录 + KV 当前端口
  * 监控: notify 事件实时更新 + watchdog/对账兜底, 重启后自动恢复

代码独立于 ddns/cert/port_forward 等模块; 其他功能仅在 main.py/tasks.py/index.html/app.js
做极少量挂载入口。
"""
import os
import re
import copy
import json
import time
import uuid
import socket
import struct
import random
import platform
import threading
import subprocess
import ipaddress
from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from . import config as app_config
from . import firewall_auto
from . import system
from . import stun_cf as cf
from .logger import get_logger

log = get_logger("stun")
router = APIRouter()

# ==================================================================
# 路径
# ==================================================================
STUN_DIR = app_config.DATA_DIR / "stun"
CONFIG_FILE = STUN_DIR / "config.json"
STATE_FILE = STUN_DIR / "state.json"
LOG_FILE = STUN_DIR / "activity.log"
EVENTS_DIR = STUN_DIR / "events"
LOGS_DIR = STUN_DIR / "logs"
NOTIFY_SCRIPT = STUN_DIR / "notify.sh"
LOG_MAX_BYTES = 2 * 1024 * 1024
STUN_FW_PREFIX = "xiaobunet-stun-"
STUN_V6_FW_PREFIX = "xiaobunet-stun-v6-"
# Cloudflare 橙云代理支持的入口端口(Worker 只能在这些端口上收到请求)
CF_HTTP_PORTS = (80, 8080, 8880, 2052, 2082, 2086, 2095)
CF_HTTPS_PORTS = (443, 2053, 2083, 2087, 2096, 8443)
# IPv6 直连代理的随机外网端口范围(避开内网服务自己监听的端口)
IPV6_EXT_PORT_MIN = 55000
IPV6_EXT_PORT_MAX = 65535
APP_DIR = Path(__file__).resolve().parent.parent
CERT_OUT_DIR = Path("/etc/ssl/xiaobu")
NGINX_HTTPS_CONF = "/etc/nginx/xiaobu-stun-https.conf"
NGINX_CONF_DIR = "/etc/nginx"
NGINX_HTTPS_PID = "/run/xiaobu-stun-nginx.pid"
NGINX_HTTPS_LOG = "/app/data/xiaobu-net/stun/nginx-error.log"

DEFAULT_CFG = {
    "cloudflare": {
        "token": "",
        "zone_id": "",
        "zone_name": "",
        "account_id": "",
        "kv_namespace_id": "",
        "worker_name": cf.WORKER_NAME,
        "go_domain": "",
        "ipv6_domain": "",
    },
    "settings": {
        "wan_iface": "",
        "stun_host": "stun.nextcloud.com",
        "stun_port": 3478,
        "stun_fallbacks": [
            {"host": "stun.voip.blackberry.com", "port": 3478},
            {"host": "stun.sip.us", "port": 3478},
        ],
        "http_keepalive": "223.6.6.6:80",
        "keepalive": 10,
        "bind_port_min": 40000,
        "bind_port_max": 59999,
    },
    "tunnels": [],
}

_lock = threading.RLock()
_sync_lock = threading.Lock()
_proc_lock = threading.Lock()
_https_lock = threading.Lock()
_cert_ensure_lock = threading.Lock()
# 打孔超时兜底: natmap 进程存活但超过该时间仍没有公网映射时自动重启
STUN_PUNCH_TIMEOUT = 90
# 健康检查自愈: natmap 进程存活但保活失败(绑定端口未监听)时, 连续多次失败后自动换端口重启
STUN_HEALTH_FAIL_THRESHOLD = 2
STUN_HEALTH_RESTART_COOLDOWN = 60
STUN_HEALTH_RESTART_BACKOFF_MAX = 300
# 启动时序协调: 同一时间只让一条规则处于初始打洞阶段, 且打洞期间不执行 firewall reload
_fw_reload_lock = threading.Lock()
_fw_reload_pending = False
_start_tunnel_active = False
_https_last_sig = ""
_https_last_msg = ""
_last_https_check = 0
_last_cert_ensure = 0
_cfg = None
_rt = {}
_overview = {
    "wan_iface": "",
    "wan_ipv4": "",
    "public_ip": "",
    "monitor": "未启动",
    "last_reconcile": 0,
    "last_wan_change": 0,
}
_stun_cache = {"key": "", "ts": 0}
_monitor_started = False
_monitor_thread = None
_state_loaded = False
_last_wan_check = 0
_last_reconcile = 0
_last_health_check = 0
_provisioning_ids = set()


# ==================================================================
# 日志
# ==================================================================
def _log(msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        try:
            if LOG_FILE.stat().st_size > LOG_MAX_BYTES:
                lines = LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
                keep = lines[-(len(lines) // 2):]
                LOG_FILE.write_text("\n".join(keep) + "\n", encoding="utf-8")
        except Exception:
            pass
    except Exception as e:
        log.warning(f"写 STUN 日志失败: {e}")
    log.info(msg)


def _read_logs(n=1000):
    try:
        if not LOG_FILE.exists():
            return []
        return LOG_FILE.read_text(encoding="utf-8", errors="replace").splitlines()[-n:]
    except Exception:
        return []


# ==================================================================
# 配置/状态读写
# ==================================================================
def _default_cfg():
    return copy.deepcopy(DEFAULT_CFG)


def _merge_cfg(raw):
    cfg = _default_cfg()
    if not isinstance(raw, dict):
        return cfg
    cf_raw = raw.get("cloudflare")
    if isinstance(cf_raw, dict):
        cfg["cloudflare"].update(cf_raw)
    # 旧全局直连域名(stun.<zone>/ipv6.<zone>)已废弃, 中转域名按每条规则独立推导, 这里不再生成旧域名
    cfg["cloudflare"]["go_domain"] = ""
    cfg["cloudflare"]["ipv6_domain"] = ""
    st_raw = raw.get("settings")
    if isinstance(st_raw, dict):
        cfg["settings"].update(st_raw)
    tun = raw.get("tunnels")
    if isinstance(tun, list):
        cfg["tunnels"] = tun
    return cfg


def _load_cfg():
    global _cfg
    with _lock:
        if _cfg is not None:
            return copy.deepcopy(_cfg)
        if CONFIG_FILE.exists():
            try:
                _cfg = _merge_cfg(json.loads(CONFIG_FILE.read_text(encoding="utf-8")))
            except Exception as e:
                log.warning(f"读取 STUN 配置失败, 使用默认: {e}")
                _cfg = _default_cfg()
        else:
            _cfg = _default_cfg()
        return copy.deepcopy(_cfg)


def _save_cfg(cfg):
    global _cfg
    with _lock:
        _cfg = _merge_cfg(cfg)
        STUN_DIR.mkdir(parents=True, exist_ok=True)
        tmp = str(CONFIG_FILE) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(_cfg, f, ensure_ascii=False, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except Exception:
            pass
        os.replace(tmp, CONFIG_FILE)


def _load_state():
    global _rt, _overview, _state_loaded
    with _lock:
        if _state_loaded:
            return
        _state_loaded = True
        if STATE_FILE.exists():
            try:
                d = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                if isinstance(d.get("tunnels"), dict):
                    _rt = d["tunnels"]
                if isinstance(d.get("overview"), dict):
                    _overview.update(d["overview"])
            except Exception:
                pass


def _save_state():
    with _lock:
        STUN_DIR.mkdir(parents=True, exist_ok=True)
        data = {"tunnels": _rt, "overview": _overview}
        tmp = str(STATE_FILE) + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            try:
                os.chmod(tmp, 0o600)
            except Exception:
                pass
            os.replace(tmp, STATE_FILE)
        except Exception as e:
            log.warning(f"写 STUN 状态失败: {e}")


def _rt_get(tid):
    with _lock:
        if tid not in _rt or not isinstance(_rt[tid], dict):
            _rt[tid] = {}
        return _rt[tid]


def _rt_update(tid, **kw):
    with _lock:
        if tid not in _rt or not isinstance(_rt[tid], dict):
            _rt[tid] = {}
        _rt[tid].update(kw)


def _overview_update(**kw):
    with _lock:
        _overview.update(kw)


def _clear_public_mapping(tid, **extra):
    """清空隧道公网映射相关运行态。

    WAN 重拨/规则重启/停止后旧映射已失效，必须同步清掉 public_ip/public_port，
    否则排队打洞判断、90 秒打孔超时兜底会把旧映射当成当前可用。
    """
    kw = {
        "public_ip": "",
        "public_port": 0,
        "ip4p": "",
        "kv_port": 0,
        "started_at": 0,
        "health_ok": None,
        "health_error": "",
        "health_fail_count": 0,
    }
    kw.update(extra)
    _rt_update(tid, **kw)


def _reset_tunnels_for_wan_change(cfg, now=None):
    """WAN IPv4 变化: 杀掉旧 natmap 并清空旧公网映射，让所有启用规则重新串行打洞。"""
    now = int(time.time() if now is None else now)
    count = 0
    for t in cfg.get("tunnels") or []:
        tid = t.get("id")
        if not (t.get("enabled") and tid):
            continue
        rt = _rt_get(tid)
        pid = rt.get("pid")
        if pid:
            try:
                _kill_pid(pid)
            except Exception:
                pass
        _rt_update(
            tid,
            pid=0,
            status="重连中",
            next_start_at=0,
            next_retry_at=0,
            sync_error="",
            last_error="",
            health_checked=now,
        )
        _clear_public_mapping(tid)
        count += 1
    return count


# ==================================================================
# 基础工具: 网络/接口/端口
# ==================================================================
def _run(cmd, timeout=8):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0, r.stdout.strip()
    except Exception as e:
        return False, str(e)


def _wan_iface(cfg=None):
    st = (cfg or {}).get("settings") or {}
    iface = (st.get("wan_iface") or "").strip()
    if iface:
        return iface
    ok, out = _run(["ip", "-4", "route", "show", "default"])
    if ok and out:
        for line in out.splitlines():
            m = re.search(r"\bdev\s+(\S+)", line)
            if m:
                return m.group(1)
    return "pppoe-PPPOE"


def _wan_ipv4(iface):
    if not iface:
        return ""
    ok, out = _run(["ip", "-4", "-o", "addr", "show", "dev", iface])
    if ok and out:
        m = re.search(r"\binet\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out)
        if m:
            return m.group(1)
    return ""


def _bind_port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", int(port)))
        return True
    except Exception:
        return False
    finally:
        s.close()


def _is_local_listen(port, ipv6=False):
    """检查本机是否有处于 LISTEN 状态的 TCP 端口(读 /proc/net/tcp*)"""
    try:
        p = int(port)
    except Exception:
        return False
    if not (1 <= p <= 65535):
        return False
    target = f"{p:04X}"
    path = "/proc/net/tcp6" if ipv6 else "/proc/net/tcp"
    try:
        with open(path, "r", encoding="ascii", errors="ignore") as f:
            next(f, None)
            for line in f:
                cols = line.split()
                if len(cols) < 4:
                    continue
                local = cols[1]
                state = cols[3]
                if state != "0A":
                    continue
                if ":" in local and local.rsplit(":", 1)[1].upper() == target:
                    return True
    except Exception:
        return False
    return False


def _tcp_probe(host, port, timeout=0.6):
    """TCP 连通探测, 返回 (ok, 错误文本)"""
    h = str(host or "").strip().strip("[]")
    try:
        p = int(port)
    except Exception:
        return False, "端口无效"
    if not h or not (1 <= p <= 65535):
        return False, "地址/端口无效"
    try:
        with socket.create_connection((h, p), timeout=timeout):
            return True, ""
    except socket.timeout:
        return False, "连接超时"
    except ConnectionRefusedError:
        return False, "连接被拒绝"
    except Exception as e:
        return False, str(e) or "连接失败"


def _health_check_tunnel(tunnel, rt):
    """规则可用性检查(内网目标/本地监听/代理监听/Cloudflare同步), 结果写入运行态。
    返回 True 表示 natmap 进程或本地绑定端口异常(需要自动重启自愈)。"""
    tid = tunnel.get("id")
    if not tid:
        return False
    now = int(time.time())
    if not tunnel.get("enabled") or rt.get("status") != "运行中":
        if rt.get("health_ok") is not None or rt.get("health_error"):
            _rt_update(tid, health_ok=None, health_error="", health_checked=now)
        return False
    errs = []
    natmap_bad = False
    pid = rt.get("pid")
    if not (pid and _pid_alive(pid)):
        errs.append("natmap 进程未运行")
        natmap_bad = True
    bind_port = int(rt.get("bind_port") or tunnel.get("bind_port") or 0)
    if not bind_port:
        errs.append("未分配本地绑定端口")
        natmap_bad = True
    elif not _is_local_listen(bind_port, ipv6=False):
        errs.append(f"本地绑定端口 {bind_port} 未监听")
        natmap_bad = True
    target_host = str(tunnel.get("target_host") or "").strip().strip("[]")
    target_port = int(tunnel.get("target_port") or 0)
    ok_t, err_t = _tcp_probe(target_host, target_port, timeout=0.6)
    if not ok_t:
        errs.append(f"内网目标 {target_host}:{target_port} 不可达（{err_t}）")
    if tunnel.get("https"):
        tls_port = int(tunnel.get("tls_port") or 0)
        if not tls_port:
            errs.append("HTTPS 代理端口未分配")
        elif not _is_local_listen(tls_port, ipv6=False):
            errs.append(f"HTTPS 代理端口 {tls_port} 未监听")
    if tunnel.get("ipv6_source"):
        ext_port = int(tunnel.get("ipv6_ext_port") or 0)
        if ext_port and not _is_local_listen(ext_port, ipv6=True):
            errs.append(f"IPv6 外网端口 {ext_port} 未监听")
    sync_error = rt.get("sync_error") or ""
    if sync_error:
        errs.append(f"Cloudflare 同步失败: {sync_error}")
    _rt_update(tid, health_ok=(len(errs) == 0), health_error="；".join(errs), health_checked=now)
    return natmap_bad


def _restart_unhealthy_tunnel_if_needed(tunnel, rt, natmap_bad, now=None):
    """natmap 假死自愈: 进程存活但本地绑定端口未监听(保活/转发失败)连续达阈值时,
    只重启该规则并让下次 _start_tunnel 自动换新绑定端口; 不影响其它规则。"""
    if not tunnel or not isinstance(rt, dict):
        return False
    tid = tunnel.get("id")
    if not tid or not tunnel.get("enabled") or rt.get("status") != "运行中":
        return False
    now = time.time() if now is None else now
    # 健康恢复/非 natmap 故障(如内网目标不可达)不累计自愈重启次数
    if rt.get("health_ok") is True:
        if rt.get("health_fail_count") or rt.get("health_restart_count"):
            _rt_update(tid, health_fail_count=0, health_restart_count=0)
        return False
    if not natmap_bad:
        if rt.get("health_fail_count"):
            _rt_update(tid, health_fail_count=0)
        return False
    fail_count = int(rt.get("health_fail_count") or 0) + 1
    _rt_update(tid, health_fail_count=fail_count)
    if fail_count < STUN_HEALTH_FAIL_THRESHOLD:
        return False
    last_restart = float(rt.get("health_restart_at") or 0)
    restart_count = int(rt.get("health_restart_count") or 0)
    cooldown = min(STUN_HEALTH_RESTART_BACKOFF_MAX,
                   STUN_HEALTH_RESTART_COOLDOWN * (2 ** max(0, restart_count - 1)))
    if last_restart and (now - last_restart) < cooldown:
        return False
    pid = rt.get("pid")
    name = tunnel.get("remark") or tunnel.get("domain") or tid
    err = rt.get("health_error") or "natmap 保活异常"
    try:
        if pid:
            _kill_pid(pid)
    except Exception:
        pass
    _rt_update(
        tid,
        pid=0,
        status="重连中",
        public_ip="",
        public_port=0,
        started_at=0,
        next_start_at=int(now) + 3,
        health_ok=None,
        health_error="",
        health_checked=int(now),
        health_fail_count=0,
        health_restart_at=int(now),
        health_restart_count=restart_count + 1,
        last_error="健康检查异常，自动重启 natmap",
    )
    _save_state()
    _log(f"[{name}] 连续 {fail_count} 次健康检查失败（{err}），自动重启 natmap 并更换绑定端口")
    return True


def _allocate_bind_port(cfg, exclude_id=None, avoid_ports=None):
    st = cfg.get("settings") or {}
    lo = int(st.get("bind_port_min") or 40000)
    hi = int(st.get("bind_port_max") or 59999)
    used = set(int(p) for p in (avoid_ports or ()) if p)
    for t in cfg.get("tunnels") or []:
        if t.get("id") == exclude_id:
            continue
        try:
            used.add(int(t.get("bind_port") or 0))
        except Exception:
            pass
    for _ in range(300):
        p = random.randint(lo, hi)
        if p in used:
            continue
        if _bind_port_free(p):
            return p
    raise RuntimeError("没有可用的本地绑定端口")


def _local_port_free(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", int(port)))
        return True
    except Exception:
        return False
    finally:
        s.close()


def _port_free_on_ipv6(ip6, port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((str(ip6), int(port)))
        return True
    except Exception:
        return False
    finally:
        s.close()


def _allocate_ipv6_ext_port(cfg, exclude_id=None, ip6=""):
    """在 55000-65535 内分配不与规则/已有监听冲突的 IPv6 外网端口"""
    used = set()
    for t in cfg.get("tunnels") or []:
        if t.get("id") == exclude_id:
            continue
        try:
            if t.get("ipv6_ext_port"):
                used.add(int(t["ipv6_ext_port"]))
        except Exception:
            pass
    candidates = list(range(IPV6_EXT_PORT_MIN, IPV6_EXT_PORT_MAX + 1))
    random.shuffle(candidates)
    for p in candidates:
        if p in used:
            continue
        if ip6 and not _port_free_on_ipv6(ip6, p):
            continue
        return p
    raise RuntimeError("没有可用的 IPv6 外网端口(55000-65535)")


def _ensure_tunnel_ipv6_port(tunnel, cfg, ip6=""):
    """确保规则已有 IPv6 外网端口; 返回端口号(不需要时为 0)"""
    if not tunnel.get("ipv6_source"):
        return 0
    try:
        p = int(tunnel.get("ipv6_ext_port") or 0)
    except Exception:
        p = 0
    if IPV6_EXT_PORT_MIN <= p <= IPV6_EXT_PORT_MAX:
        return p
    if not ip6:
        ip6 = _resolve_tunnel_ipv6(tunnel)
    p = _allocate_ipv6_ext_port(cfg, exclude_id=tunnel.get("id"), ip6=ip6)
    tunnel["ipv6_ext_port"] = p
    return p


def _allocate_tls_port(cfg, exclude_id=None):
    used = set()
    for t in cfg.get("tunnels") or []:
        if t.get("id") == exclude_id:
            continue
        try:
            if t.get("tls_port"):
                used.add(int(t["tls_port"]))
        except Exception:
            pass
    for _ in range(300):
        p = random.randint(61000, 65000)
        if p in used:
            continue
        if _local_port_free(p):
            return p
    raise RuntimeError("没有可用的本地 HTTPS 代理端口")


def _resolve_tunnel_ipv6(tunnel):
    """参考 DDNS 的 IPv6 来源解析, 返回当前公网 IPv6(取不到返回空串)"""
    src = (tunnel.get("ipv6_source") or "").strip()
    if not src:
        return ""
    try:
        from . import ddns as ddns_mod
        rec = {
            "ipv6_source": src,
            "ipv6_iface": tunnel.get("ipv6_iface") or "",
            "ipv6_index": tunnel.get("ipv6_index", -1),
            "ipv6_item_id": tunnel.get("ipv6_item_id") or "",
            "ipv6": tunnel.get("ipv6") or "",
        }
        ip = (ddns_mod._resolve_ipv6(rec) or "").strip()
        if not ip:
            return ""
        addr = ipaddress.ip_address(ip)
        if addr.version != 6 or not addr.is_global:
            return ""
        return ip
    except Exception:
        return ""


def _required_cert_domains(cfg):
    """当前启用规则 HTTPS 所需的证书域名(去重)"""
    zone = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    out = []
    seen = set()
    for t in cfg.get("tunnels") or []:
        if not (t.get("enabled") and t.get("https")):
            continue
        v4, v6 = _relay_domains(t.get("domain"), zone)
        for d in ([v4, v6] if t.get("ipv6_source") else [v4]):
            if d and d not in seen:
                seen.add(d)
                out.append(d)
    return out


def _nginx_target(host, port):
    h = (host or "").strip().strip("[]")
    if ":" in h:
        return f"[{h}]:{int(port)}"
    return f"{h}:{int(port)}"


def _nginx_https_pid():
    try:
        if not Path(NGINX_HTTPS_PID).exists():
            return 0
        pid = int(Path(NGINX_HTTPS_PID).read_text().strip())
        os.kill(pid, 0)
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        if "xiaobu-stun-https" in cmd:
            return pid
    except Exception:
        pass
    return 0


def _stop_https_nginx():
    pid = _nginx_https_pid()
    if pid:
        try:
            os.kill(pid, 15)
        except Exception:
            pass
        end = time.time() + 2
        while time.time() < end:
            if not _nginx_https_pid():
                break
            time.sleep(0.1)
        if _nginx_https_pid():
            try:
                os.kill(pid, 9)
            except Exception:
                pass
    try:
        Path(NGINX_HTTPS_PID).unlink()
    except Exception:
        pass


def _nginx_https_config(cfg, https_tunnels, ipv6_items):
    """七层代理:
    - IPv4 HTTPS: 127.0.0.1:<tls_port> 监听 + 各规则 ipv4中转域名证书 -> 内网目标
    - IPv6 解析: [IPv6解析地址]:<ipv6外网端口> 监听(HTTP/HTTPS) + ipv6中转域名证书 -> 内网目标
    """
    lines = [
        "worker_processes auto;",
        "user root;",
        f"pid {NGINX_HTTPS_PID};",
        f"error_log {NGINX_HTTPS_LOG} info;",
        "events { worker_connections 4096; }",
        "http {",
        "    access_log off;",
        "    client_max_body_size 128M;",
        "    map $http_upgrade $connection_upgrade { default upgrade; '' close; }",
    ]

    def _location(host, port):
        return [
            "        location / {",
            f"            proxy_pass http://{_nginx_target(host, port)};",
            "            proxy_http_version 1.1;",
            "            proxy_set_header Upgrade $http_upgrade;",
            "            proxy_set_header Connection $connection_upgrade;",
            "            proxy_set_header Host $http_host;",
            "            proxy_set_header X-Real-IP $remote_addr;",
            "            proxy_set_header X-Forwarded-For $remote_addr;",
            "            proxy_set_header X-Forwarded-Proto $scheme;",
            "            proxy_set_header X-Forwarded-Host $http_host;",
            "            proxy_connect_timeout 10s;",
            "            proxy_read_timeout 3600s;",
            "            proxy_send_timeout 3600s;",
            "            proxy_buffering off;",
            "        }",
        ]

    for t in https_tunnels:
        tls_port = int(t.get("tls_port") or 0)
        host = (t.get("target_host") or "").strip().strip("[]")
        port = int(t.get("target_port") or 0)
        if not tls_port or not host or not port:
            continue
        v4relay, _ = _tunnel_relay_domains(t, cfg)
        crt, key = _cert_paths_for_domain(v4relay)
        lines.extend([
            "    server {",
            f"        listen 127.0.0.1:{tls_port} ssl;",
            f"        server_name {v4relay};",
            f"        ssl_certificate {crt};",
            f"        ssl_certificate_key {key};",
            "        ssl_protocols TLSv1.2 TLSv1.3;",
        ])
        lines.extend(_location(host, port))
        lines.append("    }")

    for t, ip6 in ipv6_items:
        host = (t.get("target_host") or "").strip().strip("[]")
        port = int(t.get("target_port") or 0)
        ext_port = int(t.get("ipv6_ext_port") or 0)
        if not host or not port or not ip6 or not ext_port:
            continue
        is_https = bool(t.get("https"))
        _, v6relay = _tunnel_relay_domains(t, cfg)
        lines.extend([
            "    server {",
            f"        listen [{ip6}]:{ext_port}{' ssl' if is_https else ''};",
            f"        server_name {v6relay};",
        ])
        if is_https:
            crt6, key6 = _cert_paths_for_domain(v6relay)
            lines.extend([
                f"        ssl_certificate {crt6};",
                f"        ssl_certificate_key {key6};",
                "        ssl_protocols TLSv1.2 TLSv1.3;",
            ])
        lines.extend(_location(host, port))
        lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _sync_https_proxy():
    """生成/启动/重载独立 nginx 代理:
    - IPv4 HTTPS: natmap 公网随机端口 -> 127.0.0.1:<tls_port> TLS 终止 -> 内网目标
    - IPv6 解析: 监听 [IPv6解析地址]:<ipv6外网端口> (HTTP/HTTPS) -> 内网目标
    """
    global _https_last_sig, _https_last_msg, _last_cert_ensure
    with _https_lock:
        cur = _load_cfg()
        changed_cfg = False
        https_tunnels = [t for t in (cur.get("tunnels") or []) if t.get("enabled") and t.get("https")]
        ipv6_tunnels = [t for t in (cur.get("tunnels") or []) if t.get("enabled") and t.get("ipv6_source")]
        for t in https_tunnels:
            if not t.get("tls_port"):
                t["tls_port"] = _allocate_tls_port(cur, exclude_id=t.get("id"))
                changed_cfg = True
        if not https_tunnels and not ipv6_tunnels:
            _stop_https_nginx()
            try:
                Path(NGINX_HTTPS_CONF).unlink()
            except Exception:
                pass
            _https_last_sig = ""
            _https_last_msg = ""
            _save_cfg(cur) if changed_cfg else None
            return True, ""
        ipv6_items = []
        for t in ipv6_tunnels:
            ip6 = _resolve_tunnel_ipv6(t)
            if not ip6:
                msg = f"IPv6 地址解析失败: {t.get('remark') or t.get('domain')}"
                if msg != _https_last_msg:
                    _log(msg)
                    _https_last_msg = msg
                return False, msg
            p = int(t.get("ipv6_ext_port") or 0)
            if not (IPV6_EXT_PORT_MIN <= p <= IPV6_EXT_PORT_MAX):
                try:
                    p = _allocate_ipv6_ext_port(cur, exclude_id=t.get("id"), ip6=ip6)
                    t["ipv6_ext_port"] = p
                    changed_cfg = True
                except Exception as e:
                    msg = f"IPv6 外网端口分配失败: {e}"
                    if msg != _https_last_msg:
                        _log(msg)
                        _https_last_msg = msg
                    return False, msg
            ipv6_items.append((t, ip6))
        if changed_cfg:
            _save_cfg(cur)
        needed = []
        for t in https_tunnels:
            v4relay, _ = _tunnel_relay_domains(t, cur)
            if v4relay:
                needed.append(v4relay)
        for t, _ in ipv6_items:
            if t.get("https"):
                _, v6relay = _tunnel_relay_domains(t, cur)
                if v6relay:
                    needed.append(v6relay)
        needed = list(dict.fromkeys(needed))
        missing = []
        mtimes = []
        for d in needed:
            crt, key = _cert_paths_for_domain(d)
            if not crt.exists() or not key.exists():
                missing.append(d)
            else:
                try:
                    mtimes += [crt.stat().st_mtime, key.stat().st_mtime]
                except Exception:
                    pass
        if missing:
            msg = f"HTTPS 证书未就绪: {', '.join(missing)}"
            c = cur.get("cloudflare") or {}
            if c.get("token") and c.get("zone_name") and time.time() - _last_cert_ensure >= 30:
                _last_cert_ensure = time.time()
                try:
                    _ensure_stun_certs(c.get("token"), c.get("zone_name"))
                except Exception:
                    pass
            if msg != _https_last_msg:
                _log(msg)
                _https_last_msg = msg
            return False, msg
        content = _nginx_https_config(cur, https_tunnels, ipv6_items)
        conf_path = Path(NGINX_HTTPS_CONF)
        old = ""
        try:
            if conf_path.exists():
                old = conf_path.read_text(encoding="utf-8")
        except Exception:
            old = ""
        changed = old != content
        if changed:
            try:
                conf_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = str(conf_path) + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(content)
                os.replace(tmp, conf_path)
            except Exception as e:
                msg = f"写入 STUN nginx 配置失败: {e}"
                if msg != _https_last_msg:
                    _log(msg)
                    _https_last_msg = msg
                return False, msg
        cert_mtime = max(mtimes) if mtimes else 0
        sig = f"{content}|{cert_mtime}"
        alive = bool(_nginx_https_pid())
        if changed or (not alive) or sig != _https_last_sig:
            try:
                r_test = subprocess.run(
                    f"nginx -t -c {NGINX_HTTPS_CONF} 2>&1",
                    shell=True, capture_output=True, text=True, timeout=10,
                )
                ok_t = r_test.returncode == 0
                out_t = ((r_test.stdout or "") + (r_test.stderr or "")).strip()
            except Exception as e:
                ok_t = False
                out_t = str(e)
            if not ok_t:
                msg = f"STUN nginx 配置测试失败: {out_t}"
                if msg != _https_last_msg:
                    _log(msg)
                    _https_last_msg = msg
                return False, msg
            _stop_https_nginx()
            try:
                Path(NGINX_HTTPS_LOG).parent.mkdir(parents=True, exist_ok=True)
                logf = open(NGINX_HTTPS_LOG, "ab", buffering=0)
                subprocess.run(
                    ["nginx", "-c", NGINX_HTTPS_CONF],
                    stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT,
                    timeout=10, start_new_session=True,
                )
                logf.close()
            except Exception as e:
                msg = f"启动 STUN nginx 失败: {e}"
                if msg != _https_last_msg:
                    _log(msg)
                    _https_last_msg = msg
                return False, msg
            for _ in range(20):
                if _nginx_https_pid():
                    break
                time.sleep(0.1)
            if not _nginx_https_pid():
                msg = "STUN nginx 启动后未存活"
                if msg != _https_last_msg:
                    _log(msg)
                    _https_last_msg = msg
                return False, msg
            _https_last_sig = sig
            _https_last_msg = ""
            parts = []
            if https_tunnels:
                parts.append(f"IPv4 HTTPS {len(https_tunnels)} 条")
            if ipv6_items:
                parts.append(f"IPv6 解析 {len(ipv6_items)} 条")
            _log("STUN 代理已就绪(" + "，".join(parts) + f"，证书域={','.join(needed) or '-'})")
        return True, ""


def _stun_bin():
    arch = platform.machine().lower()
    if arch in ("aarch64", "arm64"):
        names = ("natmap-aarch64", "natmap")
    elif arch in ("x86_64", "amd64"):
        names = ("natmap-x86_64", "natmap")
    else:
        names = (f"natmap-{arch}", "natmap")
    for n in names:
        p = APP_DIR / "bin" / n
        if p.exists():
            return str(p)
    for n in names:
        p = Path("/usr/bin") / n
        if p.exists():
            return str(p)
    return str(APP_DIR / "bin" / names[0])


def _get_wan_ipv6_prefix_ignore():
    return ""


# ==================================================================
# STUN 服务器解析/探测(纯标准库, 避开 OpenClash fake-ip)
# ==================================================================
def _encode_qname(name):
    out = b""
    for part in name.strip(".").split("."):
        if part:
            out += bytes([len(part)]) + part.encode("ascii", "ignore")
    return out + b"\x00"


def _dns_read_name(data, off):
    labels = []
    jumped = False
    end = off
    while True:
        l = data[off]
        if l == 0:
            if not jumped:
                end = off + 1
            break
        if l & 0xC0 == 0xC0:
            if not jumped:
                end = off + 2
            off = ((l & 0x3F) << 8) | data[off + 1]
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + l].decode("ascii", "ignore"))
        off += 1 + l
    return ".".join(labels).lower(), end


def _resolve_a_dns(host, servers=("223.6.6.6", "223.5.5.5")):
    host = (host or "").strip().strip("[]")
    if not host:
        return []
    try:
        ipaddress.IPv4Address(host)
        return [host]
    except Exception:
        pass
    for server in servers:
        try:
            tid = random.randint(0, 65535)
            pkt = (
                struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
                + _encode_qname(host)
                + struct.pack("!HH", 1, 1)
            )
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2.5)
            try:
                s.sendto(pkt, (server, 53))
                data, _ = s.recvfrom(4096)
            finally:
                s.close()
            if len(data) < 12:
                continue
            _, _, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
            off = 12
            for _ in range(qd):
                _, off = _dns_read_name(data, off)
                off += 4
            ips = []
            for _ in range(an):
                _, off = _dns_read_name(data, off)
                rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rtype == 1 and rdlen == 4:
                    ips.append(socket.inet_ntoa(data[off:off + 4]))
                off += rdlen
            if ips:
                return ips
        except Exception:
            continue
    # 回退系统解析
    try:
        ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})
        return ips
    except Exception:
        return []


def _tcp_stun_probe(ip, port, timeout=3.5):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((ip, int(port)))
            s.sendall(struct.pack("!HHI", 0x0001, 0, 0x2112A442) + os.urandom(12))
            data = s.recv(128)
            return len(data) >= 20 and data[:2] == b"\x01\x01"
        finally:
            s.close()
    except Exception:
        return False


def _choose_stun(cfg):
    """解析并探测一个支持 TCP 的 STUN 服务器, 返回 (ip, port, host)"""
    st = cfg.get("settings") or {}
    cands = [{"host": st.get("stun_host") or "stun.nextcloud.com",
              "port": int(st.get("stun_port") or 3478)}]
    for x in st.get("stun_fallbacks") or []:
        if isinstance(x, dict) and x.get("host"):
            cands.append({"host": x["host"], "port": int(x.get("port") or 3478)})
    key = json.dumps(cands, sort_keys=True)
    with _lock:
        if _stun_cache.get("key") == key and time.time() - float(_stun_cache.get("ts") or 0) < 600:
            return tuple(_stun_cache["value"])
    last = None
    for c in cands:
        ips = _resolve_a_dns(c["host"])
        for ip in ips[:2]:
            if _tcp_stun_probe(ip, c["port"]):
                val = (ip, int(c["port"]), c["host"])
                with _lock:
                    _stun_cache["key"] = key
                    _stun_cache["ts"] = time.time()
                    _stun_cache["value"] = val
                return val
        if ips:
            last = (ips[0], int(c["port"]), c["host"])
    if last:
        return last
    raise RuntimeError("无法解析/连接 STUN 服务器")


# ==================================================================
# notify 脚本 + natmap 进程管理
# ==================================================================
_NOTIFY_SH = '''#!/bin/sh
# natmap notify: argv = public_addr public_port ip4p private_port protocol private_addr
# 用 private_port(即 natmap -b 绑定端口) 作为事件文件名, 后台按绑定端口找到对应规则
D="$(dirname "$0")/events"
mkdir -p "$D" 2>/dev/null
TMP="$D/${4}.tmp.$$"
printf '%s\\n' "$@" > "$TMP" 2>/dev/null || exit 0
mv "$TMP" "$D/${4}.event" 2>/dev/null || true
exit 0
'''


def _ensure_dirs():
    for d in (STUN_DIR, EVENTS_DIR, LOGS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    _load_cfg()
    _load_state()


def _ensure_notify_script():
    STUN_DIR.mkdir(parents=True, exist_ok=True)
    try:
        need = True
        if NOTIFY_SCRIPT.exists():
            need = NOTIFY_SCRIPT.read_text(encoding="utf-8") != _NOTIFY_SH
        if need:
            NOTIFY_SCRIPT.write_text(_NOTIFY_SH, encoding="utf-8")
        os.chmod(NOTIFY_SCRIPT, 0o755)
    except Exception as e:
        log.warning(f"写 notify 脚本失败: {e}")


def _pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
        cmd = Path(f"/proc/{int(pid)}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "replace")
        return "natmap" in cmd
    except Exception:
        return False


def _kill_pid(pid, timeout=3.0):
    if not pid:
        return
    try:
        os.kill(int(pid), 15)
    except Exception:
        return
    end = time.time() + timeout
    while time.time() < end:
        if not _pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(int(pid), 9)
    except Exception:
        pass


def _drop_socket_gid():
    """OpenClash 的 output 规则对 skgid=65534 直接 return; 以该 gid 运行 natmap,
    使 STUN/保活连接直连 WAN, 避免被 OpenClash 重定向代理导致映射端口错乱。"""
    try:
        os.setgid(65534)
        try:
            os.setgroups([65534])
        except Exception:
            pass
    except Exception:
        pass


def _other_tunnel_punching(tid=None):
    """是否还有其它规则处于初始打孔阶段(进程存活且尚未拿到公网映射)。"""
    with _lock:
        items = [(k, dict(v) if isinstance(v, dict) else {}) for k, v in _rt.items()]
    for k, rt in items:
        if tid is not None and k == tid:
            continue
        if rt.get("status") != "打孔中":
            continue
        if rt.get("public_ip") or rt.get("public_port"):
            continue
        if rt.get("pid"):
            return True
    return False


def _fw_reload_blocked():
    """打洞中或正在启动规则时, 延迟 firewall reload, 避免打断 natmap 初始打洞。"""
    if _start_tunnel_active:
        return True
    return _other_tunnel_punching()


def _reload_firewall(force=False):
    """统一入口重载防火墙。
    force=True: 启动规则前必须立即应用(此时调用方已确保没有其它规则在打洞);
    force=False: 若当前有规则打洞中则只标记 pending, 等打洞结束后由监控线程统一重载。
    """
    global _fw_reload_pending
    with _fw_reload_lock:
        if not force and _fw_reload_blocked():
            _fw_reload_pending = True
            return False
        _run(["/etc/init.d/firewall", "reload"], timeout=15)
        # 本次 reload 已把当前所有已提交的 UCI 规则一并应用, 之前积压的 pending 可以清除
        _fw_reload_pending = False
        return True


def _flush_deferred_firewall_reload():
    """打洞结束后由监控线程补做此前被延迟的防火墙重载。"""
    global _fw_reload_pending
    if not _fw_reload_pending:
        return False
    with _fw_reload_lock:
        if not _fw_reload_pending or _fw_reload_blocked():
            return False
        _run(["/etc/init.d/firewall", "reload"], timeout=15)
        _fw_reload_pending = False
        return True


def _restart_stuck_tunnel_if_needed(tunnel, rt, now=None):
    """打孔超时兜底: 进程存活但超过 STUN_PUNCH_TIMEOUT 仍未获取公网映射时杀掉等待监控重启。"""
    if not tunnel or not isinstance(rt, dict):
        return False
    if rt.get("status") != "打孔中" or rt.get("public_ip") or rt.get("public_port"):
        return False
    pid = rt.get("pid")
    started = float(rt.get("started_at") or 0)
    now = time.time() if now is None else now
    if not pid or not started or (now - started) < STUN_PUNCH_TIMEOUT:
        return False
    name = tunnel.get("remark") or tunnel.get("domain")
    try:
        _kill_pid(pid)
    except Exception:
        pass
    _rt_update(tunnel.get("id"), pid=0, status="重连中", started_at=0,
               next_start_at=int(now) + 3, last_error="打孔超时，自动重试")
    _save_state()
    _log(f"[{name}] 打孔超时({int(now - started)}秒未获取公网映射)，自动重启 natmap")
    return True


def _firewall_open(port):
    try:
        firewall_auto.auto_open_port(int(port), "tcp", prefix=STUN_FW_PREFIX)
        _reload_firewall(force=True)
        return True
    except Exception as e:
        log.warning(f"放行 STUN 绑定端口 {port} 失败: {e}")
        return False


def _firewall_close(port):
    try:
        ok = firewall_auto.auto_close_port(int(port), "tcp", prefix=STUN_FW_PREFIX)
        _reload_firewall(force=False)
        _log(f"回收防火墙放行端口 {port}/tcp: {'成功' if ok else '规则不存在'}")
        return ok
    except Exception as e:
        log.warning(f"回收 STUN 绑定端口 {port} 失败: {e}")
        _log(f"回收防火墙放行端口 {port}/tcp 失败: {e}")
        return False


def _sync_v6_firewall(cfg, reload=True):
    """IPv6 解析端口放行(独立前缀, 与 natmap 绑定端口区分; 使用 IPv6 独立外网端口)"""
    wanted = set()
    for t in cfg.get("tunnels") or []:
        if t.get("enabled") and t.get("ipv6_source"):
            try:
                p = int(t.get("ipv6_ext_port") or 0)
                if IPV6_EXT_PORT_MIN <= p <= IPV6_EXT_PORT_MAX:
                    wanted.add(p)
            except Exception:
                pass
    existing = set()
    try:
        for r in firewall_auto._list_rules():
            name = r.get("name") or ""
            if name.startswith(STUN_V6_FW_PREFIX):
                port_s = name[len(STUN_V6_FW_PREFIX):].split("-")[0]
                if port_s.isdigit():
                    existing.add(int(port_s))
    except Exception:
        pass
    changed = False
    for p in wanted - existing:
        try:
            firewall_auto.auto_open_port(p, "tcp", prefix=STUN_V6_FW_PREFIX)
            changed = True
        except Exception as e:
            log.warning(f"放行 IPv6 STUN 端口 {p} 失败: {e}")
    for p in existing - wanted:
        try:
            firewall_auto.auto_close_port(p, "tcp", prefix=STUN_V6_FW_PREFIX)
            changed = True
        except Exception:
            pass
    if changed and reload:
        _reload_firewall(force=False)


def _start_tunnel(cfg, tunnel):
    with _proc_lock:
        return _start_tunnel_unlocked(cfg, tunnel)


def _start_tunnel_unlocked(cfg, tunnel):
    global _start_tunnel_active
    tid = tunnel.get("id")
    if not tunnel.get("enabled"):
        return False
    # 二次确认: 防止监控线程拿着旧配置快照, 在规则已删除/停用后把进程重新拉起来
    cur = _load_cfg()
    cur_t = next((x for x in (cur.get("tunnels") or []) if x.get("id") == tid), None)
    if not cur_t or not cur_t.get("enabled"):
        return False
    tunnel = cur_t
    if not tunnel.get("enabled"):
        return False
    rt = _rt_get(tid)
    pid = rt.get("pid")
    if pid and _pid_alive(pid):
        return True
    # 启动排队: 同一时刻只允许一条规则进入初始打洞阶段, 避免连续启动时多次 firewall reload
    # 打断前一条 natmap 的打洞初始化, 导致进程存活但一直拿不到公网映射(卡“打孔中”)。
    if _other_tunnel_punching(tid):
        name = tunnel.get("remark") or tunnel.get("domain")
        if rt.get("status") != "等待启动":
            _log(f"[{name}] 已有规则正在打洞，排队等待启动")
        _rt_update(tid, pid=0, status="等待启动", last_error="",
                   next_start_at=int(time.time()) + 3)
        _save_state()
        return False
    _ensure_dirs()
    _ensure_notify_script()
    bin_path = _stun_bin()
    if not Path(bin_path).exists():
        _rt_update(tid, status="异常", last_error=f"natmap 程序不存在: {bin_path}", pid=0)
        _save_state()
        _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] natmap 程序不存在: {bin_path}")
        return False
    iface = _wan_iface(cfg)
    wan_ip = _wan_ipv4(iface)
    if not wan_ip:
        _rt_update(tid, status="等待网络", last_error=f"WAN 接口 {iface} 尚未就绪", pid=0)
        _overview_update(wan_iface=iface, wan_ipv4="")
        _save_state()
        return False
    if tunnel.get("ipv6_source"):
        try:
            _sync_v6_firewall(_load_cfg())
        except Exception as e:
            log.warning(f"IPv6 防火墙同步失败: {e}")
    try:
        stun_ip, stun_port, stun_host = _choose_stun(cfg)
    except Exception as e:
        _rt_update(tid, status="异常", last_error=str(e), pid=0)
        _save_state()
        _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] STUN 服务器不可用: {e}")
        return False
    http_keep = (cfg.get("settings") or {}).get("http_keepalive") or "223.6.6.6:80"
    keep = int((cfg.get("settings") or {}).get("keepalive") or 10)
    if tunnel.get("https") or tunnel.get("ipv6_source"):
        ok_https, err_https = _sync_https_proxy()
        if not ok_https:
            rt_now = _rt_get(tid)
            err_msg = err_https or "HTTPS/IPv6 代理未就绪"
            if rt_now.get("last_error") != err_msg:
                _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] {err_msg}")
            _rt_update(tid, status="等待证书/代理", last_error=err_msg, pid=0)
            _save_state()
            return False
    if tunnel.get("https"):
        cur2 = _load_cfg()
        t2 = next((x for x in (cur2.get("tunnels") or []) if x.get("id") == tid), None)
        tls_port = int((t2 or {}).get("tls_port") or 0)
        if not tls_port:
            _rt_update(tid, status="异常", last_error="HTTPS 代理端口未分配", pid=0)
            _save_state()
            return False
        target = "127.0.0.1"
        tport = tls_port
    else:
        target = str(tunnel.get("target_host") or "").strip().strip("[]")
        tport = int(tunnel.get("target_port") or 0)
    # 每次真正拉起 natmap 前重新分配本地绑定端口:
    # 编辑/重启规则时旧 natmap 刚被杀掉, 原绑定端口到保活地址的 conntrack/运营商 NAT 映射可能仍残留,
    # 复用同一源端口会导致新 natmap 卡在 SYN_SENT、无法监听和打孔; 换新端口可避免。
    old_port = int(tunnel.get("bind_port") or 0)
    cur_cfg = _load_cfg()
    cur_t = next((x for x in (cur_cfg.get("tunnels") or []) if x.get("id") == tid), None)
    if not cur_t or not cur_t.get("enabled"):
        return False
    try:
        new_port = _allocate_bind_port(cur_cfg, exclude_id=tid, avoid_ports=[old_port] if old_port else None)
    except Exception as e:
        _rt_update(tid, status="异常", last_error=f"绑定端口分配失败: {e}", pid=0)
        _save_state()
        return False
    cur_t["bind_port"] = new_port
    _save_cfg(cur_cfg)
    tunnel = cur_t
    cfg = cur_cfg
    if old_port and old_port != new_port:
        others = any(int(x.get("bind_port") or 0) == old_port for x in (cur_cfg.get("tunnels") or []))
        if not others:
            try:
                firewall_auto.auto_close_port(old_port, "tcp", prefix=STUN_FW_PREFIX)
            except Exception:
                pass
    port = new_port
    _start_tunnel_active = True
    try:
        _firewall_open(port)
        ev = EVENTS_DIR / f"{port}.event"
        try:
            ev.unlink()
        except Exception:
            pass
        if old_port and old_port != port:
            try:
                (EVENTS_DIR / f"{old_port}.event").unlink()
            except Exception:
                pass
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        log_path = LOGS_DIR / f"{tid}.log"
        cmd = [
            bin_path, "-4", "-i", wan_ip,
            "-s", f"{stun_ip}:{stun_port}",
            "-h", http_keep,
            "-k", str(keep),
            "-b", str(port),
            "-t", target,
            "-p", str(tport),
            "-e", str(NOTIFY_SCRIPT),
        ]
        try:
            out = open(log_path, "ab", buffering=0)
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.STDOUT,
                preexec_fn=_drop_socket_gid,
                start_new_session=True,
            )
            out.close()
        except Exception as e:
            _rt_update(tid, status="异常", last_error=f"启动 natmap 失败: {e}", pid=0)
            _save_state()
            _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] 启动 natmap 失败: {e}")
            return False
        _clear_public_mapping(
            tid,
            pid=proc.pid,
            status="打孔中",
            bind_port=port,
            target_host=target,
            target_port=tport,
            stun=f"{stun_host}:{stun_port} ({stun_ip})",
            started_at=int(time.time()),
            last_error="",
            next_start_at=0,
        )
        _overview_update(wan_iface=iface, wan_ipv4=wan_ip)
        _save_state()
        _log(
            f"[{tunnel.get('remark') or tunnel.get('domain')}] 启动 natmap "
            f"绑定端口={port} 目标={target}:{tport} STUN={stun_ip}:{stun_port} 保活={http_keep}"
        )
        return True
    finally:
        _start_tunnel_active = False


def _stop_tunnel(tunnel, close_fw=False, delete_kv=False):
    with _proc_lock:
        return _stop_tunnel_unlocked(tunnel, close_fw=close_fw, delete_kv=delete_kv)


def _stop_tunnel_unlocked(tunnel, close_fw=False, delete_kv=False):
    tid = tunnel.get("id")
    rt = _rt_get(tid)
    pid = rt.get("pid")
    if pid:
        _kill_pid(pid)
    port = int(rt.get("bind_port") or tunnel.get("bind_port") or 0)
    if port:
        try:
            (EVENTS_DIR / f"{port}.event").unlink()
        except Exception:
            pass
    _rt_update(tid, pid=0, status="已停止")
    _clear_public_mapping(tid)
    if close_fw and port:
        _firewall_close(port)
    if delete_kv:
        _delete_kv_for_tunnel(tunnel)
    _save_state()


# ==================================================================
# Cloudflare 同步
# ==================================================================
def _cf_ready(cfg):
    c = cfg.get("cloudflare") or {}
    return bool(c.get("token") and c.get("zone_id") and c.get("account_id") and c.get("kv_namespace_id"))


def _cf_ctx(cfg):
    c = cfg.get("cloudflare") or {}
    return (
        c.get("token") or "",
        c.get("zone_id") or "",
        c.get("account_id") or "",
        c.get("kv_namespace_id") or "",
        c.get("go_domain") or cf.stun_domain_for_zone(c.get("zone_name")),
    )


def _relay_domains(domain, zone_name):
    """由入口域名推导该规则专属的中转域名: (IPv4中转, IPv6中转)"""
    z = (zone_name or "").strip().lower().strip(".")
    d = (domain or "").strip().lower().strip(".")
    if not z:
        return "", ""
    if d == z:
        prefix = "root"
    elif d.endswith("." + z):
        prefix = d[:-(len(z) + 1)].replace(".", "")
    else:
        prefix = d.split(".")[0]
    if not prefix:
        prefix = "root"
    return f"{prefix}ipv4.{z}", f"{prefix}ipv6.{z}"


def _tunnel_relay_domains(tunnel, cfg):
    c = cfg.get("cloudflare") or {}
    return _relay_domains(tunnel.get("domain"), c.get("zone_name") or "")


def _cert_paths_for_domain(domain):
    d = (domain or "").strip().lower().strip(".")
    return CERT_OUT_DIR / f"{d}.crt", CERT_OUT_DIR / f"{d}.key"


def _kv_value_for(tunnel, rt):
    with _lock:
        c = (_cfg or {}).get("cloudflare") or {}
        zone = c.get("zone_name") or ""
    v4_relay, v6_relay = _relay_domains(tunnel.get("domain"), zone)
    ipv6_host = ""
    if tunnel.get("ipv6_source"):
        ip6 = rt.get("ipv6") or _resolve_tunnel_ipv6(tunnel)
        if ip6:
            ipv6_host = v6_relay
    ext_port = int(tunnel.get("ipv6_ext_port") or 0) or int(tunnel.get("target_port") or 0)
    return {
        "active": True,
        "port": int(rt.get("public_port") or 0),
        "scheme": "https" if tunnel.get("https") else "http",
        "entry_port": _tunnel_entry_port(tunnel),
        "target_host": v4_relay,
        "ipv4_host": v4_relay,
        "ip": rt.get("public_ip") or "",
        "ipv6_host": ipv6_host,
        "ipv6_port": ext_port if ipv6_host else 0,
        "ipv6_scheme": "https" if tunnel.get("https") else "http",
        "updated_at": int(rt.get("last_change") or time.time()),
    }


def _kv_put_for_tunnel(token, acct, ns_id, tunnel, rt):
    """写入按入口端口区分的 KV, 并在旧通用 key 属于同一默认端口时清理旧 key"""
    domain = tunnel.get("domain")
    ep = _tunnel_entry_port(tunnel)
    val = _kv_value_for(tunnel, rt)
    cf.kv_put(token, acct, ns_id, cf.tunnel_kv_key(domain, ep), val)
    try:
        legacy_key = cf.tunnel_kv_key(domain)
        raw = cf.kv_get(token, acct, ns_id, legacy_key)
        if raw:
            try:
                lc = json.loads(raw)
            except Exception:
                lc = {}
            legacy_default = 443 if (lc or {}).get("scheme") == "https" else 80
            if int(ep) == legacy_default:
                cf.kv_delete(token, acct, ns_id, legacy_key)
    except Exception:
        pass


def _delete_kv_for_tunnel(tunnel, delete_legacy=False):
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        return
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    domain = tunnel.get("domain")
    ep = _tunnel_entry_port(tunnel)
    try:
        cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(domain, ep))
        if delete_legacy:
            cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(domain))
    except Exception as e:
        log.warning(f"删除 KV 失败: {e}")


def _cleanup_ipv6_record_if_unused(cfg=None):
    """没有任何启用的 IPv6 解析规则时, 清理 ipv6.<zone> 托管 AAAA 记录"""
    cfg = cfg or _load_cfg()
    if any(t.get("enabled") and t.get("ipv6_source") for t in (cfg.get("tunnels") or [])):
        return
    if not _cf_ready(cfg):
        return
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    zone = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    v6dom = (cfg.get("cloudflare") or {}).get("ipv6_domain") or cf.ipv6_domain_for_zone(zone)
    if v6dom:
        deleted = cf.delete_managed_record(token, zone_id, v6dom, "AAAA")
        if deleted:
            _log(f"未启用 IPv6 解析规则, 已清理 {v6dom} AAAA 记录")


def _update_cloudflare_for_tunnel(tunnel, rt, force=False):
    """将当前映射同步到 Cloudflare: go A 记录 + IPv6 AAAA(如启用) + KV 当前端口/协议"""
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        _rt_update(tunnel["id"], status="未配置 Cloudflare", last_error="Cloudflare 未配置")
        _save_state()
        return False
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    public_ip = (rt.get("public_ip") or "").strip()
    public_port = int(rt.get("public_port") or 0)
    if not public_ip or not public_port:
        return False
    tid = tunnel["id"]
    name = tunnel.get("remark") or tunnel.get("domain")
    zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    v4_relay, v6_relay = _relay_domains(tunnel.get("domain"), zone_name)
    try:
        with _sync_lock:
            if v4_relay:
                changed = cf.ensure_go_record(token, zone_id, public_ip, v4_relay)
                if changed:
                    _log(f"[{name}] 更新 {v4_relay} A 记录 -> {public_ip}")
            if tunnel.get("ipv6_source"):
                ip6 = _resolve_tunnel_ipv6(tunnel)
                if ip6 and v6_relay:
                    changed6 = cf.ensure_ipv6_record(token, zone_id, ip6, v6_relay)
                    if changed6:
                        _log(f"[{name}] 更新 {v6_relay} AAAA 记录 -> {ip6}")
                    _rt_update(tid, ipv6=ip6, ipv6_error="", ipv6_synced_ip=ip6, ipv6_synced_domain=v6_relay)
                    rt = _rt_get(tid)
                else:
                    rt_old = _rt_get(tid)
                    if rt_old.get("ipv6_error") != "IPv6 地址解析为空":
                        _log(f"[{name}] IPv6 地址解析为空, 暂不更新 {v6_relay or 'IPv6解析域名'}")
                    _rt_update(tid, ipv6_error="IPv6 地址解析为空")
                    rt = _rt_get(tid)
            _kv_put_for_tunnel(token, acct, ns_id, tunnel, rt)
            now = int(time.time())
            _rt_update(
                tid,
                last_sync=now,
                sync_error="",
                status="运行中",
                last_error="",
                next_retry_at=0,
                kv_port=public_port,
            )
            _overview_update(public_ip=public_ip)
            _save_state()
            scheme = "https" if tunnel.get("https") else "http"
            _log(
                f"[{name}] 已同步 Cloudflare: {public_ip}:{public_port} "
                f"-> {scheme}://{tunnel.get('domain')}/"
            )
            return True
    except Exception as e:
        _rt_update(
            tid,
            status="未同步（重试中）",
            sync_error=str(e),
            last_error=str(e),
            next_retry_at=int(time.time()) + 5,
        )
        _save_state()
        _log(f"[{name}] 更新 Cloudflare 失败: {e}")
        return False


def _sync_tunnel_ipv6(tunnel):
    """实时解析规则 IPv6 来源并同步运行态 / Cloudflare AAAA / KV。
    参考 DDNS 的地址变化检测: 每轮直接读取最新地址, 变化立即更新。
    返回当前 IPv6(解析不到返回空串)。"""
    tid = tunnel.get("id")
    if not tid or not tunnel.get("ipv6_source"):
        return ""
    name = tunnel.get("remark") or tunnel.get("domain")
    rt = _rt_get(tid)
    old_ip = (rt.get("ipv6") or "").strip()
    ip6 = _resolve_tunnel_ipv6(tunnel)
    if not ip6:
        msg = "IPv6 地址解析为空"
        if rt.get("ipv6_error") != msg:
            _rt_update(tid, ipv6_error=msg)
            _save_state()
            _log(f"[{name}] {msg}")
        return ""
    changed = old_ip.lower() != ip6.lower()
    if changed:
        _rt_update(tid, ipv6=ip6, ipv6_error="")
        _save_state()
        if old_ip:
            _log(f"[{name}] 检测到 IPv6 地址变化: {old_ip} -> {ip6}")
        else:
            _log(f"[{name}] IPv6 解析地址: {ip6}")
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        return ip6
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    v4dom, v6dom = _relay_domains(tunnel.get("domain"), zone_name)
    if not v6dom:
        return ip6
    if not tunnel.get("ipv6_ext_port"):
        try:
            _ensure_tunnel_ipv6_port(tunnel, cfg, ip6)
            _save_cfg(cfg)
        except Exception as e:
            log.warning(f"分配 IPv6 外网端口失败: {e}")
    rt = _rt_get(tid)
    synced_ip = (rt.get("ipv6_synced_ip") or "").strip()
    synced_dom = (rt.get("ipv6_synced_domain") or "").strip().lower()
    need_cf = (
        changed or bool(rt.get("ipv6_error"))
        or synced_ip.lower() != ip6.lower()
        or synced_dom != v6dom.lower()
    )
    if not need_cf:
        return ip6
    now = int(time.time())
    if not changed and now < int(rt.get("ipv6_next_retry_at") or 0):
        return ip6
    try:
        with _sync_lock:
            changed6 = cf.ensure_ipv6_record(token, zone_id, ip6, v6dom)
            if changed6:
                _log(f"[{name}] 更新 {v6dom} AAAA 记录 -> {ip6}")
            rt2 = _rt_get(tid)
            if rt2.get("public_ip") and rt2.get("public_port"):
                _kv_put_for_tunnel(token, acct, ns_id, tunnel, rt2)
            _rt_update(tid, ipv6=ip6, ipv6_error="", ipv6_synced_ip=ip6, ipv6_synced_domain=v6dom, ipv6_next_retry_at=0)
    except Exception as e:
        err = f"更新 AAAA 失败: {e}"
        if rt.get("ipv6_error") != err:
            _log(f"[{name}] 更新 {v6dom} AAAA 失败: {e}")
        _rt_update(tid, ipv6_error=err, ipv6_next_retry_at=now + 15)
        log.warning(f"IPv6 地址同步 Cloudflare 失败 {tunnel.get('domain')}: {e}")
    _save_state()
    return ip6


def _provision_tunnel_async(tid, overwrite_dns=False):
    """新增规则的后台配置: Cloudflare 入口 DNS + Worker 路由, 完成后启动隧道。
    失败时记录规则状态并设置重试时间, 由监控线程继续重试。"""
    try:
        cfg = _load_cfg()
        tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
        if not tunnel:
            return
        name = tunnel.get("remark") or tunnel.get("domain")
        domain = _norm_domain(tunnel.get("domain"))
        if not _cf_ready(cfg):
            _rt_update(tid, status="未配置 Cloudflare", last_error="Cloudflare 未配置",
                       cf_entry_ready=False, next_start_at=int(time.time()) + 30)
            _save_state()
            return
        token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
        try:
            with _sync_lock:
                # 入口域名必须由 Cloudflare 代理占位 A 接管: 强制覆盖已有 DNS 记录(如旧 DDNS 残留 AAAA)
                cf.ensure_entry_dns(token, zone_id, domain, overwrite=True)
                cf.ensure_worker_route(token, zone_id, domain)
        except Exception as e:
            err = str(e) or "Cloudflare 入口配置失败"
            if isinstance(e, cf.DnsConflict):
                err += "；处理冲突记录后会自动重试"
            rt_old = _rt_get(tid)
            if rt_old.get("last_error") != err:
                _log(f"[{name}] Cloudflare 入口配置失败: {err}")
            _rt_update(tid, status="异常", last_error=err, cf_entry_ready=False,
                       next_start_at=int(time.time()) + 30)
            _save_state()
            return
        cfg = _load_cfg()
        tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
        if not tunnel:
            # 配置期间规则已被删除: 没有其他规则共用该域名时才清理入口
            cur_cfg = _load_cfg()
            shared = any(_norm_domain(x.get("domain")) == domain for x in (cur_cfg.get("tunnels") or []))
            if not shared:
                try:
                    with _sync_lock:
                        cf.delete_entry_dns(token, zone_id, domain)
                        cf.delete_worker_route(token, zone_id, domain)
                except Exception:
                    pass
            _cleanup_relay_dns_for_rule(token, zone_id, cur_cfg, domain)
            return
        _rt_update(tid, cf_entry_ready=True, status="等待启动", last_error="", next_start_at=0)
        _save_state()
        if not tunnel.get("enabled"):
            _rt_update(tid, status="已停止")
            _save_state()
            try:
                _sync_v6_firewall(cfg, reload=True)
            except Exception:
                pass
            return
        try:
            _sync_v6_firewall(cfg, reload=True)
        except Exception as e:
            log.warning(f"IPv6 防火墙同步失败: {e}")
        _start_tunnel(cfg, tunnel)
    except Exception as e:
        log.warning(f"后台配置打洞规则异常 {tid}: {e}")
        _rt_update(tid, status="异常", last_error=f"后台配置异常: {e}", cf_entry_ready=False,
                   next_start_at=int(time.time()) + 30)
        _save_state()
    finally:
        with _lock:
            _provisioning_ids.discard(tid)


def _apply_tunnel_update_async(tid, old, need_restart=False, overwrite_dns=False):
    """编辑规则的后台应用: 入口变更/DNS清理/KV迁移/防火墙/代理/natmap 重启。"""
    try:
        cfg = _load_cfg()
        tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
        if not tunnel:
            return
        name = tunnel.get("remark") or tunnel.get("domain")
        old = old or {}
        old_domain = _norm_domain(old.get("domain"))
        old_ep = _tunnel_entry_port(old)
        domain = _norm_domain(tunnel.get("domain"))
        ep = _tunnel_entry_port(tunnel)
        if not _cf_ready(cfg):
            _rt_update(tid, status="未配置 Cloudflare", last_error="Cloudflare 未配置",
                       cf_entry_ready=False, next_start_at=int(time.time()) + 30)
            _save_state()
            return
        token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
        zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
        if old_domain != domain:
            # 域名已变更: 旧中转域名不再被任何规则使用则立即删除其自动证书(含本机文件)
            if old_domain:
                try:
                    _cleanup_stun_certs_for_rule(cfg, old_domain)
                except Exception as e:
                    log.warning(f"[{name}] 清理旧域名证书失败 {old_domain}: {e}")
            try:
                with _sync_lock:
                    # 入口域名必须由 Cloudflare 代理占位 A 接管: 强制覆盖已有 DNS 记录
                    cf.ensure_entry_dns(token, zone_id, domain, overwrite=True)
                    cf.ensure_worker_route(token, zone_id, domain)
            except Exception as e:
                err = str(e) or "Cloudflare 入口配置失败"
                if isinstance(e, cf.DnsConflict):
                    err += "；处理冲突记录后会自动重试"
                rt_old = _rt_get(tid)
                if rt_old.get("last_error") != err:
                    _log(f"[{name}] Cloudflare 入口配置失败: {err}")
                _rt_update(tid, status="异常", last_error=err, cf_entry_ready=False,
                           next_start_at=int(time.time()) + 30)
                _save_state()
                return
            others_same_old = any(
                x.get("id") != tid and _norm_domain(x.get("domain")) == old_domain
                for x in (cfg.get("tunnels") or [])
            )
            try:
                with _sync_lock:
                    if old_domain:
                        cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(old_domain, old_ep))
                        if not others_same_old:
                            cf.delete_entry_dns(token, zone_id, old_domain)
                            cf.delete_worker_route(token, zone_id, old_domain)
                            cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(old_domain))
            except Exception as e:
                log.warning(f"清理旧入口失败 {old_domain}: {e}")
            if old_domain:
                _cleanup_relay_dns_for_rule(token, zone_id, cfg, old_domain)
            # 立即为新域名的中转域名注册并后台签发/下载证书, 不等监控轮询节流
            if tunnel.get("enabled") and tunnel.get("https") and token and zone_name:
                try:
                    _ensure_stun_certs(token, zone_name)
                except Exception as e:
                    log.warning(f"[{name}] 触发新域名证书签发失败 {domain}: {e}")
        elif old_ep != ep:
            try:
                with _sync_lock:
                    cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(domain, old_ep))
            except Exception as e:
                log.warning(f"清理旧入口 KV 失败 {domain}:{old_ep}: {e}")
        if old_domain == domain:
            _cleanup_relay_dns_for_rule(token, zone_id, cfg, domain)

        if not tunnel.get("enabled"):
            port = int(tunnel.get("bind_port") or 0)
            if port:
                try:
                    _firewall_close(port)
                except Exception:
                    pass
            try:
                _delete_kv_for_tunnel(tunnel)
            except Exception:
                pass
            _rt_update(tid, status="已停止", cf_entry_ready=True, last_error="", next_start_at=0)
            _save_state()
            try:
                _sync_v6_firewall(cfg, reload=True)
            except Exception as e:
                log.warning(f"IPv6 防火墙同步失败: {e}")
            try:
                _cleanup_ipv6_record_if_unused(cfg)
            except Exception:
                pass
            try:
                _sync_https_proxy()
            except Exception as e:
                log.warning(f"HTTPS 代理同步异常: {e}")
            return

        _rt_update(tid, cf_entry_ready=True, status="配置中", last_error="", next_start_at=0)
        _save_state()
        try:
            _sync_v6_firewall(cfg, reload=True)
        except Exception as e:
            log.warning(f"IPv6 防火墙同步失败: {e}")
        rt = _rt_get(tid)
        try:
            _sync_https_proxy()
        except Exception as e:
            log.warning(f"HTTPS 代理同步异常: {e}")
        started = bool(rt.get("pid") and _pid_alive(rt.get("pid")))
        if need_restart:
            started = _start_tunnel(cfg, tunnel)
        elif not started:
            started = _start_tunnel(cfg, tunnel)
        if started:
            rt2 = _rt_get(tid)
            if rt2.get("public_ip") and rt2.get("public_port"):
                try:
                    _update_cloudflare_for_tunnel(tunnel, rt2, force=True)
                except Exception as e:
                    log.warning(f"编辑规则同步 Cloudflare 失败: {e}")
    except Exception as e:
        log.warning(f"后台应用打洞规则编辑异常 {tid}: {e}")
        _rt_update(tid, status="异常", last_error=f"后台配置异常: {e}", next_start_at=int(time.time()) + 30)
        _save_state()
    finally:
        with _lock:
            _provisioning_ids.discard(tid)


def _apply_event(tunnel, args):
    tid = tunnel["id"]
    name = tunnel.get("remark") or tunnel.get("domain")
    try:
        pub_ip = args[0].strip()
        pub_port = int(args[1])
        ip4p = args[2].strip() if len(args) > 2 else ""
        if not pub_ip or not (1 <= pub_port <= 65535):
            return
    except Exception:
        return
    now = int(time.time())
    rt = _rt_get(tid)
    old_ip, old_port = rt.get("public_ip"), rt.get("public_port")
    _rt_update(
        tid,
        public_ip=pub_ip,
        public_port=pub_port,
        ip4p=ip4p,
        last_change=now,
        status="更新 Cloudflare",
    )
    _overview_update(public_ip=pub_ip)
    if old_ip != pub_ip or old_port != pub_port:
        _log(
            f"[{name}] 获取公网映射: {pub_ip}:{pub_port}"
            + (f" (原 {old_ip}:{old_port})" if old_ip or old_port else "")
        )
    _save_state()
    _update_cloudflare_for_tunnel(tunnel, _rt_get(tid), force=True)


# ==================================================================
# 后台监控
# ==================================================================
def _process_events(cfg):
    if not EVENTS_DIR.exists():
        return
    tunnels = cfg.get("tunnels") or []
    by_port = {}
    for t in tunnels:
        try:
            p = int(t.get("bind_port") or 0)
            if p:
                by_port[p] = t
        except Exception:
            pass
    for f in EVENTS_DIR.glob("*.event"):
        try:
            raw = f.read_text(encoding="utf-8", errors="replace").splitlines()
            if not raw:
                f.unlink(missing_ok=True)
                continue
            try:
                p = int(f.stem)
            except Exception:
                f.unlink(missing_ok=True)
                continue
            t = by_port.get(p)
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass
            if t and t.get("enabled"):
                _apply_event(t, raw)
        except Exception as e:
            log.warning(f"处理 natmap 事件失败 {f}: {e}")


def _parse_ts(s):
    try:
        return time.mktime(time.strptime(s, "%Y-%m-%d %H:%M:%S"))
    except Exception:
        return 0


def _cleanup_stale_runtime(cfg):
    """清理配置里已不存在的旧运行态/孤儿 natmap 进程"""
    ids = {t.get("id") for t in (cfg.get("tunnels") or [])}
    cur_ports = set()
    for t in cfg.get("tunnels") or []:
        try:
            cur_ports.add(int(t.get("bind_port") or 0))
        except Exception:
            pass
    with _lock:
        stale = [k for k in list(_rt.keys()) if k not in ids]
    if not stale:
        return
    for tid in stale:
        rt = _rt_get(tid)
        pid = rt.get("pid")
        if pid and _pid_alive(pid):
            _kill_pid(pid)
        port = int(rt.get("bind_port") or 0)
        if port and port not in cur_ports:
            _firewall_close(port)
        with _lock:
            _rt.pop(tid, None)
    _save_state()
    _log(f"清理已删除规则的残留运行态: {len(stale)} 项")


def _monitor_tick():
    global _last_wan_check, _last_reconcile, _last_https_check, _last_health_check
    _ensure_dirs()
    _ensure_notify_script()
    cfg = _load_cfg()
    now = time.time()
    _cleanup_stale_runtime(cfg)
    # IPv6 解析实时更新 + HTTPS 本地 TLS 代理存活/证书更新守护(5s)
    if now - _last_https_check >= 5:
        _last_https_check = now
        # 老规则迁移: 确保 IPv6 解析规则已有独立外网端口(55000-65535)
        v6_port_changed = False
        for t in cfg.get("tunnels") or []:
            if t.get("enabled") and t.get("ipv6_source"):
                try:
                    p = int(t.get("ipv6_ext_port") or 0)
                    if not (IPV6_EXT_PORT_MIN <= p <= IPV6_EXT_PORT_MAX):
                        _ensure_tunnel_ipv6_port(t, cfg)
                        v6_port_changed = True
                except Exception as e:
                    log.warning(f"分配 IPv6 外网端口失败: {e}")
        if v6_port_changed:
            cfg = _save_cfg(cfg) or cfg
            try:
                _sync_v6_firewall(cfg, reload=True)
            except Exception as e:
                log.warning(f"IPv6 防火墙同步失败: {e}")
        # 参考 DDNS 的地址变化检测: 每次直接读取最新 IPv6, 变化后立即更新 AAAA/KV/本地代理
        for t in cfg.get("tunnels") or []:
            if t.get("enabled") and t.get("ipv6_source"):
                try:
                    _sync_tunnel_ipv6(t)
                except Exception as e:
                    log.warning(f"IPv6 地址同步异常: {e}")
        try:
            _sync_https_proxy()
        except Exception as e:
            log.warning(f"HTTPS 代理同步异常: {e}")

    # 1. WAN 接口/IP 变化检测(5s)
    if now - _last_wan_check >= 5:
        _last_wan_check = now
        iface = _wan_iface(cfg)
        wan_ip = _wan_ipv4(iface)
        with _lock:
            old_iface = _overview.get("wan_iface")
            old_wan = _overview.get("wan_ipv4")
        if wan_ip != old_wan or iface != old_iface:
            _overview_update(wan_iface=iface, wan_ipv4=wan_ip)
            if old_wan and wan_ip != old_wan:
                count = _reset_tunnels_for_wan_change(cfg, now)
                _log(f"检测到 WAN IPv4 变化: {old_wan} -> {wan_ip}，重启所有打洞规则({count} 条)")
                _overview_update(last_wan_change=int(now))
                _save_state()
            else:
                _save_state()

    # 2. 进程守护 + 事件处理
    for t in cfg.get("tunnels") or []:
        if not t.get("enabled"):
            rt = _rt_get(t.get("id"))
            if rt.get("pid"):
                _stop_tunnel(t)
            continue
        tid = t.get("id")
        rt = _rt_get(tid)
        # 后台配置/编辑应用进行中时, 暂不接管该规则
        with _lock:
            if tid in _provisioning_ids:
                continue
        # 新增规则的后台配置(Cloudflare 入口 DNS/Worker 路由)尚未完成时, 不启动 natmap
        if rt.get("cf_entry_ready") is False:
            if now >= float(rt.get("next_start_at") or 0):
                with _lock:
                    can = tid not in _provisioning_ids
                    if can:
                        _provisioning_ids.add(tid)
                if can:
                    threading.Thread(
                        target=_provision_tunnel_async, args=(tid, False),
                        daemon=True, name=f"stun-provision-{tid}"
                    ).start()
            continue
        # 打孔超时兜底: natmap 进程存活但长时间拿不到公网映射时自动重启
        if _restart_stuck_tunnel_if_needed(t, rt, now):
            continue
        pid = rt.get("pid")
        if not (pid and _pid_alive(pid)):
            if rt.get("pid"):
                _rt_update(tid, pid=0, status="重连中")
                _save_state()
            if now >= float(rt.get("next_start_at") or 0):
                ok = _start_tunnel(cfg, t)
                if not ok:
                    _rt_update(tid, next_start_at=int(time.time()) + 5)
                    _save_state()
    _process_events(cfg)
    # 打洞结束后补做此前被延迟的 firewall reload(新增 IPv6 端口等)
    try:
        _flush_deferred_firewall_reload()
    except Exception as e:
        log.warning(f"延迟防火墙重载失败: {e}")

    # 2.5 可用性健康检查(10s): 内网目标/本地监听/HTTPS与IPv6代理监听/Cloudflare同步
    if now - _last_health_check >= 10:
        _last_health_check = now
        for t in cfg.get("tunnels") or []:
            tid = t.get("id")
            if not tid:
                continue
            with _lock:
                if tid in _provisioning_ids:
                    continue
            try:
                natmap_bad = _health_check_tunnel(t, _rt_get(tid))
                _restart_unhealthy_tunnel_if_needed(t, _rt_get(tid), natmap_bad, now)
            except Exception as e:
                log.warning(f"规则健康检查异常 {tid}: {e}")
        _save_state()

    # 3. 重试 Cloudflare 同步(失败重试)
    cfg = _load_cfg()
    for t in cfg.get("tunnels") or []:
        if not t.get("enabled"):
            continue
        tid = t.get("id")
        rt = _rt_get(tid)
        if rt.get("public_ip") and rt.get("public_port") and rt.get("sync_error"):
            if now >= float(rt.get("next_retry_at") or 0):
                _update_cloudflare_for_tunnel(t, rt, force=True)

    # 4. 定时对账(60s): 检查 go A / KV 是否漂移
    if now - _last_reconcile >= 60:
        _last_reconcile = now
        try:
            _reconcile_cloudflare()
        except Exception as e:
            log.warning(f"STUN 对账失败: {e}")
        _overview_update(last_reconcile=int(now))
        _save_state()


def _reconcile_cloudflare():
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        return
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    tunnels = [t for t in (cfg.get("tunnels") or []) if t.get("enabled")]
    if not tunnels:
        return
    zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    for t in tunnels:
        rt = _rt_get(t.get("id"))
        v4_relay, v6_relay = _relay_domains(t.get("domain"), zone_name)
        public_ip = (rt.get("public_ip") or "").strip()
        if public_ip and v4_relay:
            try:
                changed = cf.ensure_go_record(token, zone_id, public_ip, v4_relay)
                if changed:
                    _log(f"对账修正 {v4_relay} A 记录 -> {public_ip}")
            except Exception as e:
                log.warning(f"对账更新 {v4_relay} A 失败: {e}")
        if t.get("ipv6_source"):
            ip6 = _resolve_tunnel_ipv6(t)
            if ip6 and v6_relay:
                try:
                    changed6 = cf.ensure_ipv6_record(token, zone_id, ip6, v6_relay)
                    if changed6:
                        _log(f"对账修正 {v6_relay} AAAA 记录 -> {ip6}")
                    _rt_update(t.get("id"), ipv6=ip6, ipv6_error="", ipv6_synced_ip=ip6, ipv6_synced_domain=v6_relay)
                    rt = _rt_get(t.get("id"))
                except Exception as e:
                    log.warning(f"对账 IPv6 AAAA 失败 {t.get('domain')}: {e}")
            else:
                _rt_update(t.get("id"), ipv6_error="IPv6 地址解析为空")
                rt = _rt_get(t.get("id"))
        if not (rt.get("public_port") and rt.get("public_ip")):
            continue
        expected = _kv_value_for(t, rt)
        key = cf.tunnel_kv_key(t.get("domain"), _tunnel_entry_port(t))
        try:
            raw = cf.kv_get(token, acct, ns_id, key)
            actual = None
            if raw:
                try:
                    actual = json.loads(raw)
                except Exception:
                    actual = None
            changed_kv = False
            if not actual:
                changed_kv = True
            else:
                if actual.get("active") is not True:
                    changed_kv = True
                for field in ("port", "scheme", "entry_port", "ipv4_host", "ipv6_host", "ipv6_port", "ipv6_scheme"):
                    if actual.get(field) != expected.get(field):
                        changed_kv = True
                        break
            if changed_kv:
                _kv_put_for_tunnel(token, acct, ns_id, t, rt)
                _log(f"[{t.get('remark') or t.get('domain')}] 对账修正 KV 配置 -> {expected.get('port')}")
        except Exception as e:
            log.warning(f"对账 KV 失败 {t.get('domain')}: {e}")
        rt_now = _rt_get(t.get("id"))
        if (
            rt_now.get("pid") and _pid_alive(rt_now.get("pid"))
            and rt_now.get("public_ip") and rt_now.get("public_port")
            and not rt_now.get("last_error") and not rt_now.get("sync_error")
            and rt_now.get("status") in ("打孔中", "配置中", "等待启动", "更新 Cloudflare")
        ):
            _rt_update(t.get("id"), status="运行中", last_error="", sync_error="")
            _save_state()


def _monitor_loop():
    _overview_update(monitor="运行中")
    while True:
        try:
            _monitor_tick()
        except Exception as e:
            log.warning(f"STUN 监控循环异常: {e}")
        time.sleep(2)


def start_monitor():
    global _monitor_started, _monitor_thread
    if _monitor_started:
        return
    _ensure_dirs()
    _monitor_started = True
    _monitor_thread = threading.Thread(target=_monitor_loop, name="xiaobu-stun-monitor", daemon=True)
    _monitor_thread.start()
    _log("STUN 打洞后台监控已启动")


# ==================================================================
# HTTP API
# ==================================================================
class CfIn(BaseModel):
    token: str = ""
    zone_id: str = ""


class TunnelIn(BaseModel):
    domain: str
    target_host: str
    target_port: int
    remark: str = ""
    https: bool = False
    enabled: bool = True
    overwrite_dns: bool = False
    entry_port: int = 0
    # IPv6 解析(DDNS), 参考 DDNS 的 IPv6 来源实现
    ipv6_source: str = ""
    ipv6_iface: str = ""
    ipv6_index: int = -1
    ipv6_item_id: str = ""
    ipv6: str = ""


def _norm_domain(v):
    v = (v or "").strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = v.split("/")[0].split(":")[0].strip(".")
    return v


def _valid_domain(v):
    if not v or len(v) > 253:
        return False
    return bool(re.match(r"^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$", v))


def _conflict_domain(domain):
    return (domain or "").strip().lower().strip(".")


def _stun_domain_in_use(domain, exclude_id=None):
    """域名是否已被公网穿透规则占用(含入口域名与 ipv4/ipv6 中转域名), 供其他功能互斥检查调用"""
    d = _conflict_domain(domain)
    if not d:
        return False
    cfg = _load_cfg()
    zone = ((cfg.get("cloudflare") or {}).get("zone_name") or "")
    for t in (cfg.get("tunnels") or []):
        if exclude_id and t.get("id") == exclude_id:
            continue
        td = _conflict_domain(t.get("domain"))
        if td == d:
            return True
        v4, v6 = _relay_domains(td, zone)
        if d in (v4, v6):
            return True
    return False


def _other_source_domain_conflict(domain):
    """返回域名冲突的来源名(DDNS / 端口转发 / 反向代理), 无冲突返回空串"""
    d = _conflict_domain(domain)
    if not d:
        return ""
    try:
        from . import ddns as ddns_mod
        if ddns_mod.ddns_domain_in_use(d):
            return "DDNS"
    except Exception as e:
        log.warning(f"检查 DDNS 域名冲突失败: {e}")
    try:
        from . import port_forward as pf_mod
        if pf_mod.portfwd_domain_in_use(d):
            return "端口转发"
    except Exception as e:
        log.warning(f"检查端口转发域名冲突失败: {e}")
    try:
        from . import reverse_proxy as rp_mod
        if rp_mod.rp_domain_in_use(d):
            return "反向代理"
    except Exception as e:
        log.warning(f"检查反向代理域名冲突失败: {e}")
    return ""


def _reserved_stun_domain(domain, zone_name):
    """stun / ipv6 子域保留给直连入口, 不能作为打洞规则入口"""
    z = (zone_name or "").strip().lower().strip(".")
    d = _norm_domain(domain)
    if not z:
        return False
    if d in (f"stun.{z}", f"ipv6.{z}"):
        return True
    if d.endswith("." + z):
        prefix = d[:-(len(z) + 1)]
        if prefix.split(".")[0] in ("stun", "ipv6"):
            return True
    return False


def _norm_ipv6_tunnel_fields(body):
    src = (getattr(body, "ipv6_source", "") or "").strip().lower()
    if src not in ("", "wan", "iface", "item", "manual"):
        src = ""
    fields = {
        "ipv6_source": src,
        "ipv6_iface": (getattr(body, "ipv6_iface", "") or "").strip() if src == "iface" else "",
        "ipv6_index": int(getattr(body, "ipv6_index", -1) if getattr(body, "ipv6_index", -1) is not None else -1) if src == "iface" else -1,
        "ipv6_item_id": (getattr(body, "ipv6_item_id", "") or "").strip() if src == "item" else "",
        "ipv6": (getattr(body, "ipv6", "") or "").strip() if src == "manual" else "",
    }
    return src, fields


def _validate_ipv6_tunnel(body, cfg, tid=None):
    """校验 IPv6 解析配置并返回 (ok, message, fields, ip6)"""
    zone = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    dom = _norm_domain(getattr(body, "domain", ""))
    r4, r6 = _relay_domains(dom, zone)
    src, fields = _norm_ipv6_tunnel_fields(body)
    if not src:
        return True, "", fields, ""
    ip6 = _resolve_tunnel_ipv6(fields)
    if not ip6:
        return False, "IPv6 解析来源取不到公网 IPv6 地址，请检查 IPv6 来源选择", fields, ""
    # 同入口域名共享同一个 IPv6 中转域名 AAAA: 不允许指向不同 IPv6 地址
    for t in (cfg.get("tunnels") or []):
        if tid and t.get("id") == tid:
            continue
        if not t.get("ipv6_source"):
            continue
        _t4, t6 = _relay_domains(t.get("domain"), zone)
        if t6 != r6:
            continue
        try:
            other_ip6 = _resolve_tunnel_ipv6(t)
        except Exception:
            other_ip6 = ""
        if other_ip6 and other_ip6.lower() != ip6.lower():
            return False, f"IPv6 中转域名 {r6} 已被其他规则使用其他 IPv6 地址", fields, ""
    return True, "", fields, ip6


def _relay_domain_conflict(domain, cfg, tid=None):
    """检查规则入口/中转域名与其他规则是否冲突(同入口域名不同端口允许)"""
    zone = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    d = _norm_domain(domain)
    r4, r6 = _relay_domains(d, zone)
    if not r4:
        return ""
    for t in (cfg.get("tunnels") or []):
        if tid and t.get("id") == tid:
            continue
        td = _norm_domain(t.get("domain"))
        t4, t6 = _relay_domains(td, zone)
        if td in (r4, r6) or d in (t4, t6):
            return f"入口域名 {d} 的中转域名与规则「{t.get('remark') or td}」冲突"
        if td != d and (r4 in (t4, t6) or r6 in (t4, t6) or t4 in (r4, r6) or t6 in (r4, r6)):
            return f"入口域名 {d} 的中转域名与规则「{t.get('remark') or td}」冲突"
    return ""


def _cert_domain_used_elsewhere(domain):
    """检查证书域名是否被公网穿透以外的功能使用(反向代理 / 其他 nginx 配置)。
    返回使用方说明; 空字符串=未被使用; 无法确认时也返回说明(保守跳过删除)。"""
    dom = (domain or "").strip().lower().strip(".")
    if not dom:
        return ""
    try:
        ok, out = system.run(["uci", "show", "xiaobunet"], timeout=8)
    except Exception as e:
        return f"读取反向代理配置失败: {e}"
    if not ok:
        return f"读取反向代理配置失败: {out or 'uci 执行失败'}"
    for line in (out or "").splitlines():
        m = re.match(r"^xiaobunet\.@rprule\[\d+\]\.cert=(.*)$", line.strip())
        if not m:
            continue
        cert_dom = m.group(1).strip().strip("'\"").lower().strip(".")
        if cert_dom == dom:
            return "反向代理正在使用"
    try:
        target = f"/etc/ssl/xiaobu/{dom}.crt"
        nginx_root = Path(NGINX_CONF_DIR)
        if nginx_root.is_dir():
            for p in nginx_root.rglob("*"):
                if not p.is_file():
                    continue
                sp = str(p)
                if sp in (NGINX_HTTPS_CONF, NGINX_HTTPS_CONF + ".tmp"):
                    continue
                try:
                    txt = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                if target in txt:
                    return f"nginx 配置 {sp} 正在使用"
    except Exception as e:
        return f"检查 nginx 证书引用失败: {e}"
    return ""


def _cleanup_stun_certs_for_rule(cfg, domain):
    """删除规则后清理不再被任何规则使用的中转域名证书(仅本机删除);
    若证书仍被反向代理或其他 nginx 配置使用, 跳过删除以免影响其他功能。"""
    zone = ((cfg.get("cloudflare") or {}).get("zone_name") or "")
    v4, v6 = _relay_domains(domain, zone)
    if not v4:
        return
    used_v4 = False
    used_v6 = False
    for t in (cfg.get("tunnels") or []):
        t4, t6 = _relay_domains(t.get("domain"), zone)
        if t4 == v4:
            used_v4 = True
        if t6 == v6 and t.get("ipv6_source"):
            used_v6 = True
    targets = []
    if not used_v4:
        targets.append(v4)
    if not used_v6:
        targets.append(v6)
    if not targets:
        return
    skipped = []
    for d in list(targets):
        used_by = _cert_domain_used_elsewhere(d)
        if used_by:
            targets.remove(d)
            skipped.append(f"{d}({used_by})")
    if skipped:
        _log(f"跳过删除仍被其他功能使用的证书: {', '.join(skipped)}")
    if not targets:
        return
    try:
        from . import cert as cert_mod
        removed = cert_mod.delete_stun_certs_local(targets)
        if removed:
            _log(f"已同步删除本机关联证书: {', '.join(removed)}")
    except Exception as e:
        log.warning(f"删除公网穿透关联证书失败 {domain}: {e}")


def _cleanup_relay_dns_for_rule(token, zone_id, cfg, domain, exclude_id=None):
    """清理不再被任何规则使用的中转域名 A/AAAA 记录"""
    zone = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    v4, v6 = _relay_domains(domain, zone)
    if not v4:
        return
    used_v4 = False
    used_v6 = False
    for t in (cfg.get("tunnels") or []):
        if exclude_id and t.get("id") == exclude_id:
            continue
        t4, t6 = _relay_domains(t.get("domain"), zone)
        if t4 == v4:
            used_v4 = True
        if t6 == v6 and t.get("ipv6_source"):
            used_v6 = True
    try:
        if not used_v4:
            cf.delete_managed_record(token, zone_id, v4, "A")
        if not used_v6:
            cf.delete_managed_record(token, zone_id, v6, "AAAA")
    except Exception as e:
        log.warning(f"清理中转域名记录失败 {domain}: {e}")


def _delete_tunnel_cleanup_async(tunnel, entry_port):
    """删除规则后的后台清理: 停 natmap、清理防火墙/代理/证书/Cloudflare 资源。
    清理时重新读取最新配置, 避免误删删除后新建的同域名规则资源。"""
    tid = tunnel.get("id")
    domain = _norm_domain(tunnel.get("domain"))
    name = tunnel.get("remark") or domain
    try:
        try:
            _stop_tunnel(tunnel, close_fw=True, delete_kv=False)
        except Exception as e:
            log.warning(f"[{name}] 停止打洞规则失败: {e}")
        with _lock:
            _rt.pop(tid, None)
        _save_state()
        try:
            cur_cfg = _load_cfg()
            _sync_v6_firewall(cur_cfg, reload=True)
            _cleanup_ipv6_record_if_unused(cur_cfg)
            _sync_https_proxy()
            _cleanup_stun_certs_for_rule(cur_cfg, domain)
        except Exception as e:
            log.warning(f"[{name}] 清理本地资源失败: {e}")
        cur_cfg = _load_cfg()
        if _cf_ready(cur_cfg):
            token, zone_id, acct, ns_id, go_domain = _cf_ctx(cur_cfg)
            with _sync_lock:
                cur_cfg = _load_cfg()
                still_domain = any(
                    _norm_domain(t.get("domain")) == domain
                    for t in (cur_cfg.get("tunnels") or [])
                )
                try:
                    cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(domain, entry_port))
                    if not still_domain:
                        cf.delete_worker_route(token, zone_id, domain)
                        cf.delete_entry_dns(token, zone_id, domain)
                        cf.kv_delete(token, acct, ns_id, cf.tunnel_kv_key(domain))
                    _cleanup_relay_dns_for_rule(token, zone_id, cur_cfg, domain)
                except Exception as e:
                    log.warning(f"清理 Cloudflare 资源失败 {domain}: {e}")
    except Exception as e:
        log.warning(f"[{name}] 删除打洞规则后台清理异常: {e}")


def _ensure_stun_certs(token, zone_name):
    """按规则自动在项目2证书模块注册各中转域名证书:
    - <前缀>ipv4.<主域> : IPv4 HTTPS 中转证书
    - <前缀>ipv6.<主域> : IPv6 解析 HTTPS 中转证书
    加锁防止编辑规则与监控线程并发注册出重复证书记录。
    """
    with _cert_ensure_lock:
        return _ensure_stun_certs_locked(token, zone_name)


def _ensure_stun_certs_locked(token, zone_name):
    try:
        from . import cert as cert_mod
    except Exception as e:
        log.warning(f"加载证书模块失败: {e}")
        return []
    zone = (zone_name or "").strip().lower().strip(".")
    if not zone:
        return []
    cfg = _load_cfg()
    targets = []
    seen = set()
    for t in (cfg.get("tunnels") or []):
        if not (t.get("enabled") and t.get("https")):
            continue
        v4, v6 = _relay_domains(t.get("domain"), zone)
        for d in ([v4, v6] if t.get("ipv6_source") else [v4]):
            if d and d not in seen:
                seen.add(d)
                targets.append((d, f"Stun用https({d})"))
    if not targets:
        return []
    certs = cert_mod._load_certs()
    out = []
    jobs = []
    changed_certs = False
    for domain, name in targets:
        existing = next((c for c in certs if (c.get("domain") or "").strip().lower() == domain), None)
        if existing:
            changed = False
            if existing.get("name") != name:
                existing["name"] = name
                changed = True
            if existing.get("provider") != "cloudflare":
                existing["provider"] = "cloudflare"
                changed = True
            if not existing.get("account") or existing["account"].get("CF_Token") != token:
                existing["account"] = {"CF_Token": token}
                changed = True
            if not existing.get("enabled", True):
                existing["enabled"] = True
                changed = True
            if not existing.get("auto_renew", True):
                existing["auto_renew"] = True
                changed = True
            if changed:
                existing["updated"] = int(time.time())
                changed_certs = True
                cert_mod._log(f"已同步证书配置: {name} ({domain}) 服务商=cloudflare")
            crt = cert_mod.CERT_OUT_DIR / f"{domain}.crt"
            status = cert_mod._effective_status(existing)
            cid = existing.get("id")
            if crt.exists() and status == "active":
                _log(f"证书已存在且有效: {name} ({domain})")
                out.append({"id": cid, "name": name, "domain": domain, "status": status, "created": False})
            elif cert_mod.cert_issue_inflight(cid):
                _log(f"证书正在签发/排队中: {name} ({domain})")
                out.append({"id": cid, "name": name, "domain": domain, "status": "pending", "created": False})
            elif existing.get("status") == "pending":
                # 上次签发被服务重启/异常中断留下的 pending: 重新提交
                jobs.append((cid, False))
                _log(f"证书签发未完成, 重新提交: {name} ({domain})")
                out.append({"id": cid, "name": name, "domain": domain, "status": "pending", "created": False})
            else:
                jobs.append((cid, True))
                _log(f"已自动重新提交证书签发: {name} ({domain})")
                out.append({"id": cid, "name": name, "domain": domain, "status": "pending", "created": False})
            continue

        cert = {
            "id": f"c{int(time.time() * 1000)}{len(out)}",
            "name": name,
            "domain": domain,
            "provider": "cloudflare",
            "ca": "letsencrypt",
            "keylength": "ec-256",
            "auto_renew": True,
            "enabled": True,
            "account": {"CF_Token": token},
            "status": "pending",
            "error": "",
            "created": int(time.time()),
        }
        certs.append(cert)
        changed_certs = True
        cert_mod._log(f"已自动注册证书: {name} ({domain}) 服务商=Cloudflare")
        jobs.append((cert["id"], False))
        _log(f"已自动注册证书: {name} ({domain})，后台签发中")
        out.append({"id": cert["id"], "name": name, "domain": domain, "status": "pending", "created": True})
    if changed_certs:
        cert_mod._save_certs(certs)
    if jobs:
        # 全部提交到证书模块的串行 FIFO 队列: 当前有证书正在签发时排队等待, 不跳过
        for cid, force in jobs:
            if cid:
                cert_mod.enqueue_cert_issue(cid, force=force, source="公网穿透", dedupe=False)
    return out


def _norm_entry_port(entry_port, https):
    """校验入口端口是否为 Cloudflare 支持端口, 返回 (ok, port, err)。
    0/未填表示默认端口(HTTP 80 / HTTPS 443)。"""
    try:
        p = int(entry_port or 0)
    except Exception:
        return False, 0, "外网访问端口格式无效"
    if p == 0:
        p = 443 if https else 80
    allowed = CF_HTTPS_PORTS if https else CF_HTTP_PORTS
    if p not in allowed:
        proto = "HTTPS" if https else "HTTP"
        return False, p, f"外网访问端口需为 Cloudflare 支持的 {proto} 端口: " + ", ".join(str(x) for x in allowed)
    return True, p, ""


def _valid_target_host(v):
    v = (v or "").strip().strip("[]")
    if not v:
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except Exception:
        pass
    return _valid_domain(v)


def _cloudflare_public(cfg):
    c = cfg.get("cloudflare") or {}
    token = c.get("token") or ""
    zone = c.get("zone_name") or ""
    # 概览展示当前启用规则的主中转域名(不再使用已废弃的全局 stun./ipv6. 域名)
    go_domain = ""
    ipv6_domain = ""
    for t in (cfg.get("tunnels") or []):
        if not t.get("enabled"):
            continue
        v4, v6 = _relay_domains(t.get("domain"), zone)
        if not go_domain and v4:
            go_domain = v4
        if not ipv6_domain and t.get("ipv6_source") and v6:
            ipv6_domain = v6
        if go_domain and ipv6_domain:
            break
    return {
        "configured": bool(token and c.get("zone_id") and c.get("account_id") and c.get("kv_namespace_id")),
        "token_configured": bool(token),
        "token_hint": ("..." + token[-4:]) if token else "",
        "zone_id": c.get("zone_id") or "",
        "zone_name": zone,
        "account_id": c.get("account_id") or "",
        "kv_namespace_id": c.get("kv_namespace_id") or "",
        "worker_name": c.get("worker_name") or cf.WORKER_NAME,
        "go_domain": go_domain,
        "ipv6_domain": ipv6_domain,
    }


def _tunnel_entry_port(t):
    """规则生效的外网入口端口(兼容旧规则未保存 entry_port 的情况)"""
    is_https = bool(t.get("https"))
    default_port = 443 if is_https else 80
    allowed = CF_HTTPS_PORTS if is_https else CF_HTTP_PORTS
    try:
        entry_port = int(t.get("entry_port") or 0)
    except Exception:
        entry_port = 0
    if entry_port not in allowed:
        entry_port = default_port
    return entry_port


def _public_tunnel(t, cfg):
    rt = _rt_get(t.get("id"))
    c = cfg.get("cloudflare") or {}
    is_https = bool(t.get("https"))
    default_port = 443 if is_https else 80
    entry_port = _tunnel_entry_port(t)
    url_host = (t.get("domain") or "") + ("" if entry_port == default_port else f":{entry_port}")
    v4_relay, v6_relay = _relay_domains(t.get("domain"), c.get("zone_name") or "")
    return {
        "id": t.get("id"),
        "remark": t.get("remark") or "",
        "domain": t.get("domain") or "",
        "target_host": t.get("target_host") or "",
        "target_port": t.get("target_port"),
        "https": is_https,
        "entry_port": entry_port,
        "ipv4_relay": v4_relay,
        "ipv6_relay": v6_relay if t.get("ipv6_source") else "",
        "ipv6_ext_port": int(t.get("ipv6_ext_port") or 0),
        "enabled": bool(t.get("enabled")),
        "bind_port": t.get("bind_port"),
        "created_at": t.get("created_at"),
        "status": rt.get("status") or ("已停止" if not t.get("enabled") else "等待启动"),
        "public_ip": rt.get("public_ip") or "",
        "public_port": rt.get("public_port") or 0,
        "last_change": rt.get("last_change") or 0,
        "last_sync": rt.get("last_sync") or 0,
        "sync_error": rt.get("sync_error") or "",
        "last_error": rt.get("last_error") or "",
        "health_ok": rt.get("health_ok"),
        "health_error": rt.get("health_error") or "",
        "health_checked": rt.get("health_checked") or 0,
        "ipv6_source": t.get("ipv6_source") or "",
        "ipv6_iface": t.get("ipv6_iface") or "",
        "ipv6_index": t.get("ipv6_index", -1),
        "ipv6_item_id": t.get("ipv6_item_id") or "",
        "ipv6": t.get("ipv6") or "",
        "ipv6_address": rt.get("ipv6") or "",
        "ipv6_domain": v6_relay if t.get("ipv6_source") else "",
        "fixed_url": ("https" if is_https else "http") + f"://{url_host}/",
        "test_url_prefix": (
            f"http://{v4_relay}:{rt.get('public_port')}"
            if rt.get("public_port") and v4_relay else ""
        ),
    }


_cf_records_cache = {"go": None, "v6": None, "ts": 0.0}
_cf_records_cache_lock = threading.Lock()


@router.get("/status")
def stun_status():
    cfg = _load_cfg()
    cf_pub = _cloudflare_public(cfg)
    # Cloudflare DNS 记录查询较慢, 这里只用最近缓存, 查询放到 /records 后台异步刷新
    with _cf_records_cache_lock:
        cached = dict(_cf_records_cache)
    cf_pub["go_record"] = cached.get("go") if cached.get("ts") else None
    cf_pub["ipv6_record"] = cached.get("v6") if cached.get("ts") else None
    with _lock:
        ov = dict(_overview)
    ov["monitor"] = "运行中" if _monitor_started else ov.get("monitor") or "未启动"
    tunnels = [_public_tunnel(t, cfg) for t in (cfg.get("tunnels") or [])]
    return {
        "success": True,
        "data": {
            "cloudflare": cf_pub,
            "overview": ov,
            "tunnels": tunnels,
            "natmap_bin": _stun_bin(),
        },
    }


@router.get("/records")
def stun_cf_records():
    """查询当前动态跳转域名的 Cloudflare A/AAAA 记录(较慢, 供前端异步刷新)"""
    cfg = _load_cfg()
    cf_pub = _cloudflare_public(cfg)
    go_rec = None
    v6_rec = None
    if cf_pub["configured"]:
        token = cfg["cloudflare"]["token"]
        zone_id = cfg["cloudflare"]["zone_id"]
        if cf_pub.get("go_domain"):
            try:
                go_rec = cf.get_go_record(token, zone_id, cf_pub["go_domain"])
            except Exception:
                go_rec = None
        if cf_pub.get("ipv6_domain"):
            try:
                v6_rec = cf.get_ipv6_record(token, zone_id, cf_pub["ipv6_domain"])
            except Exception:
                v6_rec = None
    with _cf_records_cache_lock:
        _cf_records_cache.update({"go": go_rec, "v6": v6_rec, "ts": time.time()})
    return {"success": True, "data": {"go_record": go_rec, "ipv6_record": v6_rec}}


@router.get("/tunnels")
def stun_list_tunnels():
    cfg = _load_cfg()
    return {"success": True, "data": [_public_tunnel(t, cfg) for t in (cfg.get("tunnels") or [])]}


@router.post("/detect-nat")
def stun_detect_nat():
    """检测当前宽带 NAT 类型(独立模块 stun_nat.py)"""
    from . import stun_nat
    cfg = _load_cfg()
    iface = _wan_iface(cfg)
    wan_ip = _wan_ipv4(iface)
    res = stun_nat.detect_nat(local_ip=wan_ip)
    res["wan_iface"] = iface
    res["wan_ipv4"] = wan_ip
    res["detected_at"] = int(time.time())
    if res.get("success"):
        _overview_update(nat=res)
        if res.get("public_ip"):
            _overview_update(public_ip=res.get("public_ip"))
        _save_state()
        _log(
            f"NAT 检测: {res.get('nat_type')} {res.get('nat_name')} "
            f"公网映射={res.get('public_ip')}:{res.get('public_port')} "
            f"STUN={res.get('stun_server')}"
        )
        return {"success": True, "message": "检测完成", "data": res}
    _log(f"NAT 检测失败: {res.get('message')}")
    return {"success": False, "message": res.get("message") or "检测失败", "data": res}


@router.post("/cloudflare")
def stun_set_cloudflare(body: CfIn):
    cfg = _load_cfg()
    old = cfg.get("cloudflare") or {}
    token = (body.token or "").strip() or (old.get("token") or "")
    zone_id = (body.zone_id or "").strip() or (old.get("zone_id") or "")
    if not token or not zone_id:
        return {"success": False, "message": "请填写 API Token 和区域 ID"}
    try:
        cf.verify_token(token)
        z = cf.get_zone(token, zone_id)
        if not z.get("account_id"):
            raise cf.CfError("区域详情中未返回 Account ID")
        ns_id, created = cf.ensure_kv_namespace(token, z["account_id"])
        cf.deploy_worker(token, z["account_id"], ns_id)
        zone_name = z.get("name") or ""
        cfg["cloudflare"].update({
            "token": token,
            "zone_id": zone_id,
            "zone_name": zone_name,
            "account_id": z.get("account_id") or "",
            "kv_namespace_id": ns_id,
            "worker_name": cf.WORKER_NAME,
            "go_domain": "",
            "ipv6_domain": "",
        })
        _save_cfg(cfg)
        _log(
            f"Cloudflare 已就绪: 区域={z.get('name')} KV={'新创建' if created else '复用'} "
            f"Worker={cf.WORKER_NAME}"
        )
        cert_infos = _ensure_stun_certs(token, z.get("name") or "")
        resp_data = _cloudflare_public(cfg)
        resp_data["stun_certs"] = cert_infos
        return {"success": True, "message": "Cloudflare 验证并初始化成功", "data": resp_data}
    except cf.CfError as e:
        return {"success": False, "message": str(e)}
    except Exception as e:
        return {"success": False, "message": f"初始化失败: {e}"}


@router.post("/cloudflare/recheck")
def stun_recheck_cloudflare():
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        return {"success": False, "message": "Cloudflare 尚未配置"}
    token, zone_id, acct, ns_id, go_domain = _cf_ctx(cfg)
    try:
        cf.verify_token(token)
        z = cf.get_zone(token, zone_id)
        ns_id, created = cf.ensure_kv_namespace(token, acct)
        cf.deploy_worker(token, acct, ns_id)
        cfg["cloudflare"]["kv_namespace_id"] = ns_id
        cfg["cloudflare"]["account_id"] = acct or z.get("account_id")
        zone_name = z.get("name") or cfg["cloudflare"].get("zone_name") or ""
        cfg["cloudflare"]["zone_name"] = zone_name
        cfg["cloudflare"]["go_domain"] = ""
        cfg["cloudflare"]["ipv6_domain"] = ""
        _save_cfg(cfg)
        _log("Cloudflare 资源重新检查/部署完成")
        cert_infos = _ensure_stun_certs(token, z.get("name") or cfg["cloudflare"].get("zone_name") or "")
        resp_data = _cloudflare_public(cfg)
        resp_data["stun_certs"] = cert_infos
        return {"success": True, "message": "Cloudflare 资源已重新检查并部署", "data": resp_data}
    except cf.CfError as e:
        return {"success": False, "message": str(e)}
    except Exception as e:
        return {"success": False, "message": f"检查失败: {e}"}


def _tunnel_conflict_response(e):
    return {
        "success": False,
        "need_confirm": True,
        "message": str(e) + "。继续保存将替换这些记录，原有解析会失效。",
        "conflicts": e.records,
    }


@router.post("/tunnels")
def stun_add_tunnel(body: TunnelIn):
    cfg = _load_cfg()
    if not _cf_ready(cfg):
        return {"success": False, "message": "请先完成 Cloudflare 接入配置"}
    zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    domain = _norm_domain(body.domain)
    if not _valid_domain(domain) or (zone_name and not (domain == zone_name or domain.endswith("." + zone_name))):
        return {"success": False, "message": f"入口域名格式无效，需为 {zone_name} 下的子域名"}
    if _reserved_stun_domain(domain, zone_name):
        return {"success": False, "message": "stun/ipv6 子域保留给直连入口，不能添加为打洞规则"}
    if not _valid_target_host(body.target_host):
        return {"success": False, "message": "内网地址格式无效"}
    if not (1 <= int(body.target_port) <= 65535):
        return {"success": False, "message": "内网端口需为 1-65535"}
    ok_ep, entry_port, msg_ep = _norm_entry_port(body.entry_port, bool(body.https))
    if not ok_ep:
        return {"success": False, "message": msg_ep}
    ok_v6, msg_v6, v6_fields, _ip6 = _validate_ipv6_tunnel(body, cfg, None)
    if not ok_v6:
        return {"success": False, "message": msg_v6}
    for t in (cfg.get("tunnels") or []):
        if _norm_domain(t.get("domain")) == domain and _tunnel_entry_port(t) == entry_port:
            return {"success": False, "message": f"入口地址 {domain}:{entry_port} 已存在"}
    conflict_src = _other_source_domain_conflict(domain)
    if conflict_src:
        return {"success": False, "message": f"域名 {domain} 已在{conflict_src}中使用，公网穿透与{conflict_src}互斥，不能添加"}
    relay_v4, relay_v6 = _relay_domains(domain, zone_name)
    relay_cands = [x for x in (relay_v4, relay_v6) if x]
    try:
        from . import wireguard as wg_mod
        wg_hit = domain if wg_mod.wg_domain_in_use(domain) else ""
        if not wg_hit:
            wg_hit = next((x for x in relay_cands if wg_mod.wg_domain_in_use(x)), "")
        if wg_hit:
            return {"success": False, "message": f"域名 {wg_hit} 已在 WireGuard 中使用，公网穿透与 WireGuard 互斥，不能添加"}
    except Exception as e:
        log.warning(f"检查 WireGuard 域名冲突失败: {e}")
    for cand in relay_cands:
        csrc = _other_source_domain_conflict(cand)
        if csrc:
            return {"success": False, "message": f"中转域名 {cand} 已在{csrc}中使用，公网穿透与{csrc}互斥，不能添加"}
    relay_conflict = _relay_domain_conflict(domain, cfg, None)
    if relay_conflict:
        return {"success": False, "message": relay_conflict}
    # 只做本地校验与 IPv6 解析检测; Cloudflare 入口 DNS/Worker 路由及启动全部放后台异步执行
    tid = "t" + uuid.uuid4().hex[:12]
    bind_port = _allocate_bind_port(cfg)
    tunnel = {
        "id": tid,
        "remark": (body.remark or "").strip(),
        "domain": domain,
        "target_host": (body.target_host or "").strip().strip("[]"),
        "target_port": int(body.target_port),
        "https": bool(body.https),
        "entry_port": entry_port,
        "enabled": bool(body.enabled),
        "bind_port": bind_port,
        "created_at": int(time.time()),
    }
    tunnel.update(v6_fields)
    if tunnel.get("ipv6_source"):
        try:
            _ensure_tunnel_ipv6_port(tunnel, cfg, _ip6)
        except Exception as e:
            return {"success": False, "message": f"IPv6 外网端口分配失败: {e}"}
    cfg["tunnels"].append(tunnel)
    _save_cfg(cfg)
    _rt_update(
        tid,
        status="配置中",
        bind_port=bind_port,
        cf_entry_ready=False,
        next_start_at=int(time.time()) + 30,
    )
    _save_state()
    extra = ""
    if tunnel.get("ipv6_source"):
        extra = f" + IPv6解析({tunnel.get('ipv6_source')})"
    _log(f"[{tunnel.get('remark') or domain}] 添加打洞规则: {domain} -> {tunnel['target_host']}:{tunnel['target_port']}{extra}")
    with _lock:
        _provisioning_ids.add(tid)
    threading.Thread(
        target=_provision_tunnel_async, args=(tid, bool(body.overwrite_dns)),
        daemon=True, name=f"stun-provision-{tid}"
    ).start()
    return {"success": True, "message": "已添加打洞规则，后台正在配置并同步 Cloudflare（约几秒生效）", "data": _public_tunnel(tunnel, cfg)}


@router.put("/tunnels/{tid}")
def stun_update_tunnel(tid: str, body: TunnelIn):
    cfg = _load_cfg()
    tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
    if not tunnel:
        return {"success": False, "message": "规则不存在"}
    zone_name = (cfg.get("cloudflare") or {}).get("zone_name") or ""
    domain = _norm_domain(body.domain)
    if not _valid_domain(domain) or (zone_name and not (domain == zone_name or domain.endswith("." + zone_name))):
        return {"success": False, "message": f"入口域名格式无效，需为 {zone_name} 下的子域名"}
    if _reserved_stun_domain(domain, zone_name):
        return {"success": False, "message": "stun/ipv6 子域保留给直连入口，不能添加为打洞规则"}
    if not _valid_target_host(body.target_host):
        return {"success": False, "message": "内网地址格式无效"}
    if not (1 <= int(body.target_port) <= 65535):
        return {"success": False, "message": "内网端口需为 1-65535"}
    ok_ep, entry_port, msg_ep = _norm_entry_port(body.entry_port, bool(body.https))
    if not ok_ep:
        return {"success": False, "message": msg_ep}
    ok_v6, msg_v6, v6_fields, _ip6 = _validate_ipv6_tunnel(body, cfg, tid)
    if not ok_v6:
        return {"success": False, "message": msg_v6}
    for t in cfg.get("tunnels") or []:
        if t.get("id") != tid and _norm_domain(t.get("domain")) == domain and _tunnel_entry_port(t) == entry_port:
            return {"success": False, "message": f"入口地址 {domain}:{entry_port} 已被其他规则使用"}
    old_domain = _norm_domain(tunnel.get("domain"))
    old_entry_port = _tunnel_entry_port(tunnel)
    if domain != old_domain:
        conflict_src = _other_source_domain_conflict(domain)
        if conflict_src:
            return {"success": False, "message": f"域名 {domain} 已在{conflict_src}中使用，公网穿透与{conflict_src}互斥，不能使用该域名"}
        relay_v4, relay_v6 = _relay_domains(domain, zone_name)
        relay_cands = [x for x in (relay_v4, relay_v6) if x]
        try:
            from . import wireguard as wg_mod
            wg_hit = domain if wg_mod.wg_domain_in_use(domain) else ""
            if not wg_hit:
                wg_hit = next((x for x in relay_cands if wg_mod.wg_domain_in_use(x)), "")
            if wg_hit:
                return {"success": False, "message": f"域名 {wg_hit} 已在 WireGuard 中使用，公网穿透与 WireGuard 互斥，不能使用该域名"}
        except Exception as e:
            log.warning(f"检查 WireGuard 域名冲突失败: {e}")
        for cand in relay_cands:
            csrc = _other_source_domain_conflict(cand)
            if csrc:
                return {"success": False, "message": f"中转域名 {cand} 已在{csrc}中使用，公网穿透与{csrc}互斥，不能使用该域名"}
    relay_conflict = _relay_domain_conflict(domain, cfg, tid)
    if relay_conflict:
        return {"success": False, "message": relay_conflict}
    target_host = (body.target_host or "").strip().strip("[]")
    target_port = int(body.target_port)
    enabled = bool(body.enabled)
    need_restart = (
        enabled and (
            old_domain != domain
            or (tunnel.get("target_host") or "") != target_host
            or int(tunnel.get("target_port") or 0) != target_port
            or bool(tunnel.get("https")) != bool(body.https)
            or not tunnel.get("enabled")
        )
    )
    old_snapshot = {
        "domain": old_domain,
        "https": bool(tunnel.get("https")),
        "entry_port": old_entry_port,
        "enabled": bool(tunnel.get("enabled")),
        "target_host": tunnel.get("target_host"),
        "target_port": tunnel.get("target_port"),
    }
    if not enabled or need_restart:
        # 先快速停掉旧 natmap; 防火墙/KV/natmap 重启等耗时操作全部放后台
        _stop_tunnel(tunnel, close_fw=False, delete_kv=False)
    tunnel.update({
        "remark": (body.remark or "").strip(),
        "domain": domain,
        "target_host": target_host,
        "target_port": target_port,
        "https": bool(body.https),
        "entry_port": entry_port,
        "enabled": enabled,
    })
    tunnel.update(v6_fields)
    if tunnel.get("ipv6_source"):
        try:
            p = int(tunnel.get("ipv6_ext_port") or 0)
            if not (IPV6_EXT_PORT_MIN <= p <= IPV6_EXT_PORT_MAX):
                _ensure_tunnel_ipv6_port(tunnel, cfg, _ip6 or _resolve_tunnel_ipv6(tunnel))
        except Exception as e:
            return {"success": False, "message": f"IPv6 外网端口分配失败: {e}"}
    if not body.https:
        tunnel.pop("tls_port", None)
    cfg = _save_cfg(cfg) or cfg
    if not enabled or need_restart:
        _rt_update(tid, status="配置中", last_error="", next_start_at=int(time.time()) + 30)
    else:
        _rt_update(tid, status="配置中", last_error="")
    if old_domain != domain:
        _rt_update(tid, cf_entry_ready=False)
    _save_state()
    with _lock:
        _provisioning_ids.add(tid)
    threading.Thread(
        target=_apply_tunnel_update_async,
        args=(tid, old_snapshot, need_restart, bool(body.overwrite_dns)),
        daemon=True, name=f"stun-update-{tid}"
    ).start()
    _log(f"[{tunnel.get('remark') or domain}] 编辑打洞规则(后台应用)")
    return {"success": True, "message": "已保存，后台正在配置并同步 Cloudflare（约几秒生效）", "data": _public_tunnel(tunnel, cfg)}


@router.post("/tunnels/{tid}/toggle")
def stun_toggle_tunnel(tid: str):
    cfg = _load_cfg()
    tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
    if not tunnel:
        return {"success": False, "message": "规则不存在"}
    enabled = not bool(tunnel.get("enabled"))
    tunnel["enabled"] = enabled
    _save_cfg(cfg)
    if enabled:
        _rt_update(tid, next_start_at=0, sync_error="")
        _sync_v6_firewall(cfg, reload=True)
        _start_tunnel(cfg, tunnel)
        _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] 启用打洞规则")
    else:
        _stop_tunnel(tunnel, close_fw=True, delete_kv=True)
        _sync_v6_firewall(cfg, reload=True)
        _cleanup_ipv6_record_if_unused(cfg)
        _sync_https_proxy()
        _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] 停用打洞规则")
    return {"success": True, "message": "已启用" if enabled else "已停用", "data": _public_tunnel(tunnel, cfg)}


@router.post("/tunnels/{tid}/restart")
def stun_restart_tunnel(tid: str):
    cfg = _load_cfg()
    tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
    if not tunnel:
        return {"success": False, "message": "规则不存在"}
    if not tunnel.get("enabled"):
        return {"success": False, "message": "规则已停用"}
    _stop_tunnel(tunnel, close_fw=False, delete_kv=False)
    _rt_update(tid, next_start_at=0, sync_error="")
    _start_tunnel(cfg, tunnel)
    _log(f"[{tunnel.get('remark') or tunnel.get('domain')}] 手动重启打洞")
    return {"success": True, "message": "已重启"}


@router.post("/restart-all")
def stun_restart_all():
    cfg = _load_cfg()
    count = 0
    for t in cfg.get("tunnels") or []:
        if not t.get("enabled"):
            continue
        _stop_tunnel(t, close_fw=False)
        _rt_update(t["id"], next_start_at=0, sync_error="")
        _start_tunnel(cfg, t)
        count += 1
    _log(f"全部重启打洞规则: {count} 条")
    return {"success": True, "message": f"已重启 {count} 条规则"}


@router.delete("/tunnels/{tid}")
def stun_delete_tunnel(tid: str):
    cfg = _load_cfg()
    tunnel = next((t for t in (cfg.get("tunnels") or []) if t.get("id") == tid), None)
    if not tunnel:
        return {"success": False, "message": "规则不存在"}
    domain = _norm_domain(tunnel.get("domain"))
    entry_port = _tunnel_entry_port(tunnel)
    # 先从配置中移除条目并立即返回列表结果, 其余清理全部放后台异步执行
    cfg["tunnels"] = [t for t in (cfg.get("tunnels") or []) if t.get("id") != tid]
    _save_cfg(cfg)
    with _lock:
        _provisioning_ids.discard(tid)
    _log(f"[{tunnel.get('remark') or domain}] 删除打洞规则")
    threading.Thread(
        target=_delete_tunnel_cleanup_async,
        args=(dict(tunnel), entry_port),
        daemon=True,
        name=f"stun-delete-{tid}",
    ).start()
    return {"success": True, "message": "已删除"}


# ==================================================================
# 日志接口
# ==================================================================
@router.get("/log")
def stun_get_log():
    return {"success": True, "data": _read_logs(1000)}


@router.get("/log/download")
def stun_download_log():
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not LOG_FILE.exists():
        LOG_FILE.write_text("[暂无日志]\n", encoding="utf-8")
    return FileResponse(str(LOG_FILE), filename="stun-activity.log", media_type="text/plain")


@router.post("/log/clear")
def stun_clear_log():
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        LOG_FILE.write_text("", encoding="utf-8")
        return {"success": True, "message": "日志已清空"}
    except Exception as e:
        return {"success": False, "message": str(e)}


# 启动时仅加载配置/状态; 后台线程由 tasks.start_all 调用 start_monitor 启动
try:
    _ensure_dirs()
except Exception as _e:
    log.warning(f"STUN 初始化加载失败: {_e}")
