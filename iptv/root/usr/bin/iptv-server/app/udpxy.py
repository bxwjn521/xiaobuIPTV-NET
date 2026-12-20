"""
UDPXY 功能模块
独立文件，不干扰其他功能
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import List, Optional
import os
import re
import subprocess
import time
import urllib.request

from .logger import logger
from . import firewall_mgr

# 项目1 logger 只导出单例 logger(无 get_logger)
log = logger

router = APIRouter(prefix="/api/udpxy")

# udpxy 程序与配置
UDPXY_PROG = "/usr/bin/udpxy"
UDPXY_LOG = "/var/log/udpxy.log"

class UDPXYConfig(BaseModel):
    enabled: bool
    port: int = 4022
    source_ifc: Optional[str] = ""
    bind_ifc: Optional[str] = ""  # 客户端接口(监听/绑定接口), 对应 udpxy -a 参数, 不写死, 从配置/动态检测拉取
    max_clients: int = 3
    buffer_size: int = 64   # 单位KB，固定默认，前端不可改 (64KB = 65536字节, 2026-08-23 从2048KB调小, 避免大缓冲触发read超时)
    subscription_renew: int = 60  # 订阅续订周期(秒), 对应udpxy -M mcsub_renew (默认60秒, 2026-08-23: 避免组播订阅不续订导致播放中途断流)
    verbose: bool = True  # 预留字段：udpxy -v 会导致每个 /status/ 轮询刷屏，已固定关闭 verbose（仅保留 -S 保持长连接）

# udpxy 的 -B 参数单位是字节，合法范围 4096~2097152。
# 界面概念为 KB（默认64KB = 65536字节），这里统一用字节值 65536(2026-08-23调小)。
FIXED_BUFFER_BYTES = 65536

def _cmd(args, timeout=10):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None

def uci_get(section, option):
    """Read UCI config option via command line"""
    r = _cmd(["uci", "get", f"{section}.{option}"])
    return r.stdout.strip() if r and r.stdout else ""

def _cmd_ok(args, timeout=10):
    """执行命令并返回是否成功（按 returncode 判断）。"""
    r = _cmd(args, timeout)
    return bool(r is not None and r.returncode == 0)


def uci_set(section, option, value):
    """Set UCI config option via command line"""
    return _cmd_ok(["uci", "set", f"{section}.{option}={value}"])

def uci_commit(config_name):
    """Commit UCI changes"""
    return _cmd_ok(["uci", "commit", config_name])

def _udpxy_pids():
    """精确匹配真正的udpxy进程(/usr/bin/udpxy)，避免误匹配"""
    r = _cmd(["pgrep", "-f", "/usr/bin/udpxy"])
    pids = []
    if r and r.stdout.strip():
        pids = [p for p in r.stdout.strip().split() if p]
    return pids


def wait_iface_ipv4(ifc, timeout=60, interval=2):
    """等待接口拿到 IPv4 地址（DHCP 等动态接口重启后可能晚于应用启动）。
    返回 (ok, ip)；超时仍无地址则 ok=False。用于根治『重启瞬间源/绑定接口
    尚未 DHCP 到 IP，导致 udpxy 绑定源接口失败、首启即挂』的时序竞态。"""
    waited = 0
    while waited < timeout:
        ip = get_interface_ip(ifc)
        if ip:
            return True, ip
        time.sleep(interval)
        waited += interval
    return False, get_interface_ip(ifc) or ''

def stop_system_udpxy():
    """停掉系统init.d管理的udpxy"""
    _cmd(["/etc/init.d/udpxy", "stop"], timeout=15)
    for pid in _udpxy_pids():
        _cmd(["kill", "-9", pid], timeout=5)
    time.sleep(0.5)

def stop_project_udpxy():
    """停止项目托管的udpxy"""
    for pid in _udpxy_pids():
        _cmd(["kill", "-9", pid], timeout=5)
    # 清理pid文件
    pidfile = "/var/run/iptv_udpxy.pid"
    try:
        if os.path.exists(pidfile):
            os.unlink(pidfile)
    except Exception as e:
        log.warning(f"清理udpxy pid文件失败: {e}")

def start_project_udpxy(config: UDPXYConfig):
    """项目接管：自己启动udpxy，日志输出到文件

    根治时序竞态(2026-09-04): 重启后源/绑定接口(如 eth1)是 DHCP 动态接口，可能比
    uvicorn 晚几秒~几十秒才拿到 IPv4。旧逻辑直接绑定，接口无地址就立即失败退出，
    首启即挂。这里在绑定源接口之前，先等待它拿到 IPv4 再启动；若接口根本不存在则
    按配置返回具体失败原因。"""
    # 停掉系统的，避免端口冲突
    stop_system_udpxy()

    cmd = [UDPXY_PROG, "-T", "-p", str(config.port), "-c", str(config.max_clients),
           "-B", str(FIXED_BUFFER_BYTES), "-l", UDPXY_LOG]
    bind_ifc = (config.bind_ifc or "").strip() or detect_lan_interface()

    # --- 等待关键接口就绪(时序竞态根治) ---
    # -m 源接口必须存在且有 IPv4，否则 udpxy 无法 join 组播/绑定，启动即失败退出。
    # DHCP 接口重启期可能晚到，这里给足时间等它冒地址，而不是一次失败就放弃。
    if config.source_ifc:
        src_ok, src_ip = wait_iface_ipv4(config.source_ifc)
        if not src_ok:
            return False, (
                f"源接口 {config.source_ifc} 等待超时仍无IPv4地址，"
                "udpxy无法绑定(稍后由守护重试)")
        cmd += ["-m", config.source_ifc]
        log.warning(f"udpxy 源接口 {config.source_ifc} 已就绪(IP={src_ip})，准备启动")
    # 客户端接口(监听/绑定接口): udpxy 的 -a 要的是本机 IP 地址，而不是接口名
    bind_ip = get_interface_ip(bind_ifc)
    if not bind_ip:
        bind_ok, bind_ip = wait_iface_ipv4(bind_ifc)
        if not bind_ok:
            return False, f"绑定接口 {bind_ifc} 等待超时仍无IPv4地址，udpxy无法绑定(稍后会重试)"
    cmd += ["-a", bind_ip or "0.0.0.0"]
    # 注意：不再加 -v(verbose)——它会记录每个 /status/ 轮询请求导致日志刷屏。
    # 仅加 -S(保持 socket 长连接，避免频繁开关产生噪音日志)，正常连接/错误仍会记录。
    cmd += ["-S"]
    if config.subscription_renew and config.subscription_renew > 0:
        cmd += ["-M", str(config.subscription_renew)]

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        time.sleep(1)
        if proc.poll() is not None:
            # 定位具体失败原因：端口占用 / 接口无效
            reason = "udpxy 启动后立即退出，请检查配置"
            # 检查端口是否被占用
            chk = _cmd(["sh", "-c", f"netstat -tulnp 2>/dev/null | grep ':{config.port} '"])
            if chk and chk.stdout.strip():
                reason = f"端口 {config.port} 已被占用: {chk.stdout.strip().splitlines()[0].strip()}"
            elif config.source_ifc:
                # 检查接口是否存在且有IP
                if not get_interface_ip(config.source_ifc):
                    reason = f"源接口 {config.source_ifc} 不存在或没有IPv4地址，udpxy无法绑定"
            return False, f"udpxy 启动失败: {reason}"
        try:
            pidfile = "/var/run/iptv_udpxy.pid"
            with open(pidfile, "w") as f:
                f.write(str(proc.pid))
        except Exception:
            pass
        return True, "udpxy 已由项目启动"
    except Exception as e:
        return False, f"启动失败: {str(e)}"

def apply_udpxy_service(config: UDPXYConfig):
    """应用udpxy（项目接管）"""
    return start_project_udpxy(config)

def get_config():
    """读取uci配置"""
    config = {}
    try:
        enabled = uci_get("udpxy.@udpxy[0]", "enabled")
        config["enabled"] = enabled == "1"
        port = uci_get("udpxy.@udpxy[0]", "port")
        config["port"] = int(port) if port else 4022
        config["source_ifc"] = uci_get("udpxy.@udpxy[0]", "source_ifc")
        config["bind_ifc"] = uci_get("udpxy.@udpxy[0]", "bind_ifc") or detect_lan_interface()
        mc = uci_get("udpxy.@udpxy[0]", "max_clients")
        config["max_clients"] = int(mc) if mc else 3
        # buffer_size 界面单位固定 KB，实际启动固定用 FIXED_BUFFER_BYTES(64KB)；
        # 始终回显 64KB，避免把字节值误当 KB 或旧默认 2048 造成不一致。
        config["buffer_size"] = FIXED_BUFFER_BYTES // 1024
        renew = uci_get("udpxy.@udpxy[0]", "mcsub_renew")
        # 默认 60 秒续订(2026-08-23): uci 无值/为空时按 60 处理, 避免组播订阅过期断流
        config["subscription_renew"] = int(renew) if renew and int(renew) > 0 else 60
        config["verbose"] = True  # 固定详细日志, 不受uci旧值影响
    except Exception:
        pass
    return config

def _ensure_udpxy_section():
    """确保 udpxy UCI 包与配置节存在(若被删空/从未初始化, 用 uci add 创建, 保证后续 set 有效)"""
    # udpxy 包不存在则新建
    r = _cmd(["uci", "show", "udpxy"])
    if not r or not r.stdout.strip():
        _cmd(["uci", "set", "udpxy=udpxy"])
        _cmd(["uci", "add", "udpxy", "udpxy"])
        _cmd(["uci", "commit", "udpxy"])
    # 包在但无名节(或@udpxy[0]为空)时, 确保有至少一个 udpxy 类型节
    else:
        exists = _cmd(["uci", "get", "udpxy.@udpxy[0]"])
        if not exists or not exists.stdout.strip():
            _cmd(["uci", "add", "udpxy", "udpxy"])
            _cmd(["uci", "commit", "udpxy"])


def save_config(config: UDPXYConfig):
    """保存uci配置(确保保存的是调用方传入的值; 若配置节不存在则自动创建, 避免写入无效导致保存后回弹默认)"""
    try:
        _ensure_udpxy_section()
        uci_set("udpxy.@udpxy[0]", "enabled", "1" if config.enabled else "0")
        uci_set("udpxy.@udpxy[0]", "port", str(config.port))
        if config.source_ifc is not None:
            uci_set("udpxy.@udpxy[0]", "source_ifc", config.source_ifc)
        if config.bind_ifc is not None:
            uci_set("udpxy.@udpxy[0]", "bind_ifc", config.bind_ifc)
        uci_set("udpxy.@udpxy[0]", "max_clients", str(config.max_clients))
        # 缓冲区固定（字节值，合法范围4096~2097152）
        uci_set("udpxy.@udpxy[0]", "buffer_size", str(FIXED_BUFFER_BYTES))
        # 订阅续订周期
        uci_set("udpxy.@udpxy[0]", "mcsub_renew", str(config.subscription_renew or 0))
        uci_set("udpxy.@udpxy[0]", "verbose", "1")  # 固定详细日志, 始终开启
        uci_commit("udpxy")
        return True
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"保存配置失败: {str(e)}")

def get_interface_ip(device):
    """获取物理设备的IPv4地址"""
    if not device:
        return ''
    r = _cmd(["ip", "-4", "addr", "show", device])
    if not r:
        return ''
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith('inet '):
            parts = line.split()
            if len(parts) >= 2:
                return parts[1].split('/')[0]
    return ''

def detect_lan_interface():
    """动态检测 LAN 接口(不写死): 优先 br-lan, 其次从 UCI network.lan 的 device 读取; 兜底取非 wan/非隧道且无默认路由的接口"""
    # 优先: br-lan 存在且有IPv4
    if get_interface_ip("br-lan"):
        return "br-lan"
    # 其次: UCI network.lan 配置的 device
    dev = uci_get("network.lan", "device")
    if dev and get_interface_ip(dev):
        return dev
    # 兜底: 遍历非 lo/非虚拟接口, 找有IPv4地址的非默认路由接口
    try:
        r = _cmd(["ip", "-4", "-o", "addr", "show"])
        if r and r.stdout:
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1] not in ("lo",):
                    ifc = parts[1]
                    if ifc.startswith(("br-", "eth", "lan")):
                        if get_interface_ip(ifc):
                            return ifc
    except Exception:
        pass
    return "br-lan"  # 最后兜底保持原默认

def get_status():
    """获取服务状态"""
    pids = _udpxy_pids()
    running = len(pids) > 0
    info = {
        "success": True,
        "running": running,
        "pid": pids[0] if running else None,
        "managing": "project",
        "log_file": UDPXY_LOG,
    }
    log_size = 0
    if os.path.exists(UDPXY_LOG):
        try:
            log_size = os.path.getsize(UDPXY_LOG)
        except Exception:
            pass
    info["log_size"] = log_size
    return info

def get_interfaces():
    """获取可用网络接口"""
    try:
        result = subprocess.run(["ip", "link", "show"], capture_output=True, text=True, timeout=10)
        interfaces = []
        for line in result.stdout.splitlines():
            if ": " in line and not line.startswith(" "):
                parts = line.split(": ")
                if len(parts) >= 2:
                    name = parts[1].split()[0]
                    if name != "lo":
                        interfaces.append(name)
        return interfaces
    except Exception:
        return []

def read_udpxy_log(limit=500):
    """读取项目托管的udpxy日志文件"""
    if not os.path.exists(UDPXY_LOG):
        return []
    try:
        with open(UDPXY_LOG, "r", errors="replace") as f:
            lines = f.readlines()
        return [ln.rstrip("\n") for ln in lines if ln.strip()][-limit:]
    except Exception:
        return []


# ===================== API =====================

@router.get("/config")
def get_udpxy_config():
    """获取UDPXY配置"""
    return {
        "success": True,
        "data": get_config(),
        "interfaces": get_interfaces()
    }

@router.post("/config")
def save_udpxy_config(config: UDPXYConfig):
    """保存UDPXY配置"""
    save_config(config)
    message = ""
    restarted = True
    if config.enabled:
        ok, msg = apply_udpxy_service(config)
        restarted = ok
        message = msg
    else:
        stop_project_udpxy()
        _cmd(["/etc/init.d/udpxy", "stop"], timeout=15)
        message = "UDPXY已停用"
    # udpxy端口变更后，必须同步防火墙（释放旧端口，放行新端口）
    # 关键修正(2026-08-16): 之前改异步线程后, 实测改端口(如1233→1238)时防火墙不自动更新
    #   (dest_port 滞留旧端口、新端口不放行) —— 异步 daemon 线程在 uvicorn 里未真正生效。
    # 故改回同步执行, 确保改端口后防火墙一定更新(会等 fw4 reload 约数秒, 但正确性优先)。
    try:
        firewall_mgr.sync_firewall()
    except Exception:
        pass
    return {
        "success": True,
        "restarted": restarted,
        "message": message,
        "reason": message if not restarted else ""
    }


def _udpxy_fw_sync_async():
    """后台线程内同步防火墙规则，保存接口不阻塞。异常仅记录，不影响主逻辑。"""
    try:
        firewall_mgr.sync_firewall()
    except Exception:
        pass

@router.get("/status")
def get_status_api():
    """获取服务状态"""
    return get_status()

@router.get("/log")
def get_udpxy_log(limit: int = 500):
    """获取udpxy日志（项目文件模式）"""
    entries = read_udpxy_log(limit)
    return {
        "success": True,
        "entries": entries
    }

@router.post("/log/clear")
def clear_udpxy_log():
    """清空udpxy日志文件"""
    try:
        if os.path.exists(UDPXY_LOG):
            open(UDPXY_LOG, "w").close()
        return {"success": True}
    except Exception as e:
        return {"success": False, "error": str(e)}


def _fetch_udpxy_status_page(timeout=3):
    """请求 udpxy 自带的 /status/ 页面, 解析出结构化数据"""
    port = 4022
    try:
        cfg = get_config()
        port = cfg["port"]
    except Exception:
        port = 4022
    # 用 udpxy 绑定的客户端接口 IP 访问 /status/ (不能用 127.0.0.1, 因 udpxy bind 到具体接口IP)
    # 取 bind_ifc(或动态检测 LAN 接口)的实际 IPv4 地址; 兜底 127.0.0.1
    host = "127.0.0.1"
    try:
        cfg = get_config()
        bind_ifc = cfg.get("bind_ifc") or detect_lan_interface()
        ip = get_interface_ip(bind_ifc)
        if ip:
            host = ip
    except Exception:
        pass
    url = f"http://{host}:{port}/status/"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "iptv-server/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
    except Exception as e:
        return {"success": False, "error": str(e), "port": port}

    # 进程表: Server Process ID / Accepting clients on / Multicast address / Active clients
    proc = {}
    m = re.search(r"<tr>\s*<td>(\d+)</td>\s*<td>([^<]+)</td>\s*<td>([^<]+)</td>\s*<td>(\d+)</td>", html, re.S)
    if m:
        proc = {
            "pid": m.group(1),
            "accepting": m.group(2),
            "mcast": m.group(3),
            "active_clients": m.group(4),
        }

    # Active clients 明细表: Process ID / Source / Destination / Throughput
    # 仅当 active_clients>0 时才出现在 status 页; 此时才有明细表可解析
    clients = []
    try:
        if proc.get("active_clients") and int(proc.get("active_clients", "0")) > 0:
            # 明细表标题 "Active clients:"(带冒号), 定位到第一个 </table>(进程表)之后
            first_tbl_end = html.find("</table>")
            if first_tbl_end != -1:
                rest = html[first_tbl_end:]
                ac_pos = rest.find("Active clients")
                if ac_pos != -1:
                    seg = rest[ac_pos:]
                    tbl_end = seg.find("</table>")
                    if tbl_end != -1:
                        seg = seg[:tbl_end]
                        cells = re.findall(r"<td[^>]*>([^<]*)</td>", seg, re.S)
                        cells = [c.strip() for c in cells if c.strip() != ""]
                        row = []
                        for c in cells:
                            row.append(c)
                            if len(row) == 4:
                                clients.append({"pid": row[0], "source": row[1], "dest": row[2], "throughput": row[3]})
                                row = []
    except Exception:
        clients = []

    return {
        "success": True,
        "port": port,
        "proc": proc,
        "clients": clients,
    }


@router.get("/status_page")
def get_udpxy_status_page():
    """获取 udpxy 自带的 /status/ 页面解析数据(进程/请求模板/版本)"""
    return _fetch_udpxy_status_page()
