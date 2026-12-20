"""小布的网络设置 - 后台定时任务
- DDNS 独立轮询线程:检测 IPv6 变化并更新解析(间隔可在前端配置,默认3分钟)
  前缀/重拨/租期变化时立即更新
- 共享目录状态刷新检查
"""
import threading
import time
import fcntl
import os

from . import config as app_config
from .logger import get_logger

log = get_logger("tasks")

_stop = threading.Event()
_threads = []

# 跨进程文件锁: 项目用多 uvicorn worker(主端口 port 双栈 + 下载 download_port 双栈, 各自独立进程),
# 每个进程 startup 都会调 start_all。若不加跨进程锁, DDNS 轮询等后台任务会被多个进程
# 各启动一份 → 并发更新同一批记录 → 重复更新 / 阿里云 DomainRecordDuplicate。
# 文件锁保证: 只有抢到锁的那一个进程才启动后台任务。
# 注意: 锁文件 fd 必须持久持有(存模块级), 若用局部变量会在函数返回后 GC 关 fd → 锁释放。
_TASK_LOCK_FILE = "/var/run/xiaobu-net-tasks.lock"
_task_lock_fd = None


def start_all():
    """启动所有后台任务(跨进程文件锁: 多个 worker 只有抢到锁的那一个真正启动, 避免重复)
    未抢到锁的进程: 直接 return, 仅作为 web 服务进程(其 uvicorn worker 本身不受影响)。"""
    global _task_lock_fd
    if _threads:
        return
    # 跨进程互斥: 抢不到锁说明另一 worker 已启动后台任务, 本进程跳过(web 服务仍正常)
    # 锁 fd 存全局变量 `_task_lock_fd` 持久持有(函数返回后不释放), 否则 fd 被 GC → 锁释放,
    # 后续进程会误抢到锁导致后台任务重复启动。
    if _task_lock_fd is None:
        try:
            _task_lock_fd = open(_TASK_LOCK_FILE, "w")
        except Exception as e:
            log.warning(f"创建后台任务锁文件失败({e}), 视为抢到锁")
            _task_lock_fd = True
    # 端口转发/反向代理的启动 apply 已改到下方 _ui_access_boot:
    # 必须等 ui_access 把 uhttpd/dropbear 的 80/22/443 收窄到 iStoreOS 的 IPv6 后再启动,
    # 否则启动早期 uhttpd 仍占 [::]:80/443, stream/rp 会 bind 失败。
    # ---- 以下为「只应启动一份」的后台任务, 用跨进程文件锁互斥 ----
    try:
        if _task_lock_fd is not True:
            fcntl.flock(_task_lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log.info("后台任务已由另一 worker 启动(抢锁失败), 本进程跳过后台任务")
        return
    except Exception:
        pass
    _stop.clear()
    t1 = threading.Thread(target=_ddns_loop, daemon=True)
    t1.start()
    _threads.append(t1)
    # SSL 证书自动续期(每日检查一次)
    try:
        _tc = threading.Thread(target=_cert_loop, daemon=True)
        _tc.start()
        _threads.append(_tc)
    except Exception as e:
        log.error(f"启动证书续期任务失败: {e}")
    # 首次安装/重启: 立即应用 ui_access 默认选中的 iStoreOS 地址到 80/22/443,
    # 空出其他 IPv6 的端口给端口转发/反向代理; 地址未就绪时 apply_if_changed 会跳过,
    # 由下面的 watchdog 在前缀就绪后补。
    try:
        import threading as _tu
        from .ui_access import apply_if_changed as _apply_ui_access
        def _ui_access_boot():
            import time as _tui
            _tui.sleep(5)   # 等服务启动/安装脚本收尾, 避免与当前 SSH 安装会话冲突
            try:
                ready = _apply_ui_access()
            except Exception as _e:
                log.error(f"启动应用 ui_access 失败: {_e}")
                ready = False
            if not ready:
                log.info("ui_access: 地址未就绪/应用失败, 等待 watchdog 自动应用后再启动端口转发/反向代理")
                return
            # 默认 iStoreOS 条目改用系统 WAN 下发地址后, 等新监听切换完成再清理历史自定义 /128
            try:
                from .virt_mac import cleanup_default_legacy_addr as _cleanup_def
                _cleanup_def()
            except Exception as _e2:
                log.warning(f"清理默认 iStoreOS 历史自定义地址失败: {_e2}")
            # ui_access 已把 80/22/443 收窄到 iStoreOS, 再启动端口转发/反向代理
            try:
                import asyncio as _ai
                from . import port_forward as _pf
                _ai.run(_pf.apply_maps())
            except Exception as _e:
                log.error(f"ui_access 后启动端口转发失败: {_e}")
            try:
                import asyncio as _ai2
                from . import reverse_proxy as _rp
                _ai2.run(_rp.apply_rules())
            except Exception as _e:
                log.error(f"ui_access 后启动反向代理失败: {_e}")
        _tu.Thread(target=_ui_access_boot, daemon=True).start()
    except Exception as e:
        log.error(f"启动 ui_access 线程失败: {e}")
    # 多IPv6 前缀变化自动跟随
    try:
        from .virt_mac import start_watchdog
        start_watchdog(interval=app_config.get("multiipv6_interval", 60))
    except Exception as e:
        log.error(f"启动多IPv6 watchdog 失败: {e}")
    # 启动时重写 域名→DNS 定向 conf 并重载 dnsmasq(防 /tmp 内存盘重启丢失)
    try:
        from .openclash import apply_dns_map
        apply_dns_map()
    except Exception as e:
        log.error(f"启动重写域名定向DNS失败: {e}")
    # OpenClash 装好后, 应用备份导入时暂存的配置(导入时未装 OpenClash 的情况)
    try:
        import threading as _toc
        _toc.Thread(target=_apply_pending_openclash, daemon=True).start()
    except Exception as e:
        log.error(f"启动应用暂存 OpenClash 配置失败: {e}")
    # 启动时重新 apply 端口转发(让 nginx 用当前前缀绑定, 避免重启后仍用持久化的旧前缀 conf)
    # 修复: 重启后 nginx portfwd 停留在旧前缀地址导致外网连不上(2026-08-13), 启动即重绑.
    # fix(2026-08-13 20:05): 旧代码用 lambda 裸调 async 协程 apply_maps() 实际不执行(只建协程对象
    # 即丢弃), 导致开机/重启后 nginx stream 不重新加载, 端口转发失效; 须用 asyncio.run 执行.
    try:
        import threading as _pt
        import asyncio as _ai
        from . import port_forward as _pf
        _pt.Thread(target=lambda: _ai.run(_pf.apply_maps()), daemon=True).start()
    except Exception as e:
        log.error(f"启动端口转发 apply 失败: {e}")
    # 启动时重新 apply 反向代理(重建 nginx, 让 http/https 监听地址跟随当前 DDNS 解析;
    # 避免重启后反代 nginx 丢失导致外网 wss 访问失效)
    try:
        import threading as _pt2
        import asyncio as _ai2
        from . import reverse_proxy as _rpmod
        def _rp_boot():
            try:
                _ai2.run(_rpmod.apply_rules())
            except Exception as _e:
                log.error(f"启动反向代理 apply 失败: {_e}")
            # 启动时不再调 _sync_firewall()(见上, 避免误删端口转发规则)
        _pt2.Thread(target=_rp_boot, daemon=True).start()
    except Exception as e:
        log.error(f"启动反向代理 apply 失败: {e}")
    # 服务启动时挂载所有启用的 SMB(服务重启/手动重启后状态保持一致; 开机由 fstab 已挂载,这里幂等兑底)
    try:
        import threading as _t
        _t.Thread(target=_mount_smb_on_start, daemon=True).start()
    except Exception as e:
        log.error(f"启动 SMB 挂载任务失败: {e}")
    # 服务启动时: 若「访问光猫」处于生效状态, 自动重放规则(重启后仍生效)
    try:
        from .lan_modem import apply_on_start, start_auto_heal
        import threading as _t3
        _t3.Thread(target=apply_on_start, daemon=True).start()
        start_auto_heal()  # 启动自动兑底线程(网络/接口变化丢规则后自动补回)
    except Exception as e:
        log.error(f"启动访问光猫规则重放失败: {e}")
    # STUN打洞后台监控(独立模块, 事件实时更新 + watchdog/对账 + 重启恢复)
    try:
        from .stun import start_monitor as _stun_start
        _stun_start()
    except Exception as e:
        log.error(f"启动 STUN 打洞后台任务失败: {e}")
    # WireGuard 后台监控(接口/打洞守护 + 流量采样 + Cloudflare 发现同步)
    try:
        from .wireguard import start_monitor as _wg_start
        _wg_start()
    except Exception as e:
        log.error(f"启动 WireGuard 后台任务失败: {e}")
    # 分享过期记录自动清理(每小时)
    try:
        _t2 = threading.Thread(target=_share_cleanup_loop, daemon=True)
        _t2.start()
        _threads.append(_t2)
    except Exception as e:
        log.error(f"启动分享清理任务失败: {e}")
    # IPv6 监听实时跟随(10s): 条目地址/前缀变化 → 重新生成并 reload http nginx
    try:
        _th = threading.Thread(target=_http_listen_watchdog, daemon=True)
        _th.start()
        _threads.append(_th)
    except Exception as e:
        log.error(f"启动 IPv6 监听跟随任务失败: {e}")
    # DNS 上游自动守护(根治): openclash 在跑->走 7874; 停/不存在->回退阿里DNS, 防 DDNS 宕机
    try:
        from .dns_guard import start as _dns_guard_start
        _dns_guard_start(interval=60)
    except Exception as e:
        log.error(f"启动 DNS 上游守护失败: {e}")
    log.info("后台任务已启动")


def _apply_pending_openclash():
    """OpenClash 装好后, 把备份导入时暂存的配置应用一遍。
    延迟 10 秒, 等 OpenClash 与网络就绪。"""
    try:
        time.sleep(10)
        from .backup import apply_pending_openclash
        apply_pending_openclash()
    except Exception as e:
        log.error(f"应用暂存 OpenClash 配置失败: {e}")


def _http_listen_watchdog():
    """IPv6 监听实时跟随(10s): 条目地址/前缀变化 → 重新生成并 reload http nginx;
    ui_access 占用了目标地址 → 只跳过 80, 保留服务端口。"""
    from . import ipv6_addr
    import subprocess
    import re as _re

    def _uci_get(k):
        try:
            r = subprocess.run(["uci", "get", k], capture_output=True, text=True, timeout=5)
            return (r.stdout or "").strip() if r.returncode == 0 else ""
        except Exception:
            return ""

    def _conf_addrs():
        try:
            with open("/etc/nginx/xiaobu-http.conf") as f:
                conf = f.read()
        except Exception:
            return set(), set()
        web = _uci_get("xiaobunet.config.port") or "1235"
        dl = _uci_get("xiaobunet.config.download_port") or "8090"
        pairs = _re.findall(r"listen\s+\[([0-9a-fA-F:]+)\]:(\d+);", conf)
        return ({ip for ip, p in pairs if p in (web, dl)},
                {ip for ip, p in pairs if p == "80"})

    def _listening(ip, port):
        """实际监听校验: 防止 conf 已写成新地址、但 nginx reload 失败(当时地址还没绑上)
        导致守护误判"已生效"而永不重试(2026-11-28 换前缀后 jnet 80/1235 失联即此原因)。"""
        if not ip:
            return True
        try:
            r = subprocess.run(["netstat", "-lnt"], capture_output=True, text=True, timeout=5)
            return f"{ip}:{port}" in (r.stdout or "")
        except Exception:
            return True

    while not _stop.is_set():
        try:
            val = _uci_get("xiaobunet.config.ipv6_listen") or "none"
            addr = ipv6_addr.resolve(val) if val not in ("none", "all", "") else ""
            addr80 = ""
            if addr and val.startswith("item:"):
                uhttp = _uci_get("uhttpd.main.listen_http")
                if f"[{addr}]:80" not in uhttp and "[::]:80" not in uhttp:
                    addr80 = addr
            cur6, cur80 = _conf_addrs()
            web_port = _uci_get("xiaobunet.config.port") or "1235"
            stale = (cur6 != ({addr} if addr else set())) or (cur80 != ({addr80} if addr80 else set()))
            # 配置一致但实际没在监听 -> 也触发修复(reload 失败留下的僵局)
            if not stale and not _listening(addr, web_port):
                stale = True
            if not stale and not _listening(addr80, "80"):
                stale = True
            if stale:
                subprocess.run(["/etc/init.d/xiaobu-net", "refresh_http_nginx"],
                               capture_output=True, text=True, timeout=30)
                log.info(f"IPv6 监听跟随: v6={addr or '无'} v80={addr80 or '无'}")
        except Exception:
            pass
        _stop.wait(10)


def _mount_smb_on_start():
    """服务启动后延迟挂载启用的 SMB(等待网络/DHCP 就绪)"""
    try:
        time.sleep(5)
        import asyncio
        from . import share as _share
        asyncio.run(_share.apply_smb())
    except Exception as e:
        log.error(f"服务启动挂载 SMB 失败: {e}")


def stop_all():
    _stop.set()


def _share_cleanup_loop():
    """定时清理已到期分享记录(默认每小时)"""
    from . import share as share_mod
    while True:
        if _stop.wait(3600):
            break
        try:
            share_mod._purge_expired_tokens()
        except Exception as e:
            log.warning(f"清理过期分享失败: {e}")


def _ddns_loop():
    """DDNS 独立轮询线程(不受 watchdog 影响)。
    每 interval 秒检测一次;
    一旦当前 IPv6 快照(含 WAN 公网地址 + 多IPv6条目地址)发生变化
    (重拨/租期到期/运营商变化/前缀变化都会体现为快照改变),立即触发一次全量更新。
    间隔从全局配置动态读取,前端改设置立即生效。"""
    from . import ddns as ddns_mod
    last_ips = None
    while True:
        try:
            interval = int(app_config.get("ddns_interval", 180))
            interval = max(5, min(86400, interval))
        except Exception:
            interval = 180
        # 等待 interval(期间 .wait 被 stop 唤醒则退出)
        if _stop.wait(interval):
            break
        try:
            records = ddns_mod._load_json(ddns_mod.RECORDS_FILE, [])
            # 无启用记录则仅记录快照不更新
            active = [r for r in records if r.get("enabled")]
            cands = ddns_mod._collect_candidates()
            current = {
                "ipv4": ddns_mod._get_wan_ipv4(),
                "ipv6": {c["label"]: c["ipv6"] for c in cands},
            }
            # 触发检测:快照变化 或 首次运行
            first = last_ips is None
            changed = (not first) and current != last_ips
            if changed:
                ddns_mod._log("检测到 IPv4/IPv6 变化(重拨/租期/前缀),立即更新")
                # DDNS 地址变化 -> 同步重应用反向代理(监听域名的解析地址随之更新)
                try:
                    from . import reverse_proxy as _rp
                    _rp._apply_now("DDNS地址变化自动同步")
                except Exception as _ex:
                    log.warning(f"DDNS变化同步反向代理失败: {_ex}")
                # 端口转发监听 IP 来源(多IPv6条目/接口地址)同步跟随
                try:
                    import asyncio as _ai_pf
                    from . import port_forward as _pf_mod
                    _ai_pf.run(_pf_mod.apply_maps())
                except Exception as _ex2:
                    log.warning(f"DDNS变化同步端口转发失败: {_ex2}")
            if active and (changed or first):
                if not ddns_mod._update_lock.acquire(blocking=False):
                    ddns_mod._log("DDNS 更新正在进行中,本轮轮询跳过")
                else:
                    try:
                        n = ddns_mod._update_all()
                    finally:
                        ddns_mod._update_lock.release()
                    if changed:
                        ddns_mod._log(f"地址变化自动更新完成,共更新 {n} 项解析(其余未变/跳过详情见上)")
                    else:
                        ddns_mod._log(f"首次轮询完成,共更新 {n} 项解析(其余未变/跳过详情见上)")
            last_ips = current
        except Exception as e:
            try:
                ddns_mod._log(f"轮询检测异常: {e}")
            except Exception:
                log.error(f"DDNS 检测异常: {e}")


def _cert_loop():
    """SSL 证书自动续期线程: 每 24 小时检查一次, 快到期自动 renew"""
    from . import cert as cert_mod
    while True:
        try:
            cert_mod.auto_renew_tick()
        except Exception as e:
            log.warning(f"证书自动续期检查异常: {e}")
        if _stop.wait(86400):
            break
