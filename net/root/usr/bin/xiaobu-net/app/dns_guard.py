"""xiaobu-net - DNS 上游自动守护(根治 DDNS 宕机)
openclash 在跑(7874 监听)-> dnsmasq 上游指向 127.0.0.1#7874;
openclash 停/不存在(7874 无监听)-> 自动回退阿里 DNS, 不让 DDNS/域名解析一断全宕。
幂等: 当前上游与目标一致则不动, 不一致才改 uci + commit + 重启 dnsmasq。
"""
import threading

from . import system
from .logger import get_logger

log = get_logger("dns_guard")

OC_DNS_PORT = 7874
OC_UPSTREAM = "127.0.0.1#7874"          # openclash 运行时应指向的上游
ALI_DNS = ["223.5.5.5", "223.6.6.6", "2400:3200::1", "2400:3200::2"]  # 回退上游

_STOP = threading.Event()
_THREAD = None


def oc_dns_alive():
    """openclash 的 DNS(7874) 是否真的在监听(openclash 运行则通常监听 tcp/udp 7874)。"""
    ok, out = system.run_shell(
        'netstat -lntu 2>/dev/null | grep -E "[:.]7874 " | head -1', timeout=6
    )
    return bool(out and out.strip())


def _current_upstreams():
    """读取 dnsmasq 当前上游 server 列表(uci).
    用 uci get(直接取值, 空格分隔无引号) 而非 uci show(带单引号歧义), 避免比对误判。"""
    ok, out = system.run(["uci", "-q", "get", "dhcp.@dnsmasq[0].server"], timeout=6)
    vals = []
    if ok and out:
        for v in out.split():
            v = v.strip().strip("'").strip('"')
            if v and v not in vals:
                vals.append(v)
    return vals


def _want_oc():
    """当前是否该用 openclash DNS: 仅当 7874 在监听时. 否则回退阿里."""
    return oc_dns_alive()


def _commit_apply(servers):
    """把 dnsmasq 上游整体设为 servers(noresolv=1)。uci delete 整个 option 即移除其全部 list 值。"""
    system.run(["uci", "-q", "delete", "dhcp.@dnsmasq[0].server"], timeout=6)
    system.run(["uci", "-q", "set", "dhcp.@dnsmasq[0].noresolv=1"], timeout=6)
    for d in servers:
        system.run(["uci", "-q", "add_list", f"dhcp.@dnsmasq[0].server={d}"], timeout=6)
    system.run(["uci", "-q", "commit", "dhcp"], timeout=6)
    return True


def check_and_fix(force=False):
    """检测 upstream 是否与当前 openclash 状态匹配, 若不匹配则纠正并重启 dnsmasq.
    返回 (changed, use_oc)."""
    try:
        use_oc = _want_oc()
    except Exception as e:
        log.warning(f"dns_guard 探测 openclash DNS 失败({e}), 跳过本轮")
        return False, False
    want = [OC_UPSTREAM] if use_oc else ALI_DNS
    try:
        cur = _current_upstreams()
    except Exception as e:
        log.warning(f"dns_guard 读当前 upstream 失败({e})")
        return False, use_oc
    if not force and set(cur) == set(want):
        return False, use_oc
    _commit_apply(want)
    ok, _ = system.run(["/etc/init.d/dnsmasq", "restart"], timeout=25)
    log.warning(
        f"DNS 上游已{'纠正' if not force else '重置'}: openclash={'开' if use_oc else '关'}, "
        f"cur={cur} -> want={want}, dnsmasq重启={'ok' if ok else 'fail'}"
    )
    return True, use_oc


def _loop(interval):
    while not _STOP.wait(interval):
        try:
            changed, use_oc = check_and_fix()
            if changed:
                log.info(f"dns_guard 周期纠正: openclash={'开' if use_oc else '关'}")
        except Exception as e:
            log.warning(f"dns_guard 周期检查异常: {e}")


def start(interval=60):
    """启动 dns_guard 守护线程(带模块级防重). interval 默认 60 秒."""
    global _THREAD
    if _THREAD is not None and _THREAD.is_alive():
        return _THREAD
    # 启动先立即跑一次(自修复当前状态), 不阻塞
    try:
        changed, use_oc = check_and_fix()
        if changed:
            log.warning(f"dns_guard 启动即纠正: openclash={'开' if use_oc else '关'}")
    except Exception as e:
        log.warning(f"dns_guard 启动检查异常: {e}")
    _THREAD = threading.Thread(target=_loop, args=(interval,), daemon=True)
    _THREAD.start()
    log.info(f"dns_guard 守护已启动(间隔 {interval}s)")
    return _THREAD


def stop():
    _STOP.set()
