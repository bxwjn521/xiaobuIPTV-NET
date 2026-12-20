"""小布的网络设置 - 供 LuCI 界面生成 IPv6 监听下拉框选项
输出: 每行 分组|key|label|ipv6, 供 LuCI settings.htm / 项目1 cbi 调用。
分组: item(多IPv6条目) / wan(wan口地址)
只含公网 IPv6(排除 fe80/fd/fc/::1/多播)。可独立运行: python3 /usr/bin/xiaobu-net/app/ipv6_opts.py

纯标准库实现(复用 ipv6_addr), 不导入 fastapi/pydantic, 避免拖慢 LuCI 页面渲染。
"""
import json
import os
import re
import sys

sys.path.insert(0, "/usr/bin/xiaobu-net")

from app import ipv6_addr


def _load_multi_cfg():
    """项目2 多IPv6全局配置(iface_override/token); 与 virt_mac 读取同一文件。"""
    try:
        p = ipv6_addr.DATA_DIR / "multiipv6" / "config.json"
        d = json.loads(p.read_text(encoding="utf-8")) or {}
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _effective_iface(cfg):
    override = str(cfg.get("iface_override", "") or "").strip()
    if override and re.fullmatch(r"[a-zA-Z0-9_.-]{1,20}", override) and os.path.exists("/sys/class/net/" + override):
        return override
    return ipv6_addr._lan_dev()


def _get_pd_prefix(iface, token):
    """按 lan 当前 PD 前缀读取(跳过项目自建 token 地址), 与 virt_mac._get_pd_prefix 一致。"""
    ok, out = ipv6_addr._run(["ip", "-6", "addr", "show", "dev", iface])
    if not ok:
        return ""
    for line in out.splitlines():
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)/\d+", line)
        if not m:
            continue
        ip = m.group(1)
        if not ipv6_addr._is_public(ip):
            continue
        if token and (":" + token) in ip:
            continue
        base = ipv6_addr._prefix_of(ip)
        if base:
            return base
    return ""


def main():
    out = []
    # 1) 多IPv6条目(有则显示, 无则不显示这一类)
    try:
        entries = ipv6_addr.load_entries()
        for e in entries:
            ip = ipv6_addr.entry_addr(e)
            if not ipv6_addr._is_public(ip):
                continue
            eid = e.get("id", "")
            name = e.get("name") or eid
            out.append(f"item|{eid}|{name}|{ip}")
    except Exception:
        pass
    # 2) wan 口地址
    try:
        w = ipv6_addr.wan_ipv6()
        if ipv6_addr._is_public(w):
            out.append(f"wan|wan|wan口地址|{w}")
    except Exception:
        pass
    for o in out:
        print(o)


if __name__ == "__main__":
    main()
