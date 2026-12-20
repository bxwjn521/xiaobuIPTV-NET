"""项目1 - 纯标准库 IPv6 地址解析/校验

供 init.d(生成 nginx 配置)、watchdog(10s 跟随)、保存校验 调用。
不导入 fastapi；复用 app/ipv6_helper.py（本身纯标准库）。

用法:
  python3 app/ipv6_resolve.py resolve <none|wan|item:<id>|具体IPv6>
  python3 app/ipv6_resolve.py check <same>    # 输出 JSON: addr/xb/ui
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import ipv6_helper

UI_ACCESS_FILE = "/app/data/xiaobu-net/multiipv6/ui_access.json"


def _uci_get(path):
    try:
        r = subprocess.run(["uci", "get", path], capture_output=True, text=True, timeout=5)
        return (r.stdout or "").strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _by_id(eid):
    for e in ipv6_helper.multiipv6_entries():
        if str(e.get("id", "")) == str(eid):
            return ipv6_helper.build_ipv6_from_entry(e) or ""
    return ""


def resolve(value):
    """把 ipv6_listen 取值解析成当前 IPv6（无方括号）；无效/未就绪返回空串。"""
    v = (value or "").strip()
    if v in ("", "none", "all"):
        return ""
    if v == "wan":
        return ipv6_helper.get_wan_ipv6() or ""
    if v.startswith("item:"):
        return _by_id(v[5:])
    return v.strip("[]")


def ui_access_addr():
    try:
        with open(UI_ACCESS_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f) or {}
    except Exception:
        return ""
    mode = cfg.get("mode")
    if mode == "wan":
        return ipv6_helper.get_wan_ipv6() or ""
    if mode == "item":
        return _by_id(cfg.get("item_id", ""))
    return ""


def check(value):
    return {
        "addr": resolve(value),
        "xb": resolve(_uci_get("xiaobunet.config.ipv6_listen")),
        "ui": ui_access_addr(),
    }


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    val = sys.argv[2] if len(sys.argv) > 2 else ""
    if cmd == "resolve":
        print(resolve(val))
    elif cmd == "check":
        print(json.dumps(check(val), ensure_ascii=False))
    else:
        print("")
