"""项目1：生成 LuCI IPv6 监听下拉候选（不依赖项目2 的 Python 代码）。

输出格式（每行）：分组|key|label|ipv6
分组：item（多IPv6条目，数据来自项目2 文件，不存在则为空）/ wan（wan口地址）
用法：python3 /usr/bin/iptv-server/app/ipv6_opts.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import ipv6_helper


def main():
    try:
        opts = ipv6_helper.list_options()
    except Exception:
        opts = []
    for o in opts:
        print("%s|%s|%s|%s" % (
            o.get("group", ""), o.get("key", ""), o.get("label", ""), o.get("ipv6", "")
        ))


if __name__ == "__main__":
    main()
