"""小布的网络设置 - NAT 类型检测(独立模块)

纯 Python 标准库实现 STUN (RFC 3489 / RFC 5780):
- 从 WAN 接口 IPv4 发出 UDP STUN Binding 请求
- Test I: 获取公网映射地址
- Test II: CHANGE-REQUEST (change IP + port) -> Full Cone (NAT1)
- Test III: CHANGE-REQUEST (change port only) -> Restricted Cone (NAT2)
- Test IV: 请求 OTHER-ADDRESS -> Port Restricted Cone (NAT3)，否则 Symmetric (NAT4)

独立于 stun.py 的进程/Cloudflare 逻辑。
"""
import os
import time
import json
import socket
import struct
import random

MAGIC_COOKIE = 0x2112A442
MAGIC_BYTES = struct.pack("!I", MAGIC_COOKIE)

ATTR_MAPPED_ADDRESS = 0x0001
ATTR_CHANGE_REQUEST = 0x0003
ATTR_CHANGED_ADDRESS = 0x0005
ATTR_XOR_MAPPED_ADDRESS = 0x0020
ATTR_OTHER_ADDRESS = 0x802C

CHANGE_IP = 0x04
CHANGE_PORT = 0x02

STUN_SERVERS = [
    ("stun.miwifi.com", 3478),
    ("stun.chat.bilibili.com", 3478),
    ("stun.hitv.com", 3478),
]

NAT_NAMES = {
    "NO_NAT": ("公网 IPv4（无 NAT）", False),
    "NAT1": ("NAT1 全锥型（Full Cone）", True),
    "NAT2": ("NAT2 限制锥型（Restricted Cone）", False),
    "NAT3": ("NAT3 端口限制锥型（Port Restricted Cone）", False),
    "NAT4": ("NAT4 对称型（Symmetric）", False),
}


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


def _resolve_a(host, servers=("223.6.6.6", "223.5.5.5")):
    """用国内 DNS 解析真实 IPv4，避免 OpenClash fake-ip 干扰"""
    host = (host or "").strip()
    if not host:
        return []
    if host.replace(".", "").isdigit():
        return [host]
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
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 3478, socket.AF_INET, socket.SOCK_DGRAM)})
    except Exception:
        return []


def _pack_attr(atype, value):
    pad = (4 - (len(value) % 4)) % 4
    return struct.pack("!HH", atype, len(value)) + value + b"\x00" * pad


def _build_binding(tid, change_flags=None):
    attrs = b""
    if change_flags is not None:
        attrs = _pack_attr(ATTR_CHANGE_REQUEST, struct.pack("!I", change_flags))
    return struct.pack("!HHI", 0x0001, len(attrs), MAGIC_COOKIE) + tid + attrs


def _parse_addr_value(val):
    if len(val) < 8:
        return None
    fam = val[1]
    port = struct.unpack("!H", val[2:4])[0]
    if fam == 1 and len(val) >= 8:
        return socket.inet_ntoa(val[4:8]), port
    if fam == 2 and len(val) >= 20:
        return socket.inet_ntop(socket.AF_INET6, val[4:20]), port
    return None


def _parse_response(data, tid):
    if len(data) < 20:
        return None
    mtype = struct.unpack("!H", data[:2])[0]
    if mtype != 0x0101:
        return None
    if data[4:8] != MAGIC_BYTES or data[8:20] != tid:
        return None
    mlen = struct.unpack("!H", data[2:4])[0]
    end = min(len(data), 20 + mlen)
    off = 20
    mapped = None
    other = None
    while off + 4 <= end:
        atype, alen = struct.unpack("!HH", data[off:off + 4])
        off += 4
        val = data[off:off + alen]
        off += alen + ((4 - (alen % 4)) % 4)
        if atype == ATTR_XOR_MAPPED_ADDRESS and len(val) >= 8:
            fam = val[1]
            xport = struct.unpack("!H", val[2:4])[0] ^ (MAGIC_COOKIE >> 16)
            if fam == 1:
                xip = bytes(a ^ b for a, b in zip(val[4:8], MAGIC_BYTES))
                mapped = (socket.inet_ntoa(xip), xport)
            elif fam == 2 and len(val) >= 20:
                mask = MAGIC_BYTES + tid
                xip6 = bytes(a ^ b for a, b in zip(val[4:20], mask))
                mapped = (socket.inet_ntop(socket.AF_INET6, xip6), xport)
        elif atype == ATTR_MAPPED_ADDRESS and mapped is None:
            mapped = _parse_addr_value(val)
        elif atype == ATTR_OTHER_ADDRESS and other is None:
            other = _parse_addr_value(val)
        elif atype == ATTR_CHANGED_ADDRESS and other is None:
            other = _parse_addr_value(val)
    if not mapped:
        return None
    return {"mapped": mapped, "other": other}


def _request(sock, dest, change_flags=None, timeout=2.5):
    tid = os.urandom(12)
    pkt = _build_binding(tid, change_flags)
    try:
        sock.sendto(pkt, dest)
    except Exception:
        return None, None
    end = time.time() + timeout
    while True:
        left = end - time.time()
        if left <= 0:
            return None, None
        sock.settimeout(left)
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            return None, None
        except Exception:
            return None, None
        res = _parse_response(data, tid)
        if res:
            return res, addr


def _retry_request(sock, dest, change_flags=None, timeout=1.2, attempts=3):
    """STUN 请求带重试, 返回 (res, addr, 尝试次数), 避免公网 UDP 偶发丢包误判"""
    for i in range(max(1, attempts)):
        res, addr = _request(sock, dest, change_flags, timeout)
        if res:
            return res, addr, i + 1
        if i + 1 < attempts:
            time.sleep(0.15)
    return None, None, max(1, attempts)


def _open_socket(local_ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((local_ip or "", 0))
    except Exception:
        s.bind(("", 0))
    s.settimeout(1.5)
    return s


def detect_nat(local_ip=""):
    """执行 NAT 类型检测, 返回 dict(不抛异常)"""
    started = time.time()
    errors = []
    chosen = None
    # 找一个可用的 STUN 服务器(返回带 MAPPED 的 Binding 响应)
    for host, port in STUN_SERVERS:
        ips = _resolve_a(host)
        # 优先使用已知稳定支持 RFC5780 的主地址(如 miwifi 的 111.206.174.2),
        # 避免切到不稳定的镜像 IP 导致 CHANGE-REQUEST 偶发不响应
        def _ip_order(ip):
            pref = 0 if (host == "stun.miwifi.com" and ip == "111.206.174.2") else 1
            try:
                num = tuple(int(p) for p in ip.split("."))
            except Exception:
                num = (999,)
            return (pref, num)
        try:
            ips = sorted(ips, key=_ip_order)
        except Exception:
            pass
        for ip in ips[:2]:
            sock = None
            try:
                sock = _open_socket(local_ip)
                res, addr, at = _retry_request(sock, (ip, port), None, timeout=1.2, attempts=3)
                if res:
                    chosen = (host, port, ip, sock, res, addr, at)
                    break
                errors.append(f"{host}({ip}) 无响应")
            except Exception as e:
                errors.append(f"{host}({ip}) {e}")
                try:
                    sock and sock.close()
                except Exception:
                    pass
                sock = None
            if not chosen:
                try:
                    sock and sock.close()
                except Exception:
                    pass
        if chosen:
            break
    if not chosen:
        return {
            "success": False,
            "message": "NAT 检测失败: " + ("; ".join(errors[:3]) if errors else "STUN 服务器无响应"),
            "elapsed_ms": int((time.time() - started) * 1000),
        }

    host, port, primary_ip, sock, res1, addr1, at1 = chosen
    try:
        local_addr = sock.getsockname()
        local_ip_used = local_addr[0]
        local_port = local_addr[1]
        mapped = res1["mapped"]
        mapped_ip, mapped_port = mapped[0], mapped[1]
        other = res1.get("other")
        tests = {"test1": True, "test2": False, "test3": False, "test4": False}
        src = lambda a: f"{a[0]}:{a[1]}" if a else ""
        details = {
            "test1": {"status": "pass", "attempts": at1, "source": src(addr1)},
            "test2": {"status": "no_response", "attempts": 0, "source": ""},
            "test3": {"status": "no_response", "attempts": 0, "source": ""},
            "test4": {"status": "no_response", "attempts": 0, "source": ""},
        }

        if mapped_ip == local_ip_used and mapped_port == local_port:
            nat_type = "NO_NAT"
        elif not other:
            # 没有 OTHER-ADDRESS 无法做完整 RFC5780 分类
            return {
                "success": False,
                "message": "STUN 服务器未返回 OTHER-ADDRESS，无法完成 NAT 类型判定",
                "public_ip": mapped_ip,
                "public_port": mapped_port,
                "wan_ip": local_ip_used,
                "stun_server": f"{host}:{port} ({primary_ip})",
                "elapsed_ms": int((time.time() - started) * 1000),
            }
        else:
            def _test2_round(attempts=3, timeout=1.2):
                r, a, n = _retry_request(sock, (primary_ip, port), CHANGE_IP | CHANGE_PORT, timeout=timeout, attempts=attempts)
                total = n
                if r and a and (a[0] != primary_ip or a[1] != port):
                    return True, "pass", total, a
                # 部分服务器对同时 change IP+port 兼容不好, 再用"只换 IP"确认(目标仍是不同 IP)
                r2, a2, n2 = _retry_request(sock, (primary_ip, port), CHANGE_IP, timeout=timeout, attempts=attempts)
                total += n2
                if r2 and a2 and a2[0] != primary_ip:
                    return True, "pass", total, a2
                if r or r2:
                    return False, "fail", total, (a2 or a)
                return False, "no_response", total, None

            # Test II: 换 IP + 换端口 -> Full Cone (NAT1)
            ok2, st2, n2, sa2 = _test2_round(attempts=3, timeout=1.2)
            tests["test2"] = ok2
            details["test2"] = {"status": st2, "attempts": n2, "source": src(sa2)}
            time.sleep(0.15)

            # Test III: 只换端口 -> Restricted Cone (NAT2)
            r3, a3, n3 = _retry_request(sock, (primary_ip, port), CHANGE_PORT, timeout=1.2, attempts=3)
            ok3 = bool(r3 and a3 and a3[1] != port)
            tests["test3"] = ok3
            details["test3"] = {
                "status": "pass" if ok3 else ("fail" if r3 else "no_response"),
                "attempts": n3, "source": src(a3),
            }
            time.sleep(0.15)

            # Test IV: 请求 OTHER-ADDRESS -> Port Restricted Cone (NAT3)
            r4, a4, n4 = _retry_request(sock, other, None, timeout=1.2, attempts=3)
            ok4 = bool(r4)
            tests["test4"] = ok4
            details["test4"] = {
                "status": "pass" if ok4 else "no_response",
                "attempts": n4, "source": src(a4),
            }

            # 若第一轮没有判定为 NAT1, 再用 Test II 做一轮确认, 避免 UDP 偶发丢包误判
            if not tests["test2"]:
                ok2b, st2b, n2b, sa2b = _test2_round(attempts=2, timeout=1.0)
                if ok2b:
                    tests["test2"] = True
                    ok2, st2, n2, sa2 = ok2b, st2b, n2b, sa2b
                details["test2"]["attempts"] = int(details["test2"].get("attempts") or 0) + int(n2b)
                if ok2b:
                    details["test2"].update({"status": st2b, "source": src(sa2b)})

            if tests["test2"]:
                nat_type = "NAT1"
            elif tests["test3"]:
                nat_type = "NAT2"
            elif tests["test4"]:
                nat_type = "NAT3"
            else:
                nat_type = "NAT4"

        nat_name, punch_ok = NAT_NAMES.get(nat_type, (nat_type, False))
        return {
            "success": True,
            "nat_type": nat_type,
            "nat_name": nat_name,
            "punch_supported": bool(punch_ok),
            "public_ip": mapped_ip,
            "public_port": mapped_port,
            "wan_ip": local_ip_used,
            "local_port": local_port,
            "stun_server": f"{host}:{port} ({primary_ip})",
            "other_address": f"{other[0]}:{other[1]}" if other else "",
            "tests": tests,
            "test_states": {k: v.get("status") for k, v in details.items()},
            "test_details": details,
            "message": "检测完成",
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"NAT 检测异常: {e}",
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    finally:
        try:
            sock.close()
        except Exception:
            pass
