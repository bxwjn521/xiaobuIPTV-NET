"""端口映射 API - 四层端口转发（nginx stream）"""
import os as _os
import subprocess as _subprocess
import re as _re
import ipaddress as _ipaddress

from fastapi import APIRouter, HTTPException
from fastapi import Body

from . import config

from . import firewall_mgr

router = APIRouter()

NGINX_CONF = "/etc/nginx/iptv-stream.conf"
STREAM_CONF_DIR = "/etc/nginx/iptv-server-stream"
STREAM_CONF_FILE = f"{STREAM_CONF_DIR}/port_maps.conf"
NGINX_PID_FILE = "/run/iptv-server-nginx.pid"
NGINX_RELOAD_CMD = ["nginx", "-c", NGINX_CONF]

# 容器首次启动时默认添加的端口映射
_DEFAULT_PORT_MAPS = []


def _ensure_stream_dir():
    """确保 stream 配置目录存在"""
    _os.makedirs(STREAM_CONF_DIR, exist_ok=True)


def _is_nginx_running() -> bool:
    """独立 nginx 是否在运行(读独立 pid 文件)"""
    try:
        with open(NGINX_PID_FILE) as f:
            pid = int(f.read().strip() or 0)
        if pid > 0 and _os.path.exists(f"/proc/{pid}"):
            return True
    except Exception:
        pass
    return False


def _reload_nginx() -> bool:
    """重载独立 nginx: 在运行则发 HUP 信号, 否则启动。
    使用独立配置(/etc/nginx/iptv-stream.conf)与独立 pid(/run/iptv-server-nginx.pid),
    绝不碰系统 nginx 的 /run/nginx.pid。
    """
    try:
        if _is_nginx_running():
            with open(NGINX_PID_FILE) as f:
                pid = int(f.read().strip())
            _os.kill(pid, 1)  # SIGHUP = 重载配置
            return True
        # 未运行 → 启动(后台)
        with open("/dev/null", "rb") as devnull:
            _subprocess.Popen(
                NGINX_RELOAD_CMD,
                stdin=devnull, stdout=devnull, stderr=devnull,
                start_new_session=True,
            )
        # 等待 1 秒让 nginx 写 pid
        import time
        time.sleep(1)
        return _is_nginx_running()
    except Exception:
        return False


def _classify_listen(listen_ip: str):
    """判断监听地址类型，返回其要监听的协议栈。
    返回 None 表示无法识别（不生成配置）。
    """
    ip = (listen_ip or "").strip()
    if not ip:
        return None
    # IPv6: 含冒号（可能带方括号）
    if ":" in ip:
        return "ipv6"
    # IPv4: 纯数字点分（含 0.0.0.0）
    if all(ch.isdigit() or ch == "." for ch in ip):
        return "ipv4"
    # 其他（含字母）：视为域名 → 双栈
    return "both"


def _listen_addr(ip: str) -> str:
    """返回 nginx listen 指令可用的地址（IPv6 加方括号）"""
    ip = (ip or "0.0.0.0").strip()
    if ":" in ip:
        ip = ip.lstrip("[").rstrip("]")
        return f"[{ip}]"
    return ip


def _validate_host(host: str) -> bool:
    """校验是否为合法主机地址：域名 / IPv4 / IPv6。
    监听地址允许通配符 0.0.0.0 / ::（用 ipaddress 校验 IP）。
    """
    h = (host or "").strip()
    if not h or " " in h:
        return False
    if ":" in h:
        # IPv6（含通配 ::）
        h2 = h.lstrip("[").rstrip("]")
        try:
            _ipaddress.IPv6Address(h2)
            return True
        except ValueError:
            return False
    if all(c.isdigit() or c == "." for c in h):
        # IPv4（含 0.0.0.0）
        try:
            _ipaddress.IPv4Address(h)
            return True
        except ValueError:
            return False
    # 域名
    return bool(_re.fullmatch(r"[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*", h))


def _validate_port(p: str) -> bool:
    """校验端口 1-65535"""
    if not p or not str(p).isdigit():
        return False
    v = int(p)
    return 1 <= v <= 65535


def _generate_stream_config(maps: list) -> str:
    """根据端口映射规则生成 nginx stream 配置（只包含启用的规则）。
    每条规则根据勾选的协议栈监听：勾 IPv4 → 0.0.0.0，勾 IPv6 → [::]，
    同时勾则双栈全监听。TCP + UDP 各生成一个 server 块。
    兼容旧数据：listen_ip 为域名/空 → 双栈；具体 IPv4 → 仅v4；具体 IPv6 → 仅v6。"""
    import ipaddress as _ipa
    lines = ["# 端口映射规则（由 WEB 界面管理，请勿手动修改）"]

    def _family(ip: str):
        """返回 IPv4 / IPv6 / None(域名或非法/空)"""
        ip = (ip or "").strip().strip("[]")
        if not ip:
            return None
        try:
            return "IPv4" if _ipa.ip_address(ip).version == 4 else "IPv6"
        except Exception:
            return None

    added = 0
    for m in maps:
        if not m.get("enabled", True):
            continue
        local_port = m.get("local_port")
        target = m.get("target", "")
        if not local_port or not target:
            continue
        if ":" not in target:
            continue

        # 解析监听协议栈；旧数据(listen_ip)转成 v4/v6 勾选，新数据直接用 listen_v4/listen_v6
        v4 = bool(m.get("listen_v4"))
        v6 = bool(m.get("listen_v6"))
        if "listen_v4" not in m and "listen_v6" not in m:
            # 旧格式: 域名/空→双栈, 具体v4→仅v4, 具体v6→仅v6
            ip = m.get("listen_ip", "") or ""
            fam = _family(ip)
            if fam == "IPv4":
                v4, v6 = True, False
            elif fam == "IPv6":
                v4, v6 = False, True
            else:
                v4, v6 = True, True

        host, port = target.rsplit(":", 1)
        if not port.isdigit():
            continue

        addrs = []
        if v4:
            addrs.append("0.0.0.0")
        if v6:
            addrs.append("::")
        if not addrs:
            continue  # 都没勾: 不监听

        # 每个地址生成 TCP + UDP 两个 server 块
        for addr in addrs:
            listen = _listen_addr(addr)
            # TCP
            lines.append(f"\nserver {{\n    listen {listen}:{local_port};\n    proxy_pass {host}:{port};\n}}")
            # UDP
            lines.append(f"\nserver {{\n    listen {listen}:{local_port} udp;\n    proxy_pass {host}:{port};\n}}")
        added += 1

    if added == 0:
        lines.append("# (无端口映射规则)")
        lines.append("server {")
        lines.append("    listen 127.0.0.1:1;")
        lines.append("    proxy_pass 127.0.0.1:1;")
        lines.append("}")

    return "\n".join(lines) + "\n"


def _write_and_reload(maps: list) -> bool:
    """写入 stream 配置并重载独立 nginx(不碰系统 nginx)，原子写 + reload 失败回滚"""
    _ensure_stream_dir()
    config_text = _generate_stream_config(maps)

    # 先读旧配置（用于失败回滚）
    old_text = ""
    try:
        if _os.path.exists(STREAM_CONF_FILE):
            with open(STREAM_CONF_FILE, "r") as f:
                old_text = f.read()
    except Exception:
        old_text = ""

    # 原子写：临时文件 + rename
    tmp = STREAM_CONF_FILE + ".tmp"
    with open(tmp, "w") as f:
        f.write(config_text)
    _os.replace(tmp, STREAM_CONF_FILE)

    if not _reload_nginx():
        # reload 失败：回滚旧配置，避免工作配置被覆盖导致服务不可用
        try:
            with open(tmp, "w") as f:
                f.write(old_text)
            _os.replace(tmp, STREAM_CONF_FILE)
            _reload_nginx()
        except Exception:
            pass
        return False

    # 端口转发增/删/改/启停后，自动同步防火墙规则（统一 name=iptv-server, 置顶）。
    # sync_firewall 内部会阻塞 fw4 reload(可到 15s)，若在此同步执行会让"添加/删除"请求
    # 卡住好多秒才返回(前端弹窗迟迟不关)。改为后台线程执行：nginx 写入/reload 仍同步(快)，
    # 防火墙同步放到后台，前端秒回，防火墙随后自动生效。
    try:
        import threading as _threading
        _threading.Thread(
            target=_firewall_sync_async, daemon=True,
            name="portmap-fw-sync",
        ).start()
    except Exception:
        pass
    return True


def _firewall_sync_async():
    """后台线程内同步防火墙规则。异常仅记录，不影响主逻辑。"""
    try:
        firewall_mgr.sync_firewall()
    except Exception:
        pass


def get_running_ports() -> set:
    """获取当前配置中定义的端口"""
    ports = set()
    maps = config.get_port_maps()
    for m in maps:
        lp = m.get("local_port")
        if lp:
            ports.add(lp)
    return ports


# ==================== API 路由 ====================


@router.get("/api/port-maps")
async def get_port_maps():
    """获取所有端口映射规则及运行状态"""
    maps = config.get_port_maps()
    if not maps:
        maps = list(_DEFAULT_PORT_MAPS)
        config.save_port_maps(maps)
    running_ports = get_running_ports()
    for m in maps:
        enabled = m.get("enabled", True)
        m["running"] = enabled and (m.get("local_port") in running_ports)
    return {"maps": maps}


def _port_in_use(maps: list, listen_v4: bool, listen_v6: bool, local_port, skip_index=None):
    """检查端口是否已被占用。按勾选的协议栈判断：
    IPv4 勾选时若存在同为 IPv4 监听的同端口 → 冲突；IPv6 同理；IPv4/IPv6 可共存。
    返回被占用的规则，无则返回 None。"""
    for i, m in enumerate(maps):
        if skip_index is not None and i == skip_index:
            continue
        if m.get("local_port") != local_port:
            continue
        # 解析另一条的监听协议栈（新/旧格式都支持）
        mv4 = bool(m.get("listen_v4"))
        mv6 = bool(m.get("listen_v6"))
        if "listen_v4" not in m and "listen_v6" not in m:
            import ipaddress as _ipa
            ip = m.get("listen_ip", "") or ""
            ip2 = ip.strip().strip("[]")
            try:
                fam = "IPv4" if _ipa.ip_address(ip2).version == 4 else "IPv6"
            except Exception:
                fam = None
            if fam == "IPv4":
                mv4, mv6 = True, False
            elif fam == "IPv6":
                mv4, mv6 = False, True
            else:
                mv4, mv6 = True, True
        # 同协议栈且两边都监听该栈 → 端口冲突
        if (listen_v4 and mv4) or (listen_v6 and mv6):
            return m
    return None


@router.post("/api/port-maps")
async def add_port_map(data: dict = Body(...)):
    """添加端口映射规则（IPv4/IPv6 勾选监听）"""
    maps = config.get_port_maps()

    raw_port = str(data.get("local_port", "")).strip()
    target = str(data.get("target", "")).strip()
    listen_v4 = bool(data.get("listen_v4"))
    listen_v6 = bool(data.get("listen_v6"))

    if not raw_port or not target:
        raise HTTPException(400, "端口、目标地址/端口 都不能为空")
    if not listen_v4 and not listen_v6:
        raise HTTPException(400, "请至少勾选 IPv4 或 IPv6 监听")

    try:
        local_port = int(raw_port)
    except ValueError:
        raise HTTPException(400, "端口必须是数字")

    if local_port < 1 or local_port > 65535:
        raise HTTPException(400, "端口范围 1-65535")

    # 目标地址:port 解析并校验
    if ":" not in target:
        raise HTTPException(400, "目标地址格式不正确（应为 地址:端口）")
    t_host, t_port = target.rsplit(":", 1)
    if not _validate_host(t_host):
        raise HTTPException(400, "目标地址格式不正确（应为域名或IP地址）")
    if not _validate_port(t_port):
        raise HTTPException(400, "目标端口必须为 1-65535 的数字")

    # 检查端口冲突（按勾选协议栈）
    conflict = _port_in_use(maps, listen_v4, listen_v6, local_port)
    if conflict:
        raise HTTPException(400, f"{local_port} 端口已被占用（同协议栈）")

    remark = (data.get("remark") or "").strip()
    new_map = {"listen_v4": listen_v4, "listen_v6": listen_v6,
               "local_port": local_port, "target": target, "remark": remark}
    maps.append(new_map)
    config.save_port_maps(maps)
    _write_and_reload(maps)
    return {"success": True, "applied": True}


@router.put("/api/port-maps/{index}")
async def update_port_map(index: int, data: dict = Body(...)):
    """更新端口映射规则"""
    maps = config.get_port_maps()
    if index < 0 or index >= len(maps):
        raise HTTPException(404, "映射不存在")

    m = maps[index]
    raw_port = data.get("local_port")
    target = data.get("target")
    listen_v4 = data.get("listen_v4")
    listen_v6 = data.get("listen_v6")
    remark = data.get("remark")

    # 先算出更新后的完整值，全部校验通过后再落盘（与新增接口同一套校验）
    if raw_port is not None:
        try:
            local_port = int(raw_port)
        except (ValueError, TypeError):
            raise HTTPException(400, "端口必须是数字")
    else:
        local_port = m.get("local_port")
    try:
        local_port = int(local_port)
    except (ValueError, TypeError):
        raise HTTPException(400, "端口非法")
    if not (1 <= local_port <= 65535):
        raise HTTPException(400, "端口范围 1-65535")

    new_target = str(target).strip() if target is not None else str(m.get("target", "")).strip()
    if ":" not in new_target:
        raise HTTPException(400, "目标地址格式不正确（应为 地址:端口）")
    t_host, t_port = new_target.rsplit(":", 1)
    if not _validate_host(t_host):
        raise HTTPException(400, "目标地址格式不正确（应为域名或IP地址）")
    if not _validate_port(t_port):
        raise HTTPException(400, "目标端口必须为 1-65535 的数字")

    # 勾选协议栈（前端会传 listen_v4/listen_v6）
    if listen_v4 is not None:
        m["listen_v4"] = bool(listen_v4)
    if listen_v6 is not None:
        m["listen_v6"] = bool(listen_v6)
    # 旧数据(listen_ip)在新编辑时清除，避免残留
    if "listen_v4" in m or "listen_v6" in m:
        m.pop("listen_ip", None)
    # 若新旧都未勾，保持现状不让其全空监听
    v4 = bool(m.get("listen_v4", False))
    v6 = bool(m.get("listen_v6", False))
    if not v4 and not v6:
        raise HTTPException(400, "请至少勾选 IPv4 或 IPv6 监听")

    # 端口冲突检查（跳过自身）
    conflict = _port_in_use(maps, v4, v6, local_port, skip_index=index)
    if conflict:
        raise HTTPException(400, f"{local_port} 端口已被占用（同协议栈）")

    m["local_port"] = local_port
    m["target"] = new_target
    if remark is not None:
        m["remark"] = str(remark).strip()

    config.save_port_maps(maps)
    _write_and_reload(maps)
    return {"success": True}


@router.delete("/api/port-maps/{index}")
async def delete_port_map(index: int):
    """删除端口映射规则"""
    maps = config.get_port_maps()
    if index < 0 or index >= len(maps):
        raise HTTPException(404, "映射不存在")

    maps.pop(index)
    config.save_port_maps(maps)
    _write_and_reload(maps)
    return {"success": True}


@router.post("/api/port-maps/{index}/start")
async def start_port_map(index: int):
    """启用一条端口映射"""
    maps = config.get_port_maps()
    if index < 0 or index >= len(maps):
        raise HTTPException(404, "映射不存在")
    maps[index]["enabled"] = True
    config.save_port_maps(maps)
    ok = _write_and_reload(maps)
    if not ok:
        raise HTTPException(500, "启动失败（nginx reload 失败）")
    return {"success": True, "running": True}


@router.post("/api/port-maps/{index}/stop")
async def stop_port_map(index: int):
    """停用一条端口映射"""
    maps = config.get_port_maps()
    if index < 0 or index >= len(maps):
        raise HTTPException(404, "映射不存在")
    maps[index]["enabled"] = False
    config.save_port_maps(maps)
    ok = _write_and_reload(maps)
    if not ok:
        raise HTTPException(500, "停止失败（nginx reload 失败）")
    return {"success": True, "running": False}


# ==================== 代理转发端口 API ====================
# 代理转发端口写在 /etc/nginx/nginx.conf 的 http server 块（listen <port>）
# 与 stream 端口映射（iptv-server-stream/port_maps.conf）互不影响


def _nginx_conf_text() -> str:
    """读取独立 nginx 配置 (iptv-stream.conf)，不存在返回空串"""
    try:
        with open(NGINX_CONF, "r") as f:
            return f.read()
    except OSError:
        return ""


def _http_rest_after_block(text: str) -> str:
    """定位 http { 块并返回其起始之后的正文。找不到返回 None。"""
    m = _re.search(r"\bhttp\s*\{", text)
    if not m:
        return None
    return text[m.end():]


def _proxy_server_listen_port(rest: str):
    """在 http 块正文(rest)里定位『代理转发 server 块』的监听端口。
    代理转发 server 的特征: 含 `$proxy_target` 变量代理 或 `resolver` 指令。
    页面 server(proxy_pass 固定 http://127.0.0.1:12320/) 不含这些特征, 会被跳过。
    返回端口号(int)，找不到返回 None。
    """
    # 按 `server {` 切分，逐个 server 块判断
    idx = 0
    while True:
        start = rest.find("server {", idx)
        if start < 0:
            break
        # 找对应 server 块结束的 }
        depth = 1
        end = start + len("server {")
        while end < len(rest) and depth > 0:
            ch = rest[end]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        block = rest[start:end]
        # 代理转发 server 特征：使用 $proxy_target 变量 或 含 resolver（页面 server 都没有）
        if "$proxy_target" in block or "resolver" in block:
            m = _re.search(r"listen\s+(?:(?:\[[0-9a-fA-F:]+\]|[0-9a-fA-F.:]+):)?(\d{1,5})\s*;", block)
            if m:
                return int(m.group(1))
        idx = end + 1
    return None


def _get_proxy_port_from_conf() -> int:
    """从 nginx.conf 里 http 块中的『代理转发 server』解析监听端口。
    精确匹配含 $proxy_target/resolver 的 server 块, 不碰页面服务器端口。
    """
    text = _nginx_conf_text()
    if not text:
        return None
    rest = _http_rest_after_block(text)
    if rest is None:
        return None
    return _proxy_server_listen_port(rest)


def _set_proxy_port_in_conf(port: int) -> bool:
    """把 nginx.conf http 块内的代理 server 监听端口改为新端口（双栈 IPv4+IPv6）并 reload。
    支持两种现状：
    - 单独一行 `listen <port>;`（无地址） → 替换为双栈两行 listen 0.0.0.0:<port> / listen [::]:<port>
    - 已双栈 `listen 0.0.0.0:<port>;` + `listen [::]:<port>;` → 同步改两条
    """
    text = _nginx_conf_text()
    if not text:
        return False
    # 定位 http { 块
    m = _re.search(r"\bhttp\s*\{", text)
    if not m:
        return False
    header = text[:m.end()]
    rest = text[m.end():]

    # 精确定位『代理转发 server』的旧端口（不碰页面服务器端口）
    old_port = _proxy_server_listen_port(rest)
    if old_port is None:
        return False
    old_port = str(old_port)

    # 双栈目标：IPv4 + IPv6 两行
    new_lines = f"listen 0.0.0.0:{port};\n        listen [::]:{port};"

    # 情况A：已双栈（存在 listen [::]:<old_port>）→ 只替换端口数字（保留地址）
    if _re.search(r"listen\s+\[::\]:" + old_port, rest):
        new_rest, n = _re.subn(
            r"(listen\s+(?:(?:\[[0-9a-fA-F:]+\]|[0-9a-fA-F.:]+):)?)" + old_port + r"(\s*;)",
            lambda mo: mo.group(1) + str(port) + mo.group(2),
            rest, count=0)  # count=0 替换全部
        if n == 0:
            return False
    else:
        # 情况B：单行无地址 `listen <port>;` → 替换为双栈两行
        new_rest, n = _re.subn(
            r"listen\s+" + old_port + r"\s*;",
            lambda mo: new_lines.replace(chr(10), chr(10) + "        "),
            rest, count=1)
        if n == 0:
            return False

    try:
        with open(NGINX_CONF, "w") as f:
            f.write(header + new_rest)
    except OSError:
        return False
    # 重载独立 nginx(不碰系统 nginx)
    return _reload_nginx()


@router.get("/api/proxy/port")
async def get_proxy_port():
    """获取当前代理转发端口（优先从 nginx.conf 解析，其次 settings）"""
    conf_port = _get_proxy_port_from_conf()
    settings_port = config.get_settings().get("proxy_port")
    port = conf_port or settings_port or 1234
    return {"success": True, "port": port, "conf_port": conf_port, "settings_port": settings_port}


@router.post("/api/proxy/port")
async def set_proxy_port(data: dict = Body(...)):
    """设置代理转发端口：改 nginx.conf + reload + 更新 settings"""
    raw = str(data.get("port", "")).strip()
    if not raw.isdigit():
        raise HTTPException(400, "端口必须是数字")
    port = int(raw)
    if not (1 <= port <= 65535):
        raise HTTPException(400, "端口范围 1-65535")
    if _set_proxy_port_in_conf(port):
        # 同步 settings.json
        settings = config.get_settings()
        settings["proxy_port"] = port
        config.save_settings(settings)
        # 代理转发端口变更后，自动同步防火墙（释放旧端口，放行新端口）。
        # 后台线程执行，避免 fw4 reload 阻塞请求(代理端口变更也秒回)。
        try:
            import threading as _threading
            _threading.Thread(
                target=_firewall_sync_async, daemon=True,
                name="proxyp-port-fw-sync",
            ).start()
        except Exception:
            pass
        return {"success": True, "port": port, "restarted": True}
    raise HTTPException(500, "修改 nginx 配置失败（nginx reload 失败或未找到代理 listen）")
