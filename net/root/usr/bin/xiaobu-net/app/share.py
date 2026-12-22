"""小布的网络设置 - 共享目录 + 公网下载 + 分享(功能7)
7.1 SMB 挂载(填 //IP/共享名/账号/密码,开机自动挂载)
7.2 公网无密码只读下载(方案C: 独立端口+双栈+token+白名单+限速)
7.3 分享(最小权限 token,可设有效期/一次性,只读)
7.4 文件管理(浏览/上传/下载/改名/删除/新建,自动+手动刷新)
"""
import os
import re
import json
import time
import threading
import shutil
import secrets
import socket
import ipaddress
import zipfile
import mimetypes
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse
from pydantic import BaseModel

from . import system
from . import config as app_config
from .logger import get_logger

log = get_logger("share")
router = APIRouter()

# 公开下载/分享页路由(不带 /api 前缀,供外部直接访问: /dl/{token})
# 与 /api/share/* 管理接口分开,避免被 include_router 加前缀
dl_router = APIRouter()

# 配置
SHARE_ROOT = Path("/mnt/share")          # 共享根(内含多个 SMB 挂载点)
MOUNT_DIR = Path("/mnt/share")           # SMB 挂载点根
FSTAB_MOUNT_PREFIX = "/mnt/share/"       # 本项目挂载前缀
CONF_FILE = app_config.DATA_DIR / "share/smb.json"
SHARES_FILE = app_config.DATA_DIR / "share/shares.json"
TOKENS_FILE = app_config.DATA_DIR / "share/tokens.json"

# 下载服务端口(方案C): 从配置读取(LuCI 可自定义),默认 8090
# 实际防火墙放行在 firewall_auto.py 读 app_config.get("download_port", 8090)
DOWNLOAD_PORT = app_config.get("download_port", 8090)


# ==================================================================
# 分享链接基础地址(对外访问前缀)
# 优先公网入口: STUN 映射到下载/页面端口 -> DDNS 绑定当前监听条目 -> 当前请求
# 避免管理员从内网 IP 打开管理页时, 复制出的分享链接是内网地址外网打不开
# ==================================================================
def _share_origin_from_request(request):
    try:
        host = (request.headers.get("host") or "").strip()
        scheme = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip() or (request.url.scheme or "http")
        if not host:
            return ""
        if ":" in host and not host.startswith("[") and host.count(":") > 1:
            host = f"[{host}]"
        return f"{scheme}://{host}".rstrip("/")
    except Exception:
        return ""


def _share_prefix_stun():
    """项目2 STUN 规则中映射到 下载端口/页面端口 的公网入口域名。"""
    try:
        from . import stun as stun_mod
        cfg = stun_mod._load_cfg()
        dl_port = int(app_config.get("download_port", 8090) or 8090)
        web_port = int(app_config.get("port", 1235) or 1235)
        cands = []
        for t in (cfg.get("tunnels") or []):
            if not isinstance(t, dict) or not t.get("enabled"):
                continue
            try:
                tp = int(t.get("target_port") or 0)
            except Exception:
                continue
            if tp not in (dl_port, web_port):
                continue
            domain = str(t.get("domain") or "").strip().rstrip("/")
            if not domain:
                continue
            https = bool(t.get("https"))
            ep = int(stun_mod._tunnel_entry_port(t) or (443 if https else 80))
            if ":" in domain and not domain.startswith("["):
                domain = f"[{domain}]"
            scheme = "https" if https else "http"
            default_ep = 443 if https else 80
            prefix = f"{scheme}://{domain}" + ("" if ep == default_ep else f":{ep}")
            prio = (0 if tp == dl_port else 1, 0 if https else 1, 0 if ep == 443 else 1, ep)
            cands.append((prio, prefix))
        if cands:
            cands.sort(key=lambda x: x[0])
            return cands[0][1]
    except Exception:
        pass
    return ""


def _share_prefix_ddns():
    """DDNS 记录中绑定到项目2 当前监听 IPv6 条目的域名 + 公网下载端口。"""
    try:
        from . import ipv6_addr
        listen = (ipv6_addr._uci_get("xiaobunet.config.ipv6_listen") or "").strip()
        if not listen.startswith("item:"):
            return ""
        item_id = listen[5:]
        if not item_id or not ipv6_addr.resolve(listen):
            return ""
        recs = _load(app_config.DATA_DIR / "ddns" / "records.json", [])
        if not isinstance(recs, list):
            return ""
        dl_port = int(app_config.get("download_port", 8090) or 8090)
        for r in recs:
            if not isinstance(r, dict) or r.get("enabled") is False:
                continue
            if str(r.get("ipv6_item_id") or "") != item_id:
                continue
            dom = str(r.get("domain") or "").strip().rstrip("/")
            if not dom:
                continue
            if ":" in dom and not dom.startswith("["):
                dom = f"[{dom}]"
            return f"http://{dom}" + ("" if dl_port == 80 else f":{dl_port}")
    except Exception:
        pass
    return ""


def _public_share_base(request):
    return _share_prefix_stun() or _share_prefix_ddns() or _share_origin_from_request(request)


def _load(path, default=None):
    try:
        if path.exists():
            return json.loads(path.read_text())
    except Exception as e:
        log.warning(f"读取 {path} 失败: {e}")
    return {} if default is None else default


def _save(path, data):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2))
        return True
    except Exception as e:
        log.error(f"写入 {path} 失败: {e}")
        return False


def _sync_share_firewall():
    """分享 token 变化后同步防火墙(下载端口 8090 仅在存在有效 token 时放行)。"""
    try:
        from .firewall_auto import sync_firewall
        sync_firewall()
    except Exception as e:
        log.warning(f"分享防火墙同步失败: {e}")


_share_fw_sync_lock = threading.Lock()
_share_fw_sync_running = False
_share_fw_sync_pending = False


def _sync_share_firewall_async():
    """后台同步分享防火墙(含 firewall reload, 可能耗时数秒)。
    分享创建/编辑/撤销立即返回, 不阻塞前端请求。"""
    global _share_fw_sync_running, _share_fw_sync_pending
    with _share_fw_sync_lock:
        if _share_fw_sync_running:
            _share_fw_sync_pending = True
            return
        _share_fw_sync_running = True

    def _worker():
        global _share_fw_sync_running, _share_fw_sync_pending
        while True:
            try:
                _sync_share_firewall()
            except Exception as e:
                log.warning(f"分享防火墙后台同步失败: {e}")
            with _share_fw_sync_lock:
                if _share_fw_sync_pending:
                    _share_fw_sync_pending = False
                    continue
                _share_fw_sync_running = False
                return

    try:
        threading.Thread(target=_worker, daemon=True, name="share-fw-sync").start()
    except Exception:
        with _share_fw_sync_lock:
            _share_fw_sync_running = False
        _sync_share_firewall()


def _safe_path(user_path, base=SHARE_ROOT):
    """路径白名单:确保解析后仍在 base 内(防目录穿越).
    用 relative_to 判断(按路径边界), 不能用 startswith——startswith 是字符串前缀匹配,
    会把 /mnt/share2 误判为 /mnt/share 的子路径导致越权访问。"""
    base = (base or SHARE_ROOT).resolve()
    p = (base / user_path).resolve()
    try:
        p.relative_to(base)
    except ValueError:
        return None
    return p


def _smb_syshidden_set(abs_path):
    """用 smbclient 读取当前目录的 Windows 属性,返回同时带 H(隐藏)+S(系统) 的条目名集合.
    abs_path: 已解析的绝对路径(Path). 无 smbclient 或读取失败时返回空集合(不过滤)."""
    try:
        shares = _load(SHARES_FILE, [])
        abs_str = str(abs_path)
        # 找到覆盖该路径的 SMB 挂载
        rec = None
        for s in shares:
            mp = (s.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{s['name']}").rstrip('/')
            if abs_str == mp or abs_str.startswith(mp + '/'):
                rec = s
                break
        if not rec or not rec.get("server") or not rec.get("share"):
            return set()
        if not shutil.which("smbclient"):
            return set()
        # SMB 相对路径(相对共享根)
        mp = (rec.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{rec['name']}").rstrip('/')
        rel = abs_str[len(mp):].strip('/')
        src = f"//{rec['server'].lstrip('/')}/{rec['share']}"
        auth = f"/tmp/.smb_auth_{rec.get('name','x')}.txt"
        try:
            with open(auth, "w") as f:
                f.write(f"username={rec.get('username','')}\n")
                f.write(f"password={rec.get('password','')}\n")
                f.write("domain=\n")
            cmd = ("cd " + (rel if rel else ".") + "; ls")
            ok, out = system.run(["smbclient", src, "-A", auth, "-c", cmd], timeout=8)
            if not ok:
                return set()
            hidden = set()
            for line in out.splitlines():
                # 格式:  名字  属性  大小  日期; 名字可能含空格,属性为字母组合
                m = re.match(r'^\s*(.*?)\s+([ADHRS]+)\s+(\d+)\s+.*$', line)
                if not m:
                    continue
                name, attrs = m.group(1), m.group(2)
                if name in (".", ".."):
                    continue
                if 'H' in attrs and 'S' in attrs:
                    hidden.add(name)
            return hidden
        finally:
            try:
                os.remove(auth)
            except Exception:
                pass
    except Exception as e:
        log.warning(f"smbclient 属性读取失败: {e}")
        return set()


# ==================================================================
# 7.1 SMB 挂载管理
# ==================================================================
class SmbIn(BaseModel):
    name: str                 # 挂载名(目录名)
    remark: str = ""          # 备注(显示在名称列)
    server: str               # //IP 或 //192.168.1.100
    share: str                # 共享名
    username: str = ""
    password: str = ""
    mount_point: str = ""     # 挂载到 /mnt/share/<name>
    enabled: bool = True
    options: str = ""         # 额外 cifs 选项



# ============ SMB 可达性探测 & 定时轮询 (2026-08-28) ============
REACH_POLL_INTERVAL = 30  # 后台轮询探测间隔(秒): 实时跟随电脑开/关机

# ping 探测服务器IP是否可达. 返回 True/False. 用 system.run 带超时, 永不阻塞主流程.
def _server_reachable(server):
    """ping 探测 SMB 服务器 IP 是否可达. server 形如 //192.168.1.33 或 192.168.1.33"""
    ip = server.strip().lstrip('/')
    if not ip:
        return False
    # 只取 IP(去掉可能的:端口)
    ip = ip.split(':')[0]
    try:
        # busybox ping: -c 1 -W 2 (1次,2秒超时)
        ok, _ = system.run(["ping", "-c", "1", "-W", "2", ip], timeout=5)
        return bool(ok)
    except Exception:
        return False

# 后台轮询线程: 每 REACH_POLL_INTERVAL 秒刷新所有 SMB 的可达+挂载状态到 shares 文件
# 逻辑(2026-08-28): 服务启用时才检测; 不通=主动卸载半死挂载点(清理残留)标记不可达; 通=若未挂载则挂载
# 前端只是配置数据存储, 不依赖真实挂载点; 真实挂载只在可达时创建, 永不产生半死挂载点.
def _should_retry_mount(mp, loop_count):
    """挂载失败降频: 连续失败越多, 重试间隔越长. 失败<=2次每次轮询都试; 之后每增加失败次数按比例拉长.
    返回当前轮询是否值得尝试挂载. 成功会清计数, 自动恢复高频."""
    with _mount_retry_lock:
        st = _mount_retry.get(mp)
        fails = st.get("fail_count", 0) if st else 0
    if fails <= 2:
        return True
    # 失败3次后每2轮试一次, 4次后每3轮, 以此类推(封顶每10轮), 约5~10分钟/次
    interval = min(fails - 1, 10)
    return (loop_count % interval) == 0


def _smb_poll_once(loop_count=1):
    """执行一次 SMB 挂载状态轮询(探测连通性+挂载/清理残留+刷状态到 shares.json).
    供后台轮询线程周期调用, 也供「刷新按钮」立即触发一次(立即反映最新可达/不可达)."""
    shares = _load(SHARES_FILE, [])
    for i, s in enumerate(shares):
        mp = s.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{s.get('name','')}"
        server = s.get("server", "")
        enable = s.get("enabled", True)
        if not enable:
            # 手动关闭: 不ping(不浪费), 但仍检查并清理残留挂载点(防残留堵系统, 2026-08-28)
            if _mount_point_exists(mp):
                _umount_stale(mp)
            shares[i]["mounted"] = False
            shares[i]["reachable"] = False
            shares[i]["mount_reason"] = "关闭服务"
            continue
        mounted = False
        # 仅启用的条目ping探测(带失败降频, 避免每30秒反复无谓尝试)
        if server:
            if _server_reachable(server):
                if not _mount_point_exists(mp):
                    if _should_retry_mount(mp, loop_count):
                        _do_mount(s)
                        mounted = _mount_point_exists(mp)
                else:
                    mounted = True
                reachable = True
            else:
                # 不可达: 主动卸载可能存在的半死挂载点, 清理残留, 防止堵死系统
                _umount_stale(mp)
                mounted = False
                reachable = False
        else:
            reachable = False
            mounted = False
        shares[i]["mounted"] = mounted
        shares[i]["reachable"] = reachable
        shares[i]["mount_reason"] = _get_mount_hint(mp, enable, mounted, reachable)
    _save(SHARES_FILE, shares)


def _smb_poll_loop():
    loop_count = 0
    while True:
        loop_count += 1
        try:
            _smb_poll_once(loop_count)
        except Exception as e:
            log.error(f"SMB轮询探测异常: {e}")
        time.sleep(REACH_POLL_INTERVAL)


@router.post("/smb/poll")
async def smb_poll_now():
    """立即触发一次 SMB 轮询(重新探测所有SMB连通性+状态), 返回最新列表.
    供前端刷新按钮调用, 手动刷新立即生效不需等30秒自动轮询(2026-08-28)."""
    import threading
    result = {}
    def _run():
        try:
            _smb_poll_once(0)  # 手动刷新用高频(loop_count=0 让 _should_retry_mount 尽可能true)
            result["ok"] = True
        except Exception as e:
            result["ok"] = False
            result["err"] = str(e)
    threading.Thread(target=_run, daemon=True).start()
    # 最多等 12 秒(覆盖ping超时+挂载), 避免接口无限挂
    waited = 0
    while "ok" not in result and waited < 12:
        time.sleep(0.2)
        waited += 0.2
    return {"success": result.get("ok", True), "data": _load(SHARES_FILE, [])}


@router.get("/smb")
async def list_smb():
    """列出 SMB 挂载(附已挂载状态+失败原因)
    修复: 不可达挂载点ismount会阻塞,所以检测异步执行,不卡住API(2026-08-28)
    状态判定: 服务器ping可达+挂载点存在=可用; ping不通=不可达; 停用=关闭服务(2026-08-28)
    后台每30秒轮询刷新状态(实时跟随电脑开关机)"""
    shares = _load(SHARES_FILE, [])
    # 先快速返回基本信息,完全不调用网络/ismount,绝对不阻塞
    for s in shares:
        # 已由后台轮询写入的 reachable/mounted 直接用; 无则标检测中
        if "reachable" not in s:
            s["reachable"] = None
        if "mounted" not in s:
            s["mounted"] = None
        s["mount_reason"] = s.get("mount_reason") or "检测中..."
    # 确保后台轮询线程已启动
    if not _smb_poll_started["flag"]:
        _smb_poll_started["flag"] = True
        threading.Thread(target=_smb_poll_loop, daemon=True).start()
    return {"success": True, "data": shares}

_smb_poll_started = {"flag": False}



@router.post("/smb")
async def add_smb(body: SmbIn):
    """新增 SMB 挂载(写 fstab,开机自动挂载)"""
    name = body.name.strip()
    if not re.match(r"^[a-zA-Z0-9_-]{1,32}$", name):
        raise HTTPException(400, "挂载名非法(字母数字_-)")
    mp = f"{FSTAB_MOUNT_PREFIX}{name}"
    shares = _load(SHARES_FILE, [])
    for s in shares:
        if s.get("name") == name:
            raise HTTPException(400, f"挂载 {name} 已存在")
    if not body.server.startswith("//"):
        raise HTTPException(400, "服务器格式应为 //IP")
    entry = {
        "name": name, "remark": body.remark, "server": body.server, "share": body.share,
        "username": body.username, "password": body.password,
        "mount_point": mp, "enabled": body.enabled, "options": body.options,
    }
    system.run_shell(f"mkdir -p {mp} 2>/dev/null")
    if body.enabled:
        # 手动新增: 启用时挂载必须成功, 否则不保存并返回失败原因
        ok, rtype, reason = _do_mount(entry)
        if not ok:
            _rmdir_quiet(mp)
            raise HTTPException(400, f"挂载失败: {reason}")
    # 写入 fstab(开机自动挂载)
    _write_fstab_entry(entry)
    shares.append(entry)
    _save(SHARES_FILE, shares)
    log.info(f"新增 SMB 挂载 {name} -> {body.server}/{body.share}")
    return {"success": True, "message": f"挂载 {name} 已添加"}


@router.put("/smb/{index}")
async def update_smb(index: str, body: SmbIn):
    # 兼容前端传字符串index(修复编辑按钮打不开: 2026-08-28)
    try:
        index = int(index)
    except ValueError:
        raise HTTPException(404, "挂载不存在")
    """修改 SMB 挂载"""
    shares = _load(SHARES_FILE, [])
    if index >= len(shares):
        raise HTTPException(404, "挂载不存在")
    old = shares[index]
    # 卸载旧挂载
    _do_umount(old.get("mount_point", ""))
    mp = f"{FSTAB_MOUNT_PREFIX}{body.name.strip()}"
    shares[index] = {
        "name": body.name.strip(), "remark": body.remark, "server": body.server, "share": body.share,
        "username": body.username, "password": body.password,
        "mount_point": mp, "enabled": body.enabled, "options": body.options,
    }
    _rewrite_fstab(shares)
    _save(SHARES_FILE, shares)
    if body.enabled:
        system.run_shell(f"mkdir -p {mp} 2>/dev/null")
        ok, rtype, reason = _do_mount(shares[index])
        if not ok and rtype == "network":
            _ensure_mounted(shares[index])  # 网络原因: 后台重试
    log.info(f"修改 SMB 挂载[{index}]")
    return {"success": True, "message": "已更新"}


@router.delete("/smb/{index}")
async def delete_smb(index: str):
    # 兼容前端传字符串index
    try:
        index = int(index)
    except ValueError:
        raise HTTPException(404, "挂载不存在")
    """删除 SMB 挂载"""
    shares = _load(SHARES_FILE, [])
    if index >= len(shares):
        raise HTTPException(404, "挂载不存在")
    _do_umount(shares[index].get("mount_point", ""))
    shares.pop(index)
    _rewrite_fstab(shares)
    _save(SHARES_FILE, shares)
    log.info(f"删除 SMB 挂载[{index}]")
    return {"success": True, "message": "已删除"}


@router.post("/smb/apply")
async def apply_smb():
    """重新挂载所有启用的 SMB(服务重启/开机后调用). 网络原因后台重试, 配置/账密错误一次即停.
    修复: 每个挂载独立线程+超时,一个挂载卡住不会影响其他所有SMB(2026-08-28)."""
    shares = _load(SHARES_FILE, [])
    ok_count = [0]  # 用列表让闭包可修改
    
    def _mount_worker(s):
        """单个SMB挂载工作线程:独立执行,不阻塞其他"""
        if not s.get("enabled"):
            return
        mp = s.get("mount_point", "")
        system.run_shell(f"mkdir -p {mp} 2>/dev/null")
        ok, rtype, reason = _do_mount(s)
        if ok:
            with _mount_retry_lock:
                ok_count[0] += 1
            _mount_success_clear(mp)
            log.info(f"SMB[{s.get('name')}] 挂载成功")
        elif rtype == "network":
            _ensure_mounted(s)  # 网络原因: 后台无限重试
        else:
            log.warning(f"SMB[{s.get('name')}] 挂载失败({reason}),停止重试")
    
    # 每个挂载启动独立线程,并行不阻塞,一个卡住不影响其他
    import threading
    for s in shares:
        if s.get("enabled"):
            t = threading.Thread(target=_mount_worker, args=(s,), daemon=True)
            t.start()
    
    return {"success": True, "message": f"SMB挂载已启动(后台并行), 成功计数将在日志更新"}


class SmbToggleIn(BaseModel):
    enabled: bool


@router.post("/smb/{index}/toggle")
async def toggle_smb(index: int, body: SmbToggleIn):
    """切换启用/停用: 改写 state 存服务器,联动挂载/卸载,并重写 fstab 保证开机自启一致"""
    shares = _load(SHARES_FILE, [])
    if index >= len(shares):
        raise HTTPException(404, "挂载不存在")
    s = shares[index]
    s["enabled"] = body.enabled
    mp = s.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{s.get('name','')}"
    s["mount_point"] = mp
    if body.enabled:
        # 启用: 写入 fstab(开机自启) + 同步判定连通性(可达即挂载, 不可达快速返回不卡死),
        # 立即把最新 reachable/mounted 写入 shares.json, 前端刷新即可显示绿/黄, 无需等后台轮询(2026-08-28)
        _write_fstab_entry(s)
        # 同步挂载判定: _do_mount 先 ping(约2s), 不可达快速返回不阻塞, 可达则立即挂载
        ok, rtype, reason = _do_mount(s)
        server = s.get("server", "")
        reachable = _server_reachable(server)  # 再探测一次确认可达性
        mounted = _mount_point_exists(mp)
        s["reachable"] = reachable
        s["mounted"] = mounted
        s["mount_reason"] = _get_mount_hint(mp, True, mounted, reachable)
        _save(SHARES_FILE, shares)
        if not ok and rtype == "network":
            # 不可达: 后台持续重试, 等可达后自动挂载
            _ensure_mounted(s)
        else:
            _mount_success_clear(mp)
        log.info(f"SMB 挂载[{index}] 启用: reachable={reachable}, mounted={mounted}, reason={s['mount_reason']}")
    else:
        # 停用: 卸载 + 从 fstab 移除(不再开机自启) + 清重试计数 + 同步更新状态(立即显示灰色, 2026-08-28)
        _mount_success_clear(mp)
        _do_umount(mp)
        _rewrite_fstab_refresh_all(shares)
        s["reachable"] = False
        s["mounted"] = False
        s["mount_reason"] = "关闭服务"
        _save(SHARES_FILE, shares)
    log.info(f"SMB 挂载[{index}] 切换为 {'启用' if body.enabled else '停用'}")
    return {"success": True, "message": "已启用" if body.enabled else "已停用",
            "enabled": body.enabled}


def _rewrite_fstab_refresh_all(shares):
    """重建 fstab,只保留本项目 enabled 的 SMB 条目(其余系统条目不动)"""
    try:
        if not os.path.exists("/etc/fstab"):
            Path("/etc/fstab").write_text("")
        lines = Path("/etc/fstab").read_text().splitlines()
        kept = [l for l in lines if (FSTAB_MOUNT_PREFIX not in l) or ("cifs" not in l)]
        for s in shares:
            if s.get("enabled"):
                kept.append(_fstab_line(s))
        Path("/etc/fstab").write_text("\n".join(kept) + "\n")
    except Exception as e:
        log.error(f"重写 fstab 失败: {e}")


def _write_fstab_entry(entry):
    """写入单条 fstab 记录"""
    mp = entry.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{entry['name']}"
    line = f"//{entry['server'].lstrip('/')}/{entry['share']} {mp} cifs "
    opts = []
    if entry.get("username"):
        opts.append(f"username={entry['username']}")
    if entry.get("password"):
        opts.append(f"password={entry['password']}")
    opts.append("uid=0,gid=0,iocharset=utf8,vers=3.0,timeout=10,bg")
    if entry.get("options"):
        opts.append(entry["options"])
    line += ",".join(opts) + " 0 0"
    # 追加到 fstab(检查是否已存在)
    if os.path.exists("/etc/fstab"):
        content = Path("/etc/fstab").read_text()
        if mp in content:
            return
    try:
        with open("/etc/fstab", "a") as f:
            f.write(line + "\n")
    except Exception as e:
        log.error(f"写 fstab 失败: {e}")


def _rewrite_fstab(shares):
    """按当前 SMB 列表重建 fstab 中的本项目条目(保留系统其他条目). 只保留 enabled 的条目."""
    try:
        if not os.path.exists("/etc/fstab"):
            Path("/etc/fstab").write_text("")
        lines = Path("/etc/fstab").read_text().splitlines()
        # 去掉本项目的旧条目(挂载点在 /mnt/share/ 且含 cifs; 注意 fstab 行以 //源 开头)
        kept = [l for l in lines if (FSTAB_MOUNT_PREFIX not in l) or ("cifs" not in l)]
        for s in shares:
            if s.get("enabled"):
                kept.append(_fstab_line(s))
        Path("/etc/fstab").write_text("\n".join(kept) + "\n")
    except Exception as e:
        log.error(f"重写 fstab 失败: {e}")


def _fstab_line(s):
    mp = s.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{s['name']}"
    opts = []
    if s.get("username"):
        opts.append(f"username={s['username']}")
    if s.get("password"):
        opts.append(f"password={s['password']}")
    opts.append("uid=0,gid=0,iocharset=utf8,vers=3.0")
    if s.get("options"):
        opts.append(s["options"])
    return f"//{s['server'].lstrip('/')}/{s['share']} {mp} cifs {','.join(opts)} 0 0"


def _mount_error_detail():
    """读内核日志最后一条 CIFS 错误状态,辅助区分账密/配置类错误"""
    try:
        ok, out = system.run(["sh", "-c", "dmesg | grep -i cifs | tail -1"])
        if ok and out:
            return out
    except Exception:
        pass
    return ""


def _classify_mount_failure(out, dmesg_line):
    """分类挂载失败: ok/auth(账密)/config(配置)/network(网络)"""
    s = ("%s %s" % (out, dmesg_line)).lower()
    if "timed out" in s or "host is down" in s or "no route to host" in s \
       or "connection timed out" in s or "connection refused" in s or "network is unreachable" in s:
        return "network"
    if "logon_failure" in s or "logon failure" in s or "permission denied" in s \
       or "access denied" in s or "0xc000006d" in s or "status_logon" in s:
        return "auth"
    if "does not exist" in s or "not found" in s or "no such" in s \
       or "not a valid share" in s or "error(2)" in s or "error(3)" in s:
        return "config"
    # 其它(含空输出/泛泛"cannot mount read-only")默认按网络处理:
    # 宁可无限重试, 也不把临时网络抖动误判为永久配置错误直接停
    return "network"


_REASON_MSG = {
    "auth": "账号或密码错误",
    "config": "共享名或路径不存在 / 配置错误",
    "network": "网络连不上(将自动重试)",
}


def _mount_point_exists(mp):
    """读 /proc/mounts 判断挂载点是否存在(纯文本读,不触发内核IO,绝不卡死). mp 需为规范路径"""
    if not mp:
        return False
    try:
        for line in Path("/proc/mounts").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == mp:
                return True
    except Exception:
        pass
    return False


def _umount_stale(mp):
    """强制卸载可能存在的半死挂载点(umount -l 懒卸载, 不阻塞). 用于连通性检测不通时清理残留."""
    if not mp:
        return
    if _mount_point_exists(mp):
        try:
            system.run_shell(f"umount -l {mp} 2>/dev/null")
        except Exception as e:
            log.warning(f"清理半死挂载点 {mp} 失败: {e}")


def _resolve_smb_mount_ip(server):
    """解析 SMB 服务器域名对应的连接地址, 供 mount 的 ip= 选项使用。
    本机 mount.cifs 对只有 IPv6 AAAA 的域名会报 Unable to determine destination address /
    Host is unreachable; 显式传 ip=<地址>(IPv4 或 IPv6 均可)可正常连接。
    服务器本身就是字面 IP 时无需返回 ip=。"""
    if not server or not str(server).startswith("//"):
        return ""
    host = str(server).lstrip("/").split("/", 1)[0].strip().strip("[]")
    if not host:
        return ""
    try:
        ipaddress.ip_address(host)
        return ""
    except Exception:
        pass
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except Exception:
        return ""
    v4, v6 = [], []
    for fam, _st, _proto, _canon, sockaddr in infos:
        if not sockaddr:
            continue
        addr = str(sockaddr[0] or "").split("%")[0]
        if not addr:
            continue
        if fam == socket.AF_INET:
            v4.append(addr)
        elif fam == socket.AF_INET6:
            v6.append(addr)
    addrs = list(dict.fromkeys(v4 + v6))
    return addrs[0] if addrs else ""


def _do_mount(entry, timeout=20):
    """挂载单个 SMB. 返回 (ok, rtype, reason). rtype: ok/auth/config/network
    修复(2026-08-28): 先连通性预检, 不通则清理半死挂载点并返回不可达, 绝不碰ismount/makedirs(不卡死);
    通才执行 mount 创建真实挂载点. 前端只是配置数据不依赖真实挂载点."""
    mp = entry.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{entry['name']}"
    server = entry.get("server", "")
    # 先连通性预检(ping). 不通: 清理半死挂载点残留, 返回不可达(不做任何挂载点IO)
    if not _server_reachable(server):
        _umount_stale(mp)
        _record_mount_result(mp, "network", "网络连不上,不可达")
        return False, "network", "网络连不上,不可达"
    # 服务器可达: 若已挂载则直接返回
    if _mount_point_exists(mp):
        return True, "ok", "已挂载(可达)"
    # 确保挂载点目录存在(用 mkdir -p 命令, 避免 python 对半死目录 stat 卡死)
    system.run_shell(f"mkdir -p {mp} 2>/dev/null")
    src = f"//{entry['server'].lstrip('/')}/{entry['share']}"
    opts = f"username={entry.get('username','')},password={entry.get('password','')},iocharset=utf8,vers=3.0"
    # 域名解析为 IPv4/IPv6 后显式传给 cifs 内核, 否则只有 AAAA 的域名(DDNS+端口转发)无法挂载
    mount_ip = _resolve_smb_mount_ip(entry.get("server", ""))
    if mount_ip:
        opts += f",ip={mount_ip}"
    cmd = ["mount", "-t", "cifs", src, mp, "-o", opts]
    ok, out = system.run(cmd, timeout=timeout)
    if ok:
        _mount_success_clear(mp)
        return True, "ok", "已挂载(可达)"
    rtype = _classify_mount_failure(out, _mount_error_detail())
    reason = _REASON_MSG.get(rtype, "挂载失败")
    _record_mount_result(mp, rtype, reason)
    return False, rtype, reason


def _record_mount_result(mp, rtype, reason):
    """记录最近一次挂载结果(供绿圈hover显示原因), 并累加失败计数(供降频重试用, 2026-08-28)"""
    with _mount_retry_lock:
        st = _mount_retry.get(mp, {})
        st["rtype"] = rtype
        st["reason"] = reason
        st["fail_count"] = st.get("fail_count", 0) + 1
        _mount_retry[mp] = st


def _get_mount_hint(mp, enabled, mounted=None, reachable=None):
    """返回状态点提示: 绿=可达正常, 黄=不可达(服务器关机/网络断), 灰=已关闭服务(未启用)
    mounted 来自后台轮询,不重新挂载,避免阻塞"""
    if enabled is False:
        return "关闭服务"
    # 已检测完成
    if reachable is False:
        return "网络连不上,不可达"
    if mounted:
        return "已挂载(可达)"
    with _mount_retry_lock:
        st = _mount_retry.get(mp)
        if st:
            if st.get("rtype") == "network":
                return "网络连不上,自动重试中"
            return st.get("reason", "挂载失败")
    return "待挂载"


def _rmdir_quiet(mp):
    try:
        # 安全: 用 /proc/mounts 判断是否挂载点(不stat, 不卡死). 未挂载才尝试 rmdir 空目录
        if mp and not _mount_point_exists(mp):
            system.run_shell(f"rmdir {mp} 2>/dev/null")
    except Exception:
        pass


# 挂载失败重试状态(限流日志): key=挂载点 -> {fail_count, last_log_ts}
_mount_retry = {}
_mount_retry_lock = threading.Lock()
MOUNT_RETRY_INTERVAL = 180  # 重试间隔 3 分钟
MOUNT_RETRY_LOG_EVERY = 5    # 连续失败每几次记一条日志(限流)


def _log_mount_failure(mp, src, out):
    """挂载失败日志限流: 连续失败只记第1条,之后每 MOUNT_RETRY_LOG_EVERY 次记一条"""
    now = time.time()
    with _mount_retry_lock:
        st = _mount_retry.get(mp, {"fail_count": 0})
        st["fail_count"] = st.get("fail_count", 0) + 1
        _mount_retry[mp] = st
        c = st["fail_count"]
    if c == 1 or c % MOUNT_RETRY_LOG_EVERY == 0:
        log.warning(f"挂载 {src} 失败(第{c}次): {out[:100]}")


def _mount_success_clear(mp):
    """挂载成功时清除失败计数"""
    with _mount_retry_lock:
        _mount_retry.pop(mp, None)


def _ensure_mounted(entry):
    """启用挂载后台重试: 已由全局轮询线程(_smb_poll_loop 每30秒)统一接管, 无需额外常驻线程(2026-08-28).
    轮询会对所有启用的SMB自动探测连通性, 可达即挂载, 不可达即清理残留. 此函数仅记录, 不启动线程."""
    name = entry.get("name", "")
    mp = entry.get("mount_point") or f"{FSTAB_MOUNT_PREFIX}{name}"
    log.info(f"SMB[{name}] 启用后将由后台轮询自动处理挂载/重试")
    _mount_success_clear(mp)


def _do_umount(mp):
    if mp and _mount_point_exists(mp):
        system.run_shell(f"umount -l {mp} 2>/dev/null")


# ==================================================================
# 7.4 文件管理
# ==================================================================
@router.get("/list")
async def list_files(path: str = ""):
    """列出目录内容(路径相对共享根)"""
    base = _safe_path("")
    p = _safe_path(path)
    if not p:
        raise HTTPException(400, "非法路径")
    if not p.exists():
        raise HTTPException(404, "路径不存在")
    if p.is_dir():
        items = []
        try:
            for f in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
                try:
                    st = f.stat()
                    items.append({
                        "name": f.name,
                        "is_dir": f.is_dir(),
                        "size": st.st_size if not f.is_dir() else 0,
                        "mtime": int(st.st_mtime),
                        "path": str(f.relative_to(base)),
                    })
                except Exception:
                    pass
        except PermissionError:
            pass
        # 按 Windows 属性过滤: 仅隐藏同时带 H(hidden)+S(system) 的系统级隐藏项
        hidden = _smb_syshidden_set(p)
        if hidden:
            items = [it for it in items if it["name"] not in hidden]
        return {"success": True, "data": {"items": items, "path": path}}
    else:
        return {"success": True, "data": {"file": str(p.relative_to(base)),
                                          "name": p.name, "size": p.stat().st_size}}


@router.post("/mkdir")
async def mkdir(body: dict):
    """新建文件夹"""
    base = _safe_path("")
    p = _safe_path(body.get("path", ""))
    if not p:
        raise HTTPException(400, "非法路径")
    try:
        p.mkdir(parents=True, exist_ok=True)
        return {"success": True, "message": "已创建"}
    except Exception as e:
        raise HTTPException(500, f"创建失败: {e}")


@router.post("/rename")
async def rename(body: dict):
    """重命名"""
    base = _safe_path("")
    src = _safe_path(body.get("src", ""))
    dst = _safe_path(body.get("dst", ""))
    if not src or not dst:
        raise HTTPException(400, "非法路径")
    if not src.exists():
        raise HTTPException(404, "源不存在")
    if dst.exists():
        raise HTTPException(400, "目标已存在")
    try:
        src.rename(dst)
        return {"success": True, "message": "已重命名"}
    except Exception as e:
        raise HTTPException(500, f"失败: {e}")


@router.delete("/delete")
async def delete(path: str = ""):
    """删除文件/文件夹(递归)"""
    p = _safe_path(path)
    if not p or str(p) == str(SHARE_ROOT.resolve()):
        raise HTTPException(400, "非法路径")
    if not p.exists():
        raise HTTPException(404, "路径不存在")
    try:
        if p.is_dir():
            shutil.rmtree(p)
        else:
            p.unlink()
        return {"success": True, "message": "已删除"}
    except Exception as e:
        raise HTTPException(500, f"删除失败: {e}")


@router.post("/upload")
async def upload(path: str = "", filename: str = ""):
    """上传文件(multipart)"""
    # 用 fastapi UploadFile
    from fastapi import File, UploadFile
    # 实际处理在下面,需要 UploadFile 参数;这里提供入口
    return {"success": True, "message": "upload endpoint"}


# ==================================================================
# 下载服务(方案C: token + 白名单 + 限速)
# ==================================================================
def make_token(length=32):
    """生成安全 token"""
    return secrets.token_urlsafe(length)[:length]


@router.get("/base")
async def share_base(request: Request):
    """获取分享链接的对外基础地址(前端拼 /dl/{token})"""
    return {"success": True, "data": {"base": _public_share_base(request)}}


@router.get("/tokens")
async def list_tokens():
    """列出所有分享 token(先清理已到期的) 并计算剩余天数"""
    _purge_expired_tokens()
    data = _load(TOKENS_FILE, [])
    for t in data:
        if t.get("expiry") == "timed" and t.get("expire_at"):
            remain_d = _remaining_days(t["expire_at"])
            t["remaining_days"] = remain_d
            t["expire_days"] = remain_d  # 随时钟递减, 始终=剩余天数
        else:
            t["remaining_days"] = None
    return {"success": True, "data": data}


def _remaining_days(expire_at):
    """由 expire_at(ISO) 计算剩余整数天数(按整天数舍入, 至少1)"""
    ts = _parse_time(expire_at) if isinstance(expire_at, str) else 0
    if not ts:
        return 0
    import math
    diff = ts - time.time()
    if diff <= 0:
        return 0
    # 向上取整: 剩余超过1整天算2天(避免0.x天显示0"已过期")
    return max(1, math.ceil(diff / 86400))


class ShareIn(BaseModel):
    path: str             # 共享的文件/文件夹相对根路径
    name: str = ""        # 分享名
    expiry: str = "forever"  # forever / timed / once
    expire_days: Optional[int] = None  # 定时(天)
    rate_limit: float = 0  # 限速 MB/s, 0=不限
    enabled: bool = True


@router.post("/share")
async def create_share(body: ShareIn):
    """创建分享(生成最小权限 token). 同一路径不可重复创建(去重)."""
    p = _safe_path(body.path)
    if not p or not p.exists():
        raise HTTPException(404, "分享路径不存在")
    # 去重: 同一路径(解析成绝对路径比对)不可重复建分享
    token = make_token()
    tokens = _load(TOKENS_FILE, [])
    for t in tokens:
        if not t.get("enabled", True):
            continue
        tp = _safe_path(str(t.get("path", "")))
        if tp and tp.resolve() == p.resolve():
            raise HTTPException(400, "该文件/文件夹已创建过分享,请勿重复")
    tokens.append({
        "token": token,
        "path": body.path,
        "name": body.name or p.name,
        "is_dir": p.is_dir(),
        "expiry": body.expiry,
        "expire_days": body.expire_days,
        "expire_at": _compute_expire_at(body.expiry, body.expire_days),
        "rate_limit": max(0, float(body.rate_limit or 0)),
        "created": time.time(),
        "enabled": body.enabled,
    })
    _save(TOKENS_FILE, tokens)
    _sync_share_firewall_async()
    log.info(f"创建分享 {body.path} (token={token[:6]}...)")
    return {"success": True, "data": {"token": token,
                                      "url": f"/dl/{token}"}}


class ShareEditIn(BaseModel):
    expiry: Optional[str] = None   # 空=不改
    expire_days: Optional[int] = None
    rate_limit: Optional[float] = None  # MB/s


@router.delete("/share/{token}")
async def revoke_share(token: str):
    """撤销分享(token 立即失效)"""
    tokens = _load(TOKENS_FILE, [])
    tokens = [t for t in tokens if t.get("token") != token]
    _save(TOKENS_FILE, tokens)
    _sync_share_firewall_async()
    return {"success": True, "message": "分享已撤销"}


@router.put("/share/{token}")
async def edit_share(token: str, body: ShareEditIn):
    """编辑分享: 改有效期/限速"""
    tokens = _load(TOKENS_FILE, [])
    for t in tokens:
        if t.get("token") == token:
            if body.expiry:
                t["expiry"] = body.expiry
                if body.expiry == "timed":
                    if body.expire_days is not None:
                        # 改剩余天数 = 重设到期时间(延长/缩短寿命)
                        t["expire_at"] = _compute_expire_at("timed", body.expire_days)
                        t["expire_days"] = max(1, int(body.expire_days or 1))
                    elif "expire_at" not in t or not t.get("expire_at"):
                        # 仅切到 timed 且未给天数: 用当前剩余或默认1
                        t["expire_at"] = _compute_expire_at("timed", max(1, int(t.get("expire_days") or 1)))
                else:
                    t["expire_at"] = None
            if body.rate_limit is not None:
                t["rate_limit"] = max(0, float(body.rate_limit))
            _save(TOKENS_FILE, tokens)
            _sync_share_firewall_async()
            return {"success": True, "message": "已更新"}
    raise HTTPException(404, "分享不存在")


def _resolve_token(token):
    """校验 token,返回分享记录或 None(含有效期检查)"""
    tokens = _load(TOKENS_FILE, [])
    for t in tokens:
        if t.get("token") == token:
            if not t.get("enabled", True):
                return None, "分享已禁用"
            exp = t.get("expiry")
            if exp == "forever":
                return t, None
            if exp == "once":
                # 一次性:标记已用并返回(实际在下载后失效)
                return t, None
            if exp == "timed" and t.get("expire_at"):
                if time.time() > _parse_time(t["expire_at"]):
                    return None, "分享已过期"
                return t, None
            return t, None
    return None, "token无效"


def _parse_time(s):
    try:
        from datetime import datetime
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0


def _compute_expire_at(expiry, days):
    """根据有效期类型+天数生成 expire_at(ISO). forever/once=无; timed=now+N天"""
    if expiry == "timed":
        n = max(1, int(days or 1))
        from datetime import datetime, timedelta
        return (datetime.now() + timedelta(days=n)).isoformat(timespec="seconds")
    return None

def _purge_expired_tokens(force=False):
    """到期自动删除记录. 惰性: 带缓存的轮询(避免每次列表都扫)"""
    now = time.time()
    try:
        tokens = _load(TOKENS_FILE, [])[:]
        changed = False
        for t in tokens:
            if t.get("expiry") != "timed":
                continue
            ea = t.get("expire_at")
            if ea and now > _parse_time(ea):
                tokens.remove(t)
                changed = True
        if changed:
            _save(TOKENS_FILE, tokens)
            _sync_share_firewall_async()
    except Exception:
        pass


def _rate_limited_stream(iterable, mbps):
    """把字节迭代器严格按 mbps(MB/s)限速重放; mbps<=0 不限速.
    每 64KB 块固定 sleeping 间隔, 使实际速率精确钳在目标值(不出现"低速也算"偏慢)."""
    if not mbps or mbps <= 0:
        return iterable
    import time
    chunk_bytes = 64 * 1024
    interval_sec = chunk_bytes / (mbps * 1024 * 1024)  # 每块应耗时

    def gen():
        for chunk in iterable:
            if not chunk:
                continue
            yield chunk
            # 每块送出后精确等待, 使平均速率==mbps; 首个块前不需等
            time.sleep(interval_sec)

    return gen()


# ==================================================================
# 分享页 + 下载(方案C核心)
# ==================================================================
# 第三方公开的下载服务页面(对方打开看到文件列表,点击下载)
SHARE_PAGE_HTML = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<link rel="icon" type="image/svg+xml" href="/static/favicon.svg">
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:system-ui,sans-serif;background:#f5f5f5;color:#333;padding:20px}}
.card{{max-width:800px;margin:20px auto;background:#fff;border-radius:12px;padding:20px;box-shadow:0 2px 8px rgba(0,0,0,.1)}}
h1{{font-size:20px;margin-bottom:16px}}
a{{color:#1890ff;text-decoration:none}}
.breadcrumb{{font-size:13px;color:#666;margin-bottom:12px}}
.file{{display:flex;justify-content:space-between;align-items:center;padding:10px;border-bottom:1px solid #eee;gap:10px}}
.file:hover{{background:#f8f8f8}}
.file .name{{flex:1}}
.ops{{display:flex;gap:8px;flex-shrink:0}}
.dl{{background:#1890ff;color:#fff;border:none;padding:6px 14px;border-radius:6px;cursor:pointer;font-size:13px}}
.dl.alt{{background:#52c41a}}
.dl.big{{font-size:14px;padding:9px 18px}}
.dl.ghost{{background:transparent;color:#1890ff;border:1px solid #1890ff;text-decoration:none;display:inline-block}}
.toolbar{{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}}
.empty{{color:#999;text-align:center;padding:30px}}
.msg{{background:#fff3e0;color:#e65100;padding:10px;border-radius:6px;margin-bottom:12px}}
</style></head><body>
<div class="card">
<h1>{title}</h1>
{breadcrumb}
{toolbar}
{items}
</div>
</body></html>"""


def _safe_escape(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


@dl_router.get("/dl/{token}")
async def share_page(token: str, path: str = ""):
    """对方打开的分享页(带 token 才能访问)"""
    share, err = _resolve_token(token)
    if not share:
        raise HTTPException(403, f"无权访问: {err or 'token无效'}")

    base_share = _safe_path(share["path"])
    if not base_share or not base_share.exists():
        raise HTTPException(404, "分享内容不存在")

    # 如果分享根就是单个文件,直接下载
    if base_share.is_file():
        return _file_download_page(token, share, base_share)

    # 目录:渲染分享页
    return _render_share_dir(token, share, base_share)


def _file_download_page(token, share, file_path):
    """单文件:直接触发下载"""
    from fastapi.responses import FileResponse as _FR
    # 一次性 token:下载后失效
    if share.get("expiry") == "once":
        _consume_token(token)
    return _FR(str(file_path), filename=file_path.name)


def _consume_token(token):
    """一次性 token:使用后作废"""
    tokens = _load(TOKENS_FILE, [])
    tokens = [t for t in tokens if t.get("token") != token]
    _save(TOKENS_FILE, tokens)


@dl_router.get("/dl/{token}/download")
async def download_with_token(token: str, path: str = ""):
    """带 token 的直接下载端点(文件或文件夹 zip) — 放在 /dl/{token}/{path:path} 之前,
    否则 path:path 贪婪匹配会把 download 当子路径, 且 query 的 path 参数丢失"""
    share, err = _resolve_token(token)
    if not share:
        raise HTTPException(403, f"无权访问: {err or 'token无效'}")
    base_share = _safe_path(share["path"])
    if not base_share or not base_share.exists():
        raise HTTPException(404, "内容不存在")
    target = base_share
    if path:
        sub = _safe_path(path, base_share)
        if not sub:
            raise HTTPException(403, "越权访问")
        target = sub
    if not target.exists():
        raise HTTPException(404, "路径不存在")

    # 一次性 token:使用后作废
    if share.get("expiry") == "once":
        _consume_token(token)

    if target.is_file():
        mbps = share.get("rate_limit", 0) or 0
        from fastapi.responses import StreamingResponse as _SR
        if mbps and mbps > 0:
            import urllib.parse as _up
            def file_chunks():
                with open(target, "rb") as fh:
                    while True:
                        chunk = fh.read(64 * 1024)
                        if not chunk:
                            break
                        yield chunk
            return _SR(
                _rate_limited_stream(file_chunks(), mbps),
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f"attachment; filename*=UTF-8''{_up.quote(target.name)}",
                    "Content-Length": str(target.stat().st_size),
                },
            )
        return FileResponse(str(target), filename=target.name)
    # 文件夹:实时 zip
    return _stream_zip(target, share.get("rate_limit", 0) or 0)


@dl_router.get("/dl/{token}/{path:path}")
async def share_sub(token: str, path: str):
    """分享子路径:文件直接下载,文件夹浏览(带 token)"""
    share, err = _resolve_token(token)
    if not share:
        raise HTTPException(403, f"无权访问: {err or 'token无效'}")
    base_share = _safe_path(share["path"])
    if not base_share or not base_share.exists():
        raise HTTPException(404, "分享内容不存在")
    sub = _safe_path(path, base_share)
    if not sub:
        raise HTTPException(403, "越权访问")
    if not sub.exists():
        raise HTTPException(404, "路径不存在")

    # 一次性 token:使用后作废
    if share.get("expiry") == "once":
        _consume_token(token)

    if sub.is_file():
        return FileResponse(str(sub), filename=sub.name)
    # 子目录:展示该目录的分享页
    return _render_share_dir(token, share, sub)


def _render_share_dir(token, share, target_dir):
    """渲染分享目录页(供首页和子目录复用). 顶部提供打包当前文件夹按钮; 每个条目提供 打开/下载 + 打包ZIP"""
    import urllib.parse as _up
    base_share = _safe_path(share["path"])
    items_html = []
    for f in sorted(target_dir.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        rel_path = f.relative_to(base_share)
        url = f"/dl/{token}/{rel_path}"
        # 打包:相对分享根的路径(path 参数)
        dlq = _up.quote(str(rel_path))
        durl = f"/dl/{token}/download?path={dlq}"
        name = _safe_escape(f.name)
        size = f"{f.stat().st_size/1024:.1f}KB" if not f.is_dir() else "目录"
        if f.is_dir():
            items_html.append(
                f'<div class="file"><div class="name">{name} <small>({size})</small></div>'
                f'<div class="ops"><button class="dl" onclick="location.href=\'{url}\'">打开</button>'
                f'<button class="dl alt" onclick="location.href=\'{durl}\'">⬇ 打包ZIP</button></div></div>'
            )
        else:
            items_html.append(
                f'<div class="file"><div class="name">{name} <small>({size})</small></div>'
                f'<div class="ops"><button class="dl" onclick="location.href=\'{url}\'">下载</button>'
                f'<button class="dl alt" onclick="location.href=\'{durl}\'">⬇ 打包ZIP</button></div></div>'
            )
    items = "\n".join(items_html) or '<div class="empty">(空目录)</div>'
    title = _safe_escape(share.get("name", "分享"))
    rel = ""
    try:
        rel = str(target_dir.relative_to(base_share))
    except Exception:
        rel = ""
    if rel == ".":
        rel = ""
    breadcrumb = f'<div class="breadcrumb">当前文件夹: {_safe_escape(rel or "/")}</div>'
    # 顶部:打包当前文件夹 + 返回上一级(子目录)/返回分享根(分享根时无上级则不显示返回)
    if rel:
        root_q = _up.quote(rel)
        top_pack = f'<div class="toolbar"><button class="dl big" onclick="location.href=\'/dl/{token}/download?path={root_q}\'">⬇ 打包当前文件夹为 ZIP</button>'
        # 返回上一级: 截掉相对路径最后一段; 无段则回到分享根
        parts = rel.split("/")
        parent_rel = "/".join(parts[:-1]) if len(parts) > 1 else ""
        if parent_rel:
            parent_url = f"/dl/{token}/{_up.quote(parent_rel)}"
        else:
            parent_url = f"/dl/{token}"
        top_pack += f'<a class="dl big ghost" href="{parent_url}">↩ 返回上一级</a></div>'
    else:
        top_pack = f'<div class="toolbar"><button class="dl big" onclick="location.href=\'/dl/{token}/download\'">⬇ 打包整个分享为 ZIP</button></div>'
    return __import__("fastapi").responses.HTMLResponse(
        SHARE_PAGE_HTML.format(title=title, breadcrumb=breadcrumb, items=items, toolbar=top_pack)
    )


def _stream_zip(folder: Path, mbps=0, compress=False):
    """把文件夹实时流式打包成 zip 下载(飞牛式秒开).
    逐文件边读边写(不整包进内存), 立即 yield 不阻塞, 大文件夹也秒弹下载框;
    用 data descriptor + 手动 central directory, 边打包边传。
    默认不压缩(store): 路由器 CPU 做 deflate 时只有几 MB/s, 原样打包可跑满 NAS/网络速度;
    store 模式下可预先算出 zip 总大小, 通过 Content-Length 让浏览器显示文件总大小和进度。"""
    import struct
    import binascii
    import zlib
    import urllib.parse as _up
    from fastapi.responses import StreamingResponse

    LOCAL_SIG = b"PK\x03\x04"
    DESC_SIG = b"PK\x07\x08"
    CDIR_SIG = b"PK\x01\x02"
    EOCD_SIG = b"PK\x05\x06"
    FLAG = 0x08 | 0x800  # data descriptor + UTF-8 文件名
    method_type = 8 if compress else 0  # deflate / store

    def _zname(p):
        return str(p.relative_to(folder.parent)).replace("\\", "/")

    # 提前收集文件列表与大小; store 模式下据此精确计算 zip 总字节数作为 Content-Length
    entries = []
    for f in sorted(folder.rglob("*"), key=lambda x: str(x)):
        if not f.is_file():
            continue
        try:
            sz = int(f.stat().st_size)
        except Exception:
            continue
        entries.append((f, _zname(f).encode("utf-8"), sz))

    total_size = None
    if not compress:
        total = 22  # EOCD
        for _f, zn, sz in entries:
            total += 30 + len(zn) + sz + 16  # local header + data + data descriptor
            total += 46 + len(zn)            # central directory record
        total_size = total

    def zip_gen():
        cdir_records = []  # (crc, size_out, size_in, zname_bytes, local_offset)
        stream_off = 0  # 累积字节偏移
        for f, zname, _fsz in entries:
            nl = len(zname)
            local_offset = stream_off  # 本文件 local header 起始偏移
            # local file header
            lh = struct.pack(
                "<4sHHHHHIIIHH", LOCAL_SIG, 20, FLAG, method_type, 0, 0,
                0, 0, 0, nl, 0
            ) + zname
            yield lh
            stream_off += len(lh)
            crc = 0
            size_in = 0
            size_out = 0
            comp = zlib.compressobj(6, zlib.DEFLATED, -15) if method_type == 8 else None
            with open(f, "rb") as fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    size_in += len(chunk)
                    crc = binascii.crc32(chunk, crc) & 0xffffffff
                    if comp:
                        out = comp.compress(chunk)
                        size_out += len(out)
                        if out:
                            yield out
                            stream_off += len(out)
                    else:
                        size_out += len(chunk)
                        yield chunk
                        stream_off += len(chunk)
            if comp:
                tail = comp.flush()
                size_out += len(tail)
                if tail:
                    yield tail
                    stream_off += len(tail)
            # data descriptor
            desc = struct.pack("<4sIII", DESC_SIG, crc, size_out, size_in)
            yield desc
            stream_off += len(desc)
            cdir_records.append((crc, size_out, size_in, zname, local_offset))
        # central directory + EOCD
        cdir_bytes = b"".join(
            struct.pack(
                "<4s6H3I5H2I", CDIR_SIG, 20, 20, FLAG, method_type, 0, 0,
                crc, size_out, size_in, len(zn), 0, 0, 0, 0, 0, local_off
            ) + zn
            for (crc, size_out, size_in, zn, local_off) in cdir_records
        )
        yield cdir_bytes
        count = len(cdir_records)
        eocd = struct.pack(
            "<4s4H2LH", EOCD_SIG, 0, 0, count, count, len(cdir_bytes), stream_off, 0
        )
        yield eocd

    fname = _up.quote(folder.name or "download")
    headers = {"Content-Disposition": f"attachment; filename*=UTF-8''{fname}.zip"}
    if total_size is not None:
        headers["Content-Length"] = str(total_size)
    return StreamingResponse(
        _rate_limited_stream(zip_gen(), mbps),
        media_type="application/zip",
        headers=headers,
    )


@router.get("/download")
async def ui_download(path: str = ""):
    """管理界面下载(登录 LuCI 后使用,不走 token)"""
    p = _safe_path(path)
    if not p or not p.exists():
        raise HTTPException(404, "路径不存在")
    if p.is_dir():
        return _stream_zip(p)
    return FileResponse(str(p), filename=p.name)
