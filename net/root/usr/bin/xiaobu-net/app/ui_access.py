"""小布的网络设置 - iStoreOS 首页(80)IPv6 访问控制
控制 uhttpd 监听的 IPv6 地址:
- 默认(全部): uhttpd.listen_http = "0.0.0.0:80 [::]:80"(不改, 所有 IPv6 都能访问首页)
- 选定某条公网 IPv6: uhttpd.listen_http = "0.0.0.0:80 [选中地址]:80"
  (IPv4 始终保留 0.0.0.0:80; 只有选中的那条 IPv6 能访问 80, 其他 IPv6 的 80 空出可端口转发)
地址动态跟随: 选多IPv6条目/wan口时, 后台 watchdog 检测到地址变化会自动重写 uhttpd, 不写死。
"""
import json
import re
import os
import time
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import config as config_mod
from .logger import get_logger

log = get_logger("ui_access")
router = APIRouter()

DATA_DIR = Path(config_mod.DATA_DIR) / "multiipv6"
CONFIG_FILE = DATA_DIR / "ui_access.json"

# uhttpd 的 listen_http 配置键
UHTTPD_LISTEN_KEY = "listen_http"


ISTOREOS_ENTRY_NAME = "iStoreOS"
ISTOREOS_ENTRY_ID = "453c0321"


def _default_cfg():
    """默认/兜底: 选中多 IPv6 里的 iStoreOS 条目。

    已取消“所有地址可访问”模式; 若条目不存在则补建一条默认 iStoreOS,
    保证 uhttpd/dropbear 的 80/22/443 永远只占一条具体 IPv6, 不会回到 [::]。
    """
    try:
        from .virt_mac import _load_entries, _save_entries, DEFAULT_ISTOREOS_ENTRY
        entries = _load_entries() or []
        for e in entries:
            if e.get("id") == ISTOREOS_ENTRY_ID:
                return {"mode": "item", "item_id": e["id"]}
        for e in entries:
            if (e.get("name") or "").strip() == ISTOREOS_ENTRY_NAME and e.get("id"):
                return {"mode": "item", "item_id": e["id"]}
        entries.append(dict(DEFAULT_ISTOREOS_ENTRY))
        _save_entries(entries)
        log.info("ui_access: 已补建默认 iStoreOS 条目")
        return {"mode": "item", "item_id": DEFAULT_ISTOREOS_ENTRY["id"]}
    except Exception as e:
        log.warning(f"ui_access: 默认 iStoreOS 条目解析失败: {e}")
    return {"mode": "item", "item_id": ISTOREOS_ENTRY_ID}


def _load_cfg():
    try:
        if CONFIG_FILE.exists():
            cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8")) or {}
            if cfg:
                mode = cfg.get("mode")
                # 旧配置 mode=all: 迁移到默认 iStoreOS
                if mode in (None, "all"):
                    cfg = _default_cfg()
                    _save_cfg(cfg)
                    return cfg
                # item 指向的条目不存在: 迁移回 iStoreOS
                if mode == "item":
                    from .ddns import _multiipv6_entries
                    ids = {e.get("id") for e in (_multiipv6_entries() or [])}
                    if not cfg.get("item_id") or cfg.get("item_id") not in ids:
                        cfg = _default_cfg()
                        _save_cfg(cfg)
                return cfg
    except Exception as e:
        log.warning(f"读取 ui_access 配置失败: {e}")
    cfg = _default_cfg()
    _save_cfg(cfg)
    return cfg


def _save_cfg(cfg):
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(CONFIG_FILE)
        return True
    except Exception as e:
        log.error(f"保存 ui_access 配置失败: {e}")
        return False


def _run(cmd):
    import subprocess
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
        return r.returncode == 0, r.stdout
    except Exception:
        return False, ""


_last_uhttpd_repair = 0.0


def _uhttpd_is_listening(ip: str) -> bool:
    """校验 uhttpd 是否真正在指定 IPv6 的 80/443 上监听。

    只看 UCI 配置不够: 开机时 uhttpd(S50) 早于本项目(S90)与多IPv6 nodad 地址启动,
    绑定 [选中IPv6]:80/443 失败后只保留 IPv4, 配置却仍是对的 —— 此时公网 IPv6
    访问被内核回 RST(Connection refused), 极易误判为"防火墙没放行"。
    netstat 不可用/输出为空时返回 True, 避免误重启。
    """
    ok, out = _run(["netstat", "-lnt"])
    if not ok or not out:
        return True
    return (f"{ip}:80" in out) and (f"{ip}:443" in out)


def _is_public_ipv6(ip: str) -> bool:
    """公网 IPv6: 非 link-local(fe80), 非 ULA(fd/fc), 非环回(::1), 非多播(ff00)"""
    ip = (ip or "").strip().lower()
    if not ip:
        return False
    if ip.startswith("fe80") or ip.startswith("fd") or ip.startswith("fc"):
        return False
    if ip.startswith("::") or ip.startswith("ff") or ip == "::1":
        return False
    return True


def _resolve_selected_ipv6(cfg):
    """根据配置解析选中的当前 IPv6 地址(不写死, 实时解析)。
    cfg: {mode: 'all' | 'item' | 'wan', item_id?: str, wan?: bool}
    返回 (ip或'', 描述) """
    mode = cfg.get("mode", "all")
    try:
        if mode == "all":
            return "", "全部地址"
        if mode == "wan":
            from .ddns import _get_wan_ipv6
            ip = _get_wan_ipv6()
            return (ip if _is_public_ipv6(ip) else ""), "wan"
        if mode == "item":
            item_id = cfg.get("item_id", "")
            from .ddns import _build_ipv6_from_entry, _multiipv6_entries
            for e in _multiipv6_entries():
                if e.get("id") == item_id:
                    ip = _build_ipv6_from_entry(e) or ""
                    if _is_public_ipv6(ip):
                        return ip, e.get("name", "")
            return "", "item"
    except Exception as e:
        log.error(f"解析选中 IPv6 失败: {e}")
    return "", mode


def _apply_uhttpd():
    """按配置应用 uhttpd 监听: 全改 [::]:80(默认); 选中则 [选中地址]:80 + IPv4 保留"""
    cfg = _load_cfg()
    ip, desc = _resolve_selected_ipv6(cfg)
    if not ip and cfg.get("mode") == "item":
        log.warning("ui_access: 选中条目地址尚未就绪, 跳过 uhttpd(80) 应用")
        return False, ""
    # 获取当前 listen_http(保留 IPv4 部分)
    ok, out = _run(["uci", "get", "uhttpd.main.listen_http"])
    cur = out.strip() if ok else ""
    # 拆出 IPv4 部分(0.0.0.0:80)保留, IPv6 部分按模式重写
    v4 = ""
    for tok in cur.split():
        if tok.startswith("0.0.0.0") or tok.count(".") == 2:
            v4 = tok
            break
    if not v4:
        v4 = "0.0.0.0:80"
    if not ip:
        # 默认: 恢复监听所有 IPv6
        new_val = f"{v4} [::]:80"
    else:
        new_val = f"{v4} [{ip}]:80"
    _run(["uci", "set", f"uhttpd.main.{UHTTPD_LISTEN_KEY}={new_val}"])
    _run(["uci", "commit", "uhttpd"])
    # 修复(2026-12-01): 必须用 restart。iStoreOS 的 uhttpd 没有 reload_service,
    # `/etc/init.d/uhttpd reload` 返回 0 但进程不重启(pid 不变、不重新 bind),
    # 换前缀/地址后 IPv6 监听不会生效, 表现为公网 IPv6 访问 Connection refused。
    ok2 = _run(["/etc/init.d/uhttpd", "restart"])[0]
    log.info(f"应用 uhttpd 监听: {new_val} (mode={cfg.get('mode')}, 选中={desc})")
    return ok2, new_val


# uhttpd 的 listen_https 配置键(https/443)
UHTTPD_HTTPS_KEY = "listen_https"


def _apply_uhttpd_https():
    """按配置应用 uhttpd https(443)监听: 与 80 端口同步.
    - 默认(全部): listen_https = "0.0.0.0:443 [::]:443" (所有 IPv6 都能 https 访问)
    - 选中某条 IPv6: listen_https = "0.0.0.0:443 [选中地址]:443"
      (IPv4 始终保留 0.0.0.0:443; 只有选中的那条 IPv6 能 https 访问, 其他 IPv6 的 443 空出可端口转发)
    地址动态跟随(不写死), 与 80(_apply_uhttpd)/22(_apply_dropbear) 联动。
    """
    cfg = _load_cfg()
    ip, desc = _resolve_selected_ipv6(cfg)
    if not ip and cfg.get("mode") == "item":
        log.warning("ui_access: 选中条目地址尚未就绪, 跳过 uhttpd(443) 应用")
        return False, ""
    # 获取当前 listen_https(保留 IPv4 部分)
    ok, out = _run(["uci", "get", f"uhttpd.main.{UHTTPD_HTTPS_KEY}"])
    cur = out.strip() if ok else ""
    # 拆出 IPv4 部分(0.0.0.0:443)保留, IPv6 部分按模式重写
    v4 = ""
    for tok in cur.split():
        if tok.startswith("0.0.0.0") or tok.count(".") == 2:
            v4 = tok
            break
    if not v4:
        v4 = "0.0.0.0:443"
    if not ip:
        # 默认: 恢复监听所有 IPv6 的 443
        new_val = f"{v4} [::]:443"
    else:
        new_val = f"{v4} [{ip}]:443"
    _run(["uci", "set", f"uhttpd.main.{UHTTPD_HTTPS_KEY}={new_val}"])
    _run(["uci", "commit", "uhttpd"])
    ok2 = _run(["/etc/init.d/uhttpd", "restart"])[0]
    log.info(f"应用 uhttpd https(443)监听: {new_val} (mode={cfg.get('mode')}, 选中={desc})")
    return ok2, new_val


# dropbear(SSH/22) 的监听配置: 与 uhttpd(80) 联动, 选中某 IPv6 时只放行
# IPv4 内网(0.0.0.0) + 选中 IPv6 的 22, 其他 IPv6 的 22 空出可端口转发。
def _apply_dropbear():
    """按配置应用 dropbear(SSH/22)监听: 默认监听所有 IPv6; 选中则只监听
    IPv4(0.0.0.0) + 选中 IPv6, 其他 IPv6 的 22 空出。地址动态跟随(不写死)。"""
    cfg = _load_cfg()
    ip, desc = _resolve_selected_ipv6(cfg)
    if not ip and cfg.get("mode") == "item":
        log.warning("ui_access: 选中条目地址尚未就绪, 跳过 dropbear(22) 应用")
        return False, ""
    # 定位 dropbear 主实例(uci show 格式: dropbear.main=dropbear / dropbear.@dropbear[0]=dropbear)
    ok0, out0 = _run(["uci", "show", "dropbear"])
    drop_sec = None
    if ok0:
        main_sec = None
        for line in out0.splitlines():
            lstrip = line.strip()
            # 实例声明行, 例如 dropbear.main=dropbear 或 dropbear.@dropbear[0]=dropbear
            if "=dropbear" in lstrip and lstrip.startswith("dropbear."):
                sec = lstrip.split("=")[0].replace("dropbear.", "")  # "main" 或 "@dropbear[0]"
                main_sec = sec
        # 定位第一个启用的实例(带 enable 的)
        if main_sec:
            drop_sec = main_sec
        if not drop_sec:
            # 兜底: 含 enable 的实例名
            for line in out0.splitlines():
                m = re.match(r"dropbear\.([^ =]+)\.enable=.*'?1'?", line.strip())
                if m:
                    drop_sec = m.group(1)
                    break
    if drop_sec is None:
        log.warning("ui_access: 未找到启用的 dropbear 实例, 跳过 22 端口监听配置")
        return False, ""
    if not ip:
        # 默认: 清空 Interface, 恢复监听所有地址
        _run(["uci", "-q", "delete", f"dropbear.{drop_sec}.Interface"])
        new_iface = ""
    else:
        # 选中: 只监听 IPv4 内网 + 选中 IPv6
        new_iface = f"0.0.0.0 {ip}"
        _run(["uci", "set", f"dropbear.{drop_sec}.Interface={new_iface}"])
    _run(["uci", "commit", "dropbear"])
    ok2 = _run(["/etc/init.d/dropbear", "restart"])[0]
    log.info(f"应用 dropbear(22)监听: {new_iface or '全部'} (mode={cfg.get('mode')}, 选中={desc})")
    return ok2, new_iface


class UIAccessBody(BaseModel):
    mode: str = "item"       # item=多IPv6条目 | wan=wan口地址 (all 已取消)
    item_id: str = ""        # mode=item 时: 多IPv6条目 id


@router.get("/ui-access")
async def get_ui_access():
    cfg = _load_cfg()
    ip, desc = _resolve_selected_ipv6(cfg)
    return {"success": True, "data": {
        "mode": cfg.get("mode", "all"),
        "item_id": cfg.get("item_id", ""),
        "current_ipv6": ip,
        "desc": desc,
        "uhttpd_listen": _current_uhttpd_listen(),
        "uhttpd_https_listen": _current_uhttpd_https_listen(),
    }}


@router.post("/ui-access")
async def set_ui_access(body: UIAccessBody):
    mode = (body.mode or "item").strip()
    if mode == "all":
        raise HTTPException(400, "已取消“所有地址可访问”，请选择具体 IPv6（默认 iStoreOS）")
    if mode not in ("item", "wan"):
        raise HTTPException(400, "监听模式非法")
    cfg = {"mode": mode}
    if mode == "item":
        if not body.item_id:
            raise HTTPException(400, "请选择 iStoreOS 条目")
        cfg["item_id"] = body.item_id
    # 首页地址不能与项目1/项目2 的「IPv6 监听」地址冲突
    try:
        from . import ipv6_addr
        target, _desc = _resolve_selected_ipv6(cfg)
        if target:
            def _uget(k):
                ok, out = _run(["uci", "get", k])
                return out if ok else ""
            iptv = ipv6_addr.resolve(_uget("iptvserver.config.ipv6_listen"))
            xb = ipv6_addr.resolve(_uget("xiaobunet.config.ipv6_listen"))
            if target == iptv or target == xb:
                raise HTTPException(400, "该地址已被项目1/项目2 的 IPv6 监听占用，不可保存")
    except HTTPException:
        raise
    except Exception:
        pass
    _save_cfg(cfg)
    ok80, val80 = _apply_uhttpd()
    okHttps, valHttps = _apply_uhttpd_https()
    ok22, iface22 = _apply_dropbear()
    ok = bool(ok80 and okHttps and ok22)
    msg = "已应用 (80+22+443 端口监听已同步)" if ok else "已保存，等待地址就绪后自动应用"
    return {"success": True, "message": msg, "uhttpd_listen": val80, "uhttpd_https_listen": valHttps, "dropbear_interface": iface22}


def _current_uhttpd_listen():
    ok, out = _run(["uci", "get", "uhttpd.main.listen_http"])
    return out.strip() if ok else ""


def _current_uhttpd_https_listen():
    ok, out = _run(["uci", "get", f"uhttpd.main.{UHTTPD_HTTPS_KEY}"])
    return out.strip() if ok else ""


def get_freed_ipv6_set():
    """返回当前 uhttpd 已空出(不再监听 80)的公网 IPv6 集合。
    下拉框选中某条 IPv6 后, uhttpd 只监听那一条的 80(给首页), 其余公网 IPv6 的 80 空出,
    这些空出的 80 可被端口转发复用(方案A)。
    mode=all(默认)时 uhttpd 监听所有 IPv6 的 80 → 无空出, 返回空集合。"""
    cfg = _load_cfg()
    if not cfg or cfg.get("mode") in (None, "all"):
        return set()
    selected = _resolve_selected_ipv6(cfg)[0] or ""
    if not selected:
        return set()
    freed = set()
    # 收集所有公网 IPv6(全接口 + wan), 排除选中那条
    try:
        from .virt_mac import _effective_iface
        import re as _re
        ok, out = _run(["ip", "-o", "-6", "addr", "show"])
        if ok:
            for line in out.splitlines():
                mm = _re.match(r"^\d+:\s+([^\s@]+).*?inet6\s+([0-9a-fA-F:]+)/", line)
                if mm and _is_public_ipv6(mm.group(2)):
                    freed.add(mm.group(2))
        # wan 地址
        from .ddns import _get_wan_ipv6
        wan = _get_wan_ipv6()
        if _is_public_ipv6(wan):
            freed.add(wan)
    except Exception as e:
        log.error(f"收集公网 IPv6 失败: {e}")
    freed.discard(selected)
    return freed


def apply_if_changed():
    """供 watchdog/启动时调用: 地址就绪且 uhttpd/dropbear 已收窄到选中地址时返回 True。

    - 地址还没下发: 返回 False, 不把监听回退成 [::]
    - 已应用/本次应用成功: 返回 True
    - 应用失败: 返回 False, 等 watchdog 重试
    """
    cfg = _load_cfg()
    if cfg.get("mode") not in ("item", "wan"):
        return False
    ip, _ = _resolve_selected_ipv6(cfg)
    if not ip:
        # 地址还没下发时不要回退成 [::](否则又把所有 IPv6 的端口占回去),
        # 保持现状, 等 watchdog 在前缀就绪后再次调用。
        log.info("ui_access: 选中 IPv6 尚未就绪, 跳过本次自动应用")
        return False

    ok80 = True
    ok443 = True
    ok22 = True

    # 修复(2026-12-01): 配置里已是 [ip]:80/443, 不代表 uhttpd 进程真的绑上了。
    # 开机 S50uhttpd 先于 S90xiaobu-net 添加的 nodad IPv6 地址启动, 绑定失败后
    # 只监听 IPv4; 配置没变 → 下面 cur==expect 判定"无需变更", 永远不会自愈。
    # 这里补一次真实监听校验, 未监听则强制 restart(60s 节流, 防 watchdog 抖动)。
    global _last_uhttpd_repair
    if not _uhttpd_is_listening(ip):
        now = time.time()
        if now - _last_uhttpd_repair >= 60:
            _last_uhttpd_repair = now
            log.warning(f"ui_access: uhttpd 未在 [{ip}] 监听 80/443, 强制重启 uhttpd")
            _run(["/etc/init.d/uhttpd", "restart"])

    # --- uhttpd(80) ---
    cur = _current_uhttpd_listen()
    v4 = ""
    for tok in cur.split():
        if tok.startswith("0.0.0.0"):
            v4 = tok
            break
    v4 = v4 or "0.0.0.0:80"
    expect = f"{v4} [{ip}]:80"
    if cur != expect:
        ok80 = _apply_uhttpd()[0]
        log.info(f"ui_access: 自动更新 uhttpd ({cur} -> {expect})")

    # --- uhttpd https(443) ---
    cur_https = _current_uhttpd_https_listen()
    v4h = ""
    for tok in cur_https.split():
        if tok.startswith("0.0.0.0"):
            v4h = tok
            break
    v4h = v4h or "0.0.0.0:443"
    expect_https = f"{v4h} [{ip}]:443"
    if cur_https != expect_https:
        ok443 = _apply_uhttpd_https()[0]
        log.info(f"ui_access: 自动更新 uhttpd https(443) ({cur_https or '全部'} -> {expect_https})")

    # --- dropbear(22) ---
    okq, interface_out = _run(["uci", "get", "dropbear.main.Interface"])
    if not okq:
        # 兼容 @dropbear[0] 形式
        okq, interface_out = _run(["uci", "get", "dropbear.@dropbear[0].Interface"])
    cur_iface = (interface_out or "").strip() if okq else ""
    expect_iface = f"0.0.0.0 {ip}"
    if cur_iface != expect_iface:
        ok22 = _apply_dropbear()[0]
        log.info(f"ui_access: 自动更新 dropbear ({cur_iface or '全部'} -> {expect_iface})")

    return bool(ok80 and ok443 and ok22)


# ==================================================================
# 列表排序偏好持久化 (DDNS / 端口转发 / 多IPv6 / 证书 / 反向代理等表头点击排序)
# 存: /app/data/xiaobu-net/multiipv6/ui_sort.json
# 结构: {"ddns": {"key":"domain","dir":"asc"}, "portmap": {"key":"addr","dir":"asc"},
#         "vm": {"dir":"desc"}}   # vm=多IPv6名称排序方向(数字>英文>汉字固定, 方向可切)
# ==================================================================
UI_SORT_FILE = DATA_DIR / "ui_sort.json"
UI_SORT_DEFAULT = {
    "ddns": {"key": "domain", "dir": "asc"},
    "portmap": {"key": "addr", "dir": "asc"},
    "vm": {"dir": "desc"},
    "wg": {"key": "name", "dir": "asc"},
    "stun": {"key": "", "dir": "asc"},
    "rp": {"key": "", "dir": "asc"},
    "cert": {"key": "", "dir": "asc"},
}


def _load_ui_sort():
    try:
        if UI_SORT_FILE.exists():
            d = json.loads(UI_SORT_FILE.read_text(encoding="utf-8")) or {}
            for k, v in UI_SORT_DEFAULT.items():
                d.setdefault(k, dict(v))
            return d
    except Exception as e:
        log.warning(f"读取 ui_sort 失败: {e}")
    return json.loads(json.dumps(UI_SORT_DEFAULT))


def _save_ui_sort(cfg):
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = UI_SORT_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(UI_SORT_FILE)
        return True
    except Exception as e:
        log.error(f"保存 ui_sort 失败: {e}")
        return False


class UISortBody(BaseModel):
    ddns_key: str = ""
    ddns_dir: str = ""
    portmap_key: str = ""
    portmap_dir: str = ""
    vm_dir: str = ""     # 为空则不修改多IPv6排序方向
    wg_key: str = ""     # 为空则不修改 WireGuard 客户端列表排序
    wg_dir: str = ""
    stun_key: str = ""   # 为空则不修改公网穿透列表排序
    stun_dir: str = ""
    rp_key: str = ""     # 反向代理列表排序: remark/listen/target/cert
    rp_dir: str = ""
    cert_key: str = ""   # SSL证书列表排序: name/type/expire/domain
    cert_dir: str = ""


@router.get("/ui-sort")
async def get_ui_sort():
    s = _load_ui_sort()
    return {"success": True, "data": s}


@router.post("/ui-sort")
async def set_ui_sort(body: UISortBody):
    cfg = _load_ui_sort()
    # 仅更新传入且合法的字段, 避免局部请求把其他列表排序偏好重置为默认值
    if body.ddns_key in ("domain", "remark"):
        cfg.setdefault("ddns", {})["key"] = body.ddns_key
    if body.ddns_dir in ("asc", "desc"):
        cfg.setdefault("ddns", {})["dir"] = body.ddns_dir
    if body.portmap_key in ("addr", "remark", "target"):
        cfg.setdefault("portmap", {})["key"] = body.portmap_key
    if body.portmap_dir in ("asc", "desc"):
        cfg.setdefault("portmap", {})["dir"] = body.portmap_dir
    if body.vm_dir in ("asc", "desc"):
        cfg.setdefault("vm", {})
        cfg["vm"]["dir"] = body.vm_dir
    if body.wg_key in ("name", "status", "total", "last", "rate", "lastconn"):
        cfg.setdefault("wg", {})
        cfg["wg"]["key"] = body.wg_key
    if body.wg_dir in ("asc", "desc"):
        cfg.setdefault("wg", {})
        cfg["wg"]["dir"] = body.wg_dir
    if body.stun_key in ("remark", "domain", "target", "protocol", "port", "status"):
        cfg.setdefault("stun", {})
        cfg["stun"]["key"] = body.stun_key
    if body.stun_dir in ("asc", "desc"):
        cfg.setdefault("stun", {})
        cfg["stun"]["dir"] = body.stun_dir
    if body.rp_key in ("remark", "listen", "target", "cert"):
        cfg.setdefault("rp", {})
        cfg["rp"]["key"] = body.rp_key
    if body.rp_dir in ("asc", "desc"):
        cfg.setdefault("rp", {})
        cfg["rp"]["dir"] = body.rp_dir
    if body.cert_key in ("name", "type", "expire", "domain"):
        cfg.setdefault("cert", {})
        cfg["cert"]["key"] = body.cert_key
    if body.cert_dir in ("asc", "desc"):
        cfg.setdefault("cert", {})
        cfg["cert"]["dir"] = body.cert_dir
    _save_ui_sort(cfg)
    return {"success": True, "data": cfg}
