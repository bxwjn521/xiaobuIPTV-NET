"""小布的网络设置 - 系统 Samba(SMB) 互斥开关(功能: 释放 445 端口)
用于项目端口转发需要监听 445 时, 可一键彻底禁用/恢复 iStoreOS 自带的
samba4 服务(含开机自启), 从而释放 445 端口。
仅管理 samba4, 不影响 cifs/zcifs(挂载客户端, 不占 445)。
"""
import os
import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from . import system
from .logger import get_logger

log = get_logger("smbctrl")
router = APIRouter()

SAMBA_INIT = "/etc/init.d/samba4"
RC_LINK = "/etc/rc.d/S98samba4"   # 开机自启软链
PORT = 445


def _occupied():
    """445 端口是否被系统 SMB(smbd/samba) 监听占用。

    注意: 不能笼统 grep :445 —— 项目自身的端口转发规则(把某端口转到 445)也会监听 445,
    但那不是系统 SMB。必须精确看 445 监听行的进程名是不是 smbd/samba。
    OpenWrt samba4 会按配置启 smbd / nmbd / winbindd / (AD-DC 时的 samba 主进程);
    真正监听 445 的是 smbd(或 AD-DC 的 samba)。
    """
    ok, out = system.run_shell("netstat -ltnp 2>/dev/null", timeout=10)
    if not ok:
        return False
    for line in out.splitlines():
        # 匹配 :445 监听行
        if not re.search(r":445\s+.*LISTEN", line):
            continue
        # 取进程名: netstat -p 形如 "1234/smbd" 或 "1234/nginx"
        m = re.search(r"\d+/(\S+)", line)
        if not m:
            # 拿不到进程名(可能无权限), 保守按 smbd 进程名单判断
            continue
        pname = m.group(1).lower()
        # 系统 SMB 进程名: smbd(标准) 或 samba(AD-DC 主进程); 项目 nginx/其他不算
        if "smbd" in pname or pname == "samba":
            return True
    return False


def _auto_start():
    """是否存在开机自启软链"""
    return os.path.lexists(RC_LINK)


# ==================================================================
# 状态
# ==================================================================
def _detail(occupied, auto_start):
    """生成给人看的说明小字"""
    parts = []
    if occupied:
        parts.append("445 端口被 smbd 占用")
    else:
        parts.append("445 端口空闲")
    if auto_start:
        parts.append("系统 samba4 自启未禁用")
    else:
        parts.append("系统 samba4 已禁用自启")
    return " | ".join(parts)


@router.get("/status")
async def status():
    occupied = _occupied()
    auto_start = _auto_start()
    enabled = occupied or auto_start   # 任一为真 = SMB 处于启用状态
    return {
        "success": True,
        "occupied": occupied,          # 445 是否被 smbd 占用
        "auto_start": auto_start,      # 是否开机自启
        "enabled": enabled,            # 综合: 是否处于启用状态
        "detail": _detail(occupied, auto_start),
    }


# ==================================================================
# 切换
# ==================================================================
class ToggleReq(BaseModel):
    action: str   # "disable" 或 "enable"


def _run_init(step):
    ok, out = system.run([SAMBA_INIT, step], timeout=30)
    if not ok:
        log.error(f"samba4 {step} 失败: {out}")
    return ok


def apply_enabled(enabled):
    """直接切换系统 SMB 服务状态(供备份恢复调用), 返回最新状态."""
    if enabled:
        # 1) 恢复开机自启
        _run_init("enable")
        # 2) 启动服务
        _run_init("start")
        log.info("已启用系统 samba4")
    else:
        # 1) 停止服务
        _run_init("stop")
        # 2) 禁用开机自启(移除 rc.d 软链)
        _run_init("disable")
        log.info("已彻底禁用系统 samba4")
    occupied = _occupied()
    auto_start = _auto_start()
    return {
        "occupied": occupied,
        "auto_start": auto_start,
        "enabled": occupied or auto_start,
        "detail": _detail(occupied, auto_start),
    }


@router.post("/toggle")
async def toggle(req: ToggleReq):
    action = (req.action or "").strip().lower()
    if action not in ("disable", "enable"):
        raise HTTPException(400, "action 必须为 disable 或 enable")
    res = apply_enabled(action == "enable")
    return {
        "success": True,
        "message": "已禁用系统 SMB 服务" if action == "disable" else "已启用系统 SMB 服务",
        **res,
    }
