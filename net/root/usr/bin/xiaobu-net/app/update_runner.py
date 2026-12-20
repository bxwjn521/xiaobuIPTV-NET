"""独立升级执行器(只依赖 Python 标准库)

由 updater.py 复制到 /tmp 后用独立进程启动:
- 负责备份旧文件、停服务、替换文件、启动服务、健康检查、失败自动回滚、清理旧文件和临时文件
- 不导入项目自己的模块, 避免服务重启时升级进程被一起杀掉
"""
import fcntl
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

INSTALL_LOCK = "/tmp/xiaobu-update-install.lock"


def now():
    return int(time.time())


def read_json(path, default):
    try:
        p = Path(path)
        if p.exists() and p.stat().st_size:
            return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        pass
    return default


def write_json_atomic(path, data):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(str(tmp), str(p))


def log(job, msg):
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        Path(job["log_file"]).parent.mkdir(parents=True, exist_ok=True)
        with open(job["log_file"], "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def read_version(job):
    try:
        p = Path(job["version_path"])
        if p.exists():
            return p.read_text(encoding="utf-8").strip()
    except Exception:
        pass
    return job.get("from_version") or ""


def patch_status(job, state=None, message=None, progress=None, **extra):
    path = job["status_file"]
    cur = read_json(path, {})
    if state is not None:
        cur["state"] = state
    if message is not None:
        cur["message"] = message
    if progress is not None:
        cur["progress"] = int(progress)
    cur.update(extra)
    cur["current_version"] = read_version(job)
    cur["updated_at"] = now()
    write_json_atomic(path, cur)


def run_cmd(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return -1, str(e)


def safe_rel(rel):
    rel = str(rel or "").replace("\\", "/")
    while rel.startswith("./"):
        rel = rel[2:]
    rel = rel.lstrip("/")
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        raise RuntimeError(f"非法路径: {rel}")
    return "/".join(parts)


def remove_path(p):
    p = Path(p)
    try:
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()
    except FileNotFoundError:
        pass


def health_ok(port, timeout=45):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.time() + timeout
    url = f"http://127.0.0.1:{int(port)}/"
    while time.time() < deadline:
        try:
            with opener.open(url, timeout=3) as r:
                if 200 <= getattr(r, "status", 0) < 400:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False


def write_journal(job, entries):
    write_json_atomic(Path(job["backup_dir"]) / "journal.json", entries)


def restore_entries(job, entries, only_existing=True):
    """按逆序恢复备份。返回 (ok, 错误说明)"""
    backup_dir = Path(job["backup_dir"])
    ok = True
    msgs = []
    for e in reversed(entries):
        rel = safe_rel(e.get("rel"))
        target = Path("/") / rel
        bpath = backup_dir / rel
        existed = bool(e.get("existed"))
        try:
            if existed:
                if bpath.exists() or bpath.is_symlink():
                    if target.exists() or target.is_symlink():
                        remove_path(target)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.rename(str(bpath), str(target))
                else:
                    # 备份不存在: 若目标还在, 视为尚未移动的原文件, 保留它
                    if not (target.exists() or target.is_symlink()):
                        ok = False
                        msgs.append(f"缺少备份: {rel}")
            else:
                if target.exists() or target.is_symlink():
                    remove_path(target)
        except Exception as ex:
            ok = False
            msgs.append(f"{rel}: {ex}")
    return ok, "; ".join(msgs)


def recover_leftover(job):
    """上次升级异常中断留下的 journal: 先恢复旧文件再继续。"""
    journal = Path(job["backup_dir"]) / "journal.json"
    if not journal.exists():
        return
    entries = read_json(journal, [])
    if not entries:
        return
    patch_status(job, state="installing", message="检测到上次未完成的升级，正在恢复旧文件...")
    log(job, "检测到上次未完成的升级备份，先执行恢复")
    run_cmd([job["service_script"], "stop"], timeout=30)
    ok, msg = restore_entries(job, entries)
    log(job, f"残留恢复结果: {'成功' if ok else '失败 ' + msg}")
    shutil.rmtree(job["backup_dir"], ignore_errors=True)
    run_cmd([job["service_script"], "start"], timeout=60)
    time.sleep(2)


def acquire_install_lock(job, timeout=600):
    f = open(INSTALL_LOCK, "w")
    deadline = time.time() + timeout
    waited = False
    while True:
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return f
        except OSError:
            if not waited:
                waited = True
                patch_status(job, state="installing", message="等待其他项目的升级完成...")
                log(job, "另一个升级任务正在执行，等待锁...")
            if time.time() >= deadline:
                f.close()
                raise RuntimeError("等待其他升级任务超时")
            time.sleep(2)


def prepare_entries(job):
    stage_core = Path(job["stage_core"])
    stage_assets = Path(job["stage_assets"]) if job.get("stage_assets") else None
    entries = []
    for rel in job.get("replace_dirs") or []:
        rel = safe_rel(rel)
        src = stage_core / rel
        if src.is_dir():
            entries.append({"rel": rel, "type": "dir", "src": str(src), "asset": False})
    for rel in job.get("replace_files") or []:
        rel = safe_rel(rel)
        src = stage_core / rel
        if src.is_file():
            entries.append({"rel": rel, "type": "file", "src": str(src), "asset": False})
    if stage_assets:
        for rel in job.get("asset_dirs") or []:
            rel = safe_rel(rel)
            src = stage_assets / rel
            if src.is_dir():
                entries.append({"rel": rel, "type": "dir", "src": str(src), "asset": True})
    return entries


def apply_entries(job, entries):
    backup_dir = Path(job["backup_dir"])
    shutil.rmtree(backup_dir, ignore_errors=True)
    backup_dir.mkdir(parents=True, exist_ok=True)
    journal = []
    write_journal(job, journal)
    for e in entries:
        rel = e["rel"]
        src = Path(e["src"])
        target = Path("/") / rel
        bpath = backup_dir / rel
        existed = target.exists() or target.is_symlink()
        journal.append({"rel": rel, "existed": existed})
        write_journal(job, journal)
        if existed:
            bpath.parent.mkdir(parents=True, exist_ok=True)
            os.rename(str(target), str(bpath))
        target.parent.mkdir(parents=True, exist_ok=True)
        if e["type"] == "dir":
            shutil.copytree(src, target, symlinks=False, copy_function=shutil.copy2)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
        log(job, f"已替换: {rel}")
    return journal


def cleanup_tmp(job, *, keep_backup=False):
    if not keep_backup:
        try:
            shutil.rmtree(job["backup_dir"], ignore_errors=True)
        except Exception:
            pass
    for p in job.get("download_files") or []:
        try:
            Path(p).unlink()
        except Exception:
            pass
    for k in ("stage_core", "stage_assets"):
        p = job.get(k)
        if p:
            shutil.rmtree(p, ignore_errors=True)
    try:
        Path(job.get("tmp_base", "")).joinpath("job.json").unlink()
    except Exception:
        pass


def main():
    if len(sys.argv) < 2:
        sys.stderr.write("usage: update_runner.py <job.json>\n")
        return 2
    job = read_json(sys.argv[1], None)
    if not isinstance(job, dict):
        sys.stderr.write("bad job file\n")
        return 2
    job_path = sys.argv[1]
    runner_file = os.path.abspath(__file__)
    entries = []
    service = job.get("service_script") or ""
    port = job.get("health_port") or 0
    lock_f = None
    try:
        # 只更新已安装项目, 绝不重装已卸载项目
        if not Path(job.get("app_dir") or "").exists() or not Path(service).exists():
            raise RuntimeError("当前项目未安装，拒绝执行升级")
        if not Path(job.get("stage_core") or "").exists():
            raise RuntimeError("缺少已解压的更新包")

        lock_f = acquire_install_lock(job)
        recover_leftover(job)

        entries = prepare_entries(job)
        if not entries:
            raise RuntimeError("更新包中没有可替换的文件")

        patch_status(job, state="installing", message="正在停止服务...", progress=100)
        rc, out = run_cmd([service, "stop"], timeout=30)
        log(job, f"停止服务 rc={rc} {out.strip()}")
        time.sleep(1)

        patch_status(job, state="installing", message="正在备份旧文件并替换程序文件...")
        journal = apply_entries(job, entries)

        # 校验版本文件
        vf = Path(job["version_path"])
        if not vf.exists():
            raise RuntimeError("替换后缺少 VERSION 文件")
        got_ver = vf.read_text(encoding="utf-8").strip()
        if got_ver != str(job.get("to_version") or ""):
            raise RuntimeError(f"替换后版本不一致: {got_ver} != {job.get('to_version')}")

        patch_status(job, state="restarting", message="正在启动服务...")
        rc, out = run_cmd([service, "start"], timeout=60)
        log(job, f"启动服务 rc={rc} {out.strip()}")

        patch_status(job, state="healthcheck", message="正在等待服务就绪...")
        if not health_ok(port, timeout=45):
            raise RuntimeError("服务健康检查失败（端口未在 45 秒内就绪）")

        log(job, f"升级成功 {job.get('from_version')} -> {job.get('to_version')}，开始清理旧文件和临时文件")
        # 彻底更新完成后删除旧文件备份和临时文件
        cleanup_tmp(job, keep_backup=False)
        patch_status(
            job,
            state="success",
            message="更新成功，旧文件和临时文件已清理",
            progress=100,
            error="",
            rollback=False,
            finished_at=now(),
        )
        try:
            os.unlink(job_path)
        except Exception:
            pass
        return 0
    except Exception as e:
        err = str(e)
        log(job, f"升级失败: {err}")
        rollback_ok = False
        try:
            patch_status(job, state="installing", message="升级失败，正在回滚旧版本...", error=err)
            if entries:
                run_cmd([service, "stop"], timeout=30)
                rollback_ok, rmsg = restore_entries(job, read_json(Path(job["backup_dir"]) / "journal.json", []))
                if not rollback_ok:
                    log(job, f"回滚异常: {rmsg}")
                else:
                    log(job, "已恢复旧版本文件")
                run_cmd([service, "start"], timeout=60)
                okh = health_ok(port, timeout=30)
                log(job, f"回滚后服务健康检查: {'OK' if okh else 'FAIL'}")
        except Exception as rex:
            log(job, f"回滚过程异常: {rex}")
        try:
            cleanup_tmp(job, keep_backup=not rollback_ok)
        except Exception:
            pass
        try:
            if entries:
                _fail_msg = "升级失败，已自动回滚旧版本" if rollback_ok else "升级失败，回滚未完全成功，请检查日志"
            else:
                _fail_msg = "升级失败"
            patch_status(
                job,
                state="failed",
                message=_fail_msg,
                error=err,
                rollback=bool(rollback_ok),
                finished_at=now(),
            )
        except Exception:
            pass
        try:
            os.unlink(job_path)
        except Exception:
            pass
        return 1
    finally:
        try:
            if lock_f:
                lock_f.close()
        except Exception:
            pass
        # 删除临时目录(包含本 runner 副本、临时下载/解压目录)
        try:
            tb = job.get("tmp_base") if isinstance(job, dict) else ""
            if tb:
                shutil.rmtree(tb, ignore_errors=True)
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
