"""小布的网络设置 - SSL/TLS 证书(功能7)
参考 Lucky 的证书管理: ACME 申请 + 自动续期 + 下载。
- 底层用 acme.sh(Let's Encrypt), DNS 验证(阿里云等)
- 凭据单独存储(不复用 DDNS), 参考 ddns.py 的账号存取/脱敏模式
- 证书文件统一输出到 /etc/ssl/xiaobu/
纯标准库实现。
"""
import json
import os
import re
import time
import shutil
import zipfile
import threading
import subprocess
import signal
import socket
import struct
import random
from pathlib import Path
from io import BytesIO
from typing import Optional, List

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from . import system
from . import config as app_config
from .logger import get_logger

log = get_logger("cert")
router = APIRouter()

# ==================================================================
# 路径
# ==================================================================
CERT_DIR = app_config.DATA_DIR / "cert"        # 元数据/凭据
CERT_META = CERT_DIR / "certs.json"            # 证书列表
CERT_ACCT = CERT_DIR / "accounts.json"         # 服务商凭据(单独,不复用 DDNS)
CERT_ACTIVITY = CERT_DIR / "activity.log"      # 运行日志
CERT_OUT_DIR = Path("/etc/ssl/xiaobu")         # 证书文件输出目录

ACME_HOME = Path("/root/.acme.sh")             # acme.sh 默认安装目录
ACME_BIN = ACME_HOME / "acme.sh"

LOG_MAX_BYTES = 2 * 1024 * 1024

# ==================================================================
# 服务商元数据(DNS 验证) - 参考 ddns.py PROVIDER_META 结构
# ==================================================================
PROVIDER_META = [
    {"key": "aliyun", "name": "阿里云", "acme_dns": "dns_ali",
     "fields": [
         {"k": "Ali_Key", "label": "AccessKey ID", "type": "text"},
         {"k": "Ali_Secret", "label": "AccessKey Secret", "type": "password"},
     ]},
    {"key": "cloudflare", "name": "Cloudflare", "acme_dns": "dns_cf",
     "fields": [
         {"k": "CF_Token", "label": "API Token", "type": "password"},
     ]},
    {"key": "dnspod", "name": "DNSPod(腾讯)", "acme_dns": "dns_dp",
     "fields": [
         {"k": "DP_Id", "label": "DNSPod ID", "type": "text"},
         {"k": "DP_Key", "label": "DNSPod Token", "type": "password"},
     ]},
]

_CA_NAMES = {
    "letsencrypt": "Let's Encrypt",
    "zerossl": "ZeroSSL",
}

def _ca_list():
    return [{"key": k, "name": v} for k, v in _CA_NAMES.items()]


# ==================================================================
# 通用: JSON 读写 / 日志
# ==================================================================
def _load_json(path, default=None):
    try:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning(f"读取 {path} 失败: {e}")
    return default if default is not None else {}


def _save_json(path, data):
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = str(path) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
        return True
    except Exception as e:
        log.error(f"写入 {path} 失败: {e}")
        return False


def _log(msg):
    """追加一条带时间戳的证书运行日志(持久化), 超 2MB 截断保留较新一半"""
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    try:
        CERT_ACTIVITY.parent.mkdir(parents=True, exist_ok=True)
        with open(CERT_ACTIVITY, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        try:
            if CERT_ACTIVITY.stat().st_size > LOG_MAX_BYTES:
                lines = CERT_ACTIVITY.read_text(encoding="utf-8", errors="replace").splitlines()
                keep = lines[-(len(lines) // 2):]
                CERT_ACTIVITY.write_text("\n".join(keep) + "\n", encoding="utf-8")
        except Exception:
            pass
    except Exception as e:
        log.warning(f"写证书日志失败: {e}")
    log.info(msg)


def _read_logs(n=200):
    try:
        if not CERT_ACTIVITY.exists():
            return []
        lines = CERT_ACTIVITY.read_text(encoding="utf-8", errors="replace").splitlines()
        return lines[-n:]
    except Exception:
        return []


# ==================================================================
# 凭据管理(单独存储, 参考 ddns.py 的脱敏/合并模式)
# ==================================================================
def get_accounts():
    return _load_json(CERT_ACCT, {})


@router.get("/providers")
async def list_providers():
    """服务商元数据 + 已配置状态"""
    accs = get_accounts()
    data = []
    for m in PROVIDER_META:
        data.append({
            "key": m["key"], "name": m["name"], "fields": m["fields"],
            "configured": bool(accs.get(m["key"])),
        })
    return {"success": True, "data": data}


@router.get("/accounts")
async def list_accounts():
    """列出各服务商凭据(隐藏 secret)"""
    accs = get_accounts()
    safe = {}
    for k, v in accs.items():
        safe[k] = {
            "provider": k,
            "has_secret": any(_is_secret(kk) for kk in v),
            "fields": {kk: ("***" if _is_secret(kk) else vv) for kk, vv in v.items()},
        }
    return {"success": True, "data": safe}


def _is_secret(key):
    kk = str(key).lower()
    return "secret" in kk or "token" in kk or "key" in kk


@router.put("/account/{provider}")
async def save_account(provider: str, body: dict):
    """保存某服务商凭据(空值保留旧值,避免前端留空覆盖)"""
    if not any(m["key"] == provider for m in PROVIDER_META):
        raise HTTPException(400, f"不支持的服务商: {provider}")
    accs = get_accounts()
    merged = dict(accs.get(provider, {}))
    for k, v in body.items():
        if v:
            merged[k] = v
    accs[provider] = merged
    _save_json(CERT_ACCT, accs)
    _log(f"已保存 {provider} 凭据")
    return {"success": True, "message": f"{provider} 凭据已保存"}


@router.delete("/account/{provider}")
async def delete_account(provider: str):
    accs = get_accounts()
    if provider in accs:
        accs.pop(provider)
        _save_json(CERT_ACCT, accs)
    return {"success": True, "message": "已删除"}


# ==================================================================
# acme.sh 封装
# ==================================================================
def acme_available():
    return ACME_BIN.exists()


def _ensure_curl_wrapper():
    """给 acme.sh 的 curl 加连接/总超时, 避免代理/fake-ip 短暂抖动时 SYN_SENT 卡死几分钟。"""
    d = app_config.DATA_DIR / "bin"
    d.mkdir(parents=True, exist_ok=True)
    p = d / "curl"
    content = "#!/bin/sh\nexec /usr/bin/curl --connect-timeout 10 --max-time 180 \"$@\"\n"
    try:
        if (not p.exists()) or p.read_text(encoding="utf-8") != content:
            p.write_text(content, encoding="utf-8")
            os.chmod(p, 0o755)
    except Exception as e:
        log.warning(f"写 curl 超时包装脚本失败: {e}")
        return ""
    return str(d)


def _run_acme(args, timeout=180, env_extra=None):
    """执行 acme.sh, 返回 (ok, output)"""
    if not acme_available():
        return False, "acme.sh 未安装(请先在设备上安装 acme.sh)"
    env = dict(os.environ)
    env["HOME"] = "/root"
    wrap_dir = _ensure_curl_wrapper()
    if wrap_dir:
        env["PATH"] = wrap_dir + ":" + env.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
    if env_extra:
        env.update(env_extra)
    try:
        # 独立进程组: 超时时整组杀掉, 避免残留 acme.sh/curl 子进程卡住后续签发
        proc = subprocess.Popen(
            [str(ACME_BIN), *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env, start_new_session=True,
        )
        try:
            out, err = proc.communicate(timeout=timeout)
            return proc.returncode == 0, ((out or "") + (err or "")).strip()
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            return False, "acme.sh 执行超时"
    except Exception as e:
        return False, str(e)


def _provider_env(provider, account=None):
    """把凭据转成 acme.sh 需要的环境变量。
    account 为 None 时回退到全局凭据表(兼容), 一般传每条证书记录自己的 account。"""
    acc = account if account else get_accounts().get(provider, {})
    if not acc:
        return None, f"{provider} 凭据未配置"
    meta = next((m for m in PROVIDER_META if m["key"] == provider), None)
    if not meta:
        return None, f"不支持的服务商 {provider}"
    env = {}
    for f in meta["fields"]:
        val = acc.get(f["k"])
        if not val:
            return None, f"缺少 {f['label']}"
        env[f["k"]] = val
    return env, None


def _cert_home(domain):
    """acme.sh 里该域名的证书目录"""
    return ACME_HOME / f"{domain}_ecc"


# ==================================================================
# 证书列表 / 信息
# ==================================================================
def _load_certs():
    return _load_json(CERT_META, [])


def _save_certs(certs):
    return _save_json(CERT_META, certs)


def _find_cert(ident):
    certs = _load_certs()
    for i, c in enumerate(certs):
        if str(c.get("id")) == str(ident):
            return i, c
    return -1, None


def _cert_dates(domain):
    """读取证书签发/到期时间(从输出证书文件)。返回 (issue_ts, expire_ts) 或 (None, None)"""
    crt = CERT_OUT_DIR / f"{domain}.crt"
    if not crt.exists():
        return None, None
    ok, out = system.run(
        ["openssl", "x509", "-in", str(crt), "-noout", "-startdate", "-enddate"],
        timeout=8,
    )
    if not ok:
        return None, None
    issue = expire = None
    for line in out.splitlines():
        if line.startswith("notBefore="):
            issue = _parse_openssl_date(line.split("=", 1)[1])
        elif line.startswith("notAfter="):
            expire = _parse_openssl_date(line.split("=", 1)[1])
    return issue, expire


def _parse_openssl_date(s):
    """openssl 时间格式: Mar  1 12:00:00 2027 GMT -> epoch"""
    try:
        import calendar
        parts = s.strip().replace("GMT", "").strip().split()
        # e.g. ['Mar', '1', '12:00:00', '2027']
        mon = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"].index(parts[0]) + 1
        day = int(parts[1])
        hh, mm, ss = [int(x) for x in parts[2].split(":")]
        year = int(parts[3])
        return calendar.timegm((year, mon, day, hh, mm, ss, 0, 0, 0))
    except Exception:
        return None


def _effective_status(c):
    """根据真实证书文件推断状态:
    证书文件存在且未过期 -> active(即使之前某次续期失败);
    否则用记录的 status。"""
    dom = c.get("domain", "")
    crt = CERT_OUT_DIR / f"{dom}.crt"
    if crt.exists():
        _, exp = _cert_dates(dom)
        if exp and exp > time.time():
            return "active"
    return c.get("status", "active")


def _days_left(expire_ts):
    if not expire_ts:
        return None
    return int((expire_ts - time.time()) // 86400)


@router.get("/list")
async def list_certs():
    """证书列表(含签发/到期时间/剩余天数/状态)"""
    certs = _load_certs()
    out = []
    for c in certs:
        domain = c.get("domain", "")
        issue, expire = _cert_dates(domain)
        out.append({
            "id": c.get("id"),
            "name": c.get("name", ""),
            "domain": domain,
            "provider": c.get("provider", ""),
            "provider_name": next((m["name"] for m in PROVIDER_META if m["key"] == c.get("provider")), c.get("provider", "")),
            "ca": c.get("ca", "letsencrypt"),
            "ca_name": _CA_NAMES.get(c.get("ca", "letsencrypt"), c.get("ca", "")),
            "enabled": bool(c.get("enabled", True)),
            "auto_renew": bool(c.get("auto_renew", True)),
            "issue_time": issue,
            "expire_time": expire,
            "days_left": _days_left(expire),
            "cert_path": str(CERT_OUT_DIR / f"{domain}.crt"),
            "key_path": str(CERT_OUT_DIR / f"{domain}.key"),
            "exists": (CERT_OUT_DIR / f"{domain}.crt").exists(),
            "account_set": bool(c.get("account")),
            "account": c.get("account", {}),
            "status": _effective_status(c),
            "error": c.get("error", ""),
        })
    return {"success": True, "data": out, "acme_available": acme_available(), "ca_list": _ca_list()}


# ==================================================================
# 申请 / 续期 / 删除 / 启停
# ==================================================================
class CertIn(BaseModel):
    name: str = ""
    domain: str                      # 主域名(可逗号分隔多域名)
    provider: str = "aliyun"         # DNS 服务商
    ca: str = "letsencrypt"
    keylength: str = "ec-256"
    auto_renew: bool = True
    enabled: bool = True
    account: dict = {}               # 该证书自己的凭据(AccessKey 等, 逐记录存储)


def _split_domains(domain):
    return [d.strip() for d in re.split(r"[,\s]+", domain or "") if d.strip()]


def _log_acme_out(tag, out, limit=4000):
    """把 acme.sh 原始输出完整写入日志(超长截断)"""
    txt = (out or "").strip()
    if not txt:
        return
    if len(txt) > limit:
        txt = txt[:limit] + "\n...(输出过长已截断)"
    for line in txt.splitlines():
        if line.strip():
            _log(f"  [{tag}] {line}")


def _issue_cert(cert, force=False):
    """串行化签发: 同一时刻只允许一个签发任务(避免日志交错/CA限流)。
    阻塞等待前一个任务完成, 不再跳过。"""
    with _ISSUE_LOCK:
        return _issue_cert_inner(cert, force=force)


def _issue_cert_inner(cert, force=False):
    """执行 acme.sh 签发/续期, 安装到 CERT_OUT_DIR。返回 (ok, msg)"""
    domains = _split_domains(cert.get("domain", ""))
    name = cert.get("name") or (domains[0] if domains else "?")
    _log("=" * 40)
    _log(f"[1/5] 开始处理证书: {name} ({chr(44).join(domains) if domains else chr(26080)+chr(22495)+chr(21517)})")
    if not domains:
        _log("[1/5] 中止: 域名为空")
        return False, "域名为空"
    provider = cert.get("provider", "aliyun")
    meta = next((m for m in PROVIDER_META if m["key"] == provider), None)
    if not meta:
        _log(f"[2/5] 中止: 不支持的服务商 {provider}")
        return False, f"不支持的服务商 {provider}"
    _log("[2/5] 服务商: " + str(meta.get("name")) + ", DNS 验证方式")
    env, err = _provider_env(provider, cert.get("account"))
    if err:
        _log(f"[2/5] 中止: 凭据检查失败 - {err}")
        return False, err
    _log("[2/5] 凭据检查通过")
    ns_err = _check_dns_provider(provider, domains)
    if ns_err:
        _log(f"[2/5] 中止: {ns_err}")
        return False, ns_err

    ca = (cert.get("ca") or "letsencrypt").strip().lower()
    server = "letsencrypt" if ca == "letsencrypt" else ("zerossl" if ca == "zerossl" else "letsencrypt")
    # --dnssleep: 跳过 acme.sh 自带的公网 DoH 校验(路由器上易被代理/fake-ip 卡住 20 分钟),
    # 改为固定等待 DNS 生效后再交给 Let's Encrypt 验证
    args = ["--issue", "--server", server, "--dns", meta["acme_dns"], "--dnssleep", "20", "--keylength", cert.get("keylength", "ec-256")]
    for d in domains:
        args += ["-d", d]
    if force:
        args += ["--force"]
    _log(f"[3/5] 调用 acme.sh 签发: {chr(44).join(domains)}" + (" (强制续期)" if force else ""))
    ok, out = _run_acme(args, timeout=300, env_extra=env)
    # 网络抖动/代理切换导致 curl 超时时, 自动重试一次
    if not ok:
        low = (out or "").lower()
        if any(k in low for k in ("error code: 28", "timed out", "timeout", "cannot init api", "error getting authz", "执行超时", "no such authorization", "status\": 404")):
            _log("[3/5] 签发网络超时, 等待 5 秒后自动重试一次")
            time.sleep(5)
            ok, out = _run_acme(args, timeout=300, env_extra=env)
    _log(f"[3/5] acme.sh 返回: {chr(25104)+chr(21151) if ok else chr(22833)+chr(36133)}")
    _log_acme_out("issue", out)
    if not ok:
        tail = "\n".join(out.splitlines()[-8:])
        _log("[3/5] 签发失败, 已中止")
        return False, tail or "申请失败"

    _log("[4/5] 安装证书到 %s" % CERT_OUT_DIR)
    CERT_OUT_DIR.mkdir(parents=True, exist_ok=True)
    main_domain = domains[0]
    install_args = ["--install-cert", "-d", main_domain]
    install_args += ["--key-file", str(CERT_OUT_DIR / f"{main_domain}.key")]
    install_args += ["--fullchain-file", str(CERT_OUT_DIR / f"{main_domain}.crt")]
    iok, iout = _run_acme(install_args, timeout=60)
    _log(f"[4/5] 安装返回: {chr(25104)+chr(21151) if iok else chr(22833)+chr(36133)}")
    _log_acme_out("install", iout, limit=1500)
    if not iok:
        _log("[4/5] 证书安装失败, 已中止")
        return False, f"证书安装失败: {iout[-300:]}"

    issue_ts, expire_ts = _cert_dates(main_domain)
    days = _days_left(expire_ts)
    _log("[5/5] 完成: 证书已就绪 -> " + str(CERT_OUT_DIR / (main_domain + ".crt"))
         + (f", 剩余 {days} 天" if days is not None else ""))
    return True, "申请成功"



def _remove_cert_local_files(domain):
    """仅删除本机证书痕迹(证书/密钥文件与 acme.sh 本地目录), 不调用 CA/Cloudflare 撤销。"""
    dom = (domain or "").strip().lower().strip(".")
    if not dom:
        return
    for p in (CERT_OUT_DIR / f"{dom}.crt", CERT_OUT_DIR / f"{dom}.key"):
        try:
            if p.exists() or p.is_symlink():
                p.unlink()
        except Exception as e:
            log.warning(f"删除证书文件失败 {p}: {e}")
    for p in (_cert_home(dom), ACME_HOME / dom):
        try:
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            elif p.exists() or p.is_symlink():
                p.unlink()
        except Exception as e:
            log.warning(f"删除 acme.sh 本地目录失败 {p}: {e}")


def delete_stun_certs_local(domains):
    """删除公网穿透条目不再使用的关联证书(仅本机删除, 不调远端撤销)。
    只处理名称以 Stun用https( 开头的自动注册证书, 返回已删除的域名列表。"""
    targets = {(d or "").strip().lower().strip(".") for d in (domains or []) if (d or "").strip()}
    if not targets:
        return []
    certs = _load_certs()
    keep = []
    removed = []
    for c in certs:
        dom = (c.get("domain") or "").strip().lower().strip(".")
        name = c.get("name") or ""
        if dom in targets and name.startswith("Stun用https("):
            removed.append(dom)
        else:
            keep.append(c)
    if not removed:
        return []
    _save_certs(keep)
    still_used = {(c.get("domain") or "").strip().lower().strip(".") for c in keep}
    out = list(dict.fromkeys(removed))
    for dom in out:
        if dom in still_used:
            continue
        _remove_cert_local_files(dom)
        _log(f"已删除公网穿透关联证书(本机): {dom}")
    return out


def _issue_cert_and_update(cert_id, force=False):
    """同步执行签发并把结果写回证书列表(供异步/批量任务复用)"""
    _, cert = _find_cert(cert_id)
    if not cert:
        return False, "证书不存在"
    ok, msg = _issue_cert(cert, force=force)
    idx, cur = _find_cert(cert_id)
    if cur:
        certs = _load_certs()
        certs[idx]["status"] = "active" if ok else "error"
        certs[idx]["error"] = "" if ok else (msg or "申请失败")
        certs[idx]["updated"] = int(time.time())
        _save_certs(certs)
        return ok, msg
    # 签发期间证书记录已被删除(如删除公网穿透条目联动清理): 清理已落盘的本地文件
    still_used = {(c.get("domain") or "").strip().lower().strip(".") for c in _load_certs()}
    for d in _split_domains(cert.get("domain", "")):
        if d.strip().lower().strip(".") not in still_used:
            _remove_cert_local_files(d)
    return False, "证书已删除"


def _issue_async(cert_id, force=False):
    """提交到证书串行队列(不阻塞请求); 同一证书正在签发/排队时再次提交也会排队执行"""
    return enqueue_cert_issue(cert_id, force=force, source="手动/接口", dedupe=False)


# DNS 服务商对应的权威 NS 后缀(用于签发前预检, 避免服务商填错时白等/静默卡死)
_PROVIDER_NS_HINTS = {
    "aliyun": ("hichina.com", "alidns.com"),
    "cloudflare": ("cloudflare.com",),
    "dnspod": ("dnspod.net", "dnspod.com", "dnsv1.com", "dnsv2.com"),
}


def _query_ns_records(name, servers=("223.5.5.5", "114.114.114.114")):
    """纯标准库 UDP 查询域名的 NS 记录, 返回小写 NS 主机名列表。"""
    def _encode(qname):
        out = b""
        for part in qname.strip(".").split("."):
            if part:
                out += bytes([len(part)]) + part.encode("ascii", "ignore")
        return out + b"\x00"

    def _skip_name(data, off):
        while True:
            l = data[off]
            if l == 0:
                return off + 1
            if l & 0xC0 == 0xC0:
                return off + 2
            off += 1 + l

    def _read_name(data, off):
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
        return ".".join(labels).lower().rstrip("."), end

    for server in servers:
        try:
            tid = random.randint(0, 65535)
            pkt = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + _encode(name) + struct.pack("!HH", 2, 1)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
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
                off = _skip_name(data, off) + 4
            nss = []
            for _ in range(an):
                off = _skip_name(data, off)
                rtype, _, _, rdlen = struct.unpack("!HHIH", data[off:off + 10])
                off += 10
                if rtype == 2:
                    ns, _ = _read_name(data, off)
                    if ns:
                        nss.append(ns)
                off += rdlen
            if nss:
                return sorted(set(nss))
        except Exception:
            continue
    return []


def _check_dns_provider(provider, domains):
    """签发前检查域名当前 NS 是否归属于所选 DNS 服务商。
    返回 None=通过/无法检测, 否则返回中文错误原因(调用方应中止签发并写日志)。"""
    hints = _PROVIDER_NS_HINTS.get(provider)
    if not hints:
        return None
    roots = []
    for d in domains:
        parts = (d or "").lower().strip(".").split(".")
        if len(parts) < 2:
            continue
        root = ".".join(parts[-2:])
        if root not in roots:
            roots.append(root)
    checked = []
    for root in roots:
        ns = _query_ns_records(root)
        if not ns and len(root.split(".")) == 2:
            # 可能是 com.cn 这类三级后缀, 用域名前一段再尝试一次
            extra = [d for d in domains if d.endswith(root)]
            if extra:
                p3 = extra[0].lower().strip(".").split(".")
                if len(p3) >= 3:
                    ns = _query_ns_records(".".join(p3[-3:]))
        checked.append((root, ns))
    if not any(ns for _, ns in checked):
        _log("[2/5] 提示: 无法查询域名 NS, 跳过服务商匹配预检")
        return None
    for root, ns in checked:
        if not ns:
            continue
        if not any(any(n == h or n.endswith("." + h) for h in hints) for n in ns):
            pname = next((m.get("name", provider) for m in PROVIDER_META if m.get("key") == provider), provider)
            return (f"域名 {root} 的 NS 是 {', '.join(ns)}，与所选 DNS 服务商「{pname}」不匹配。"
                    f"请把证书的 DNS 服务商改成对应服务商，或修改域名 NS；已终止签发。")
    return None


@router.post("/add")
async def add_cert(body: CertIn):
    if not acme_available():
        raise HTTPException(400, "acme.sh 未安装,请先安装(设备上执行: curl https://get.acme.sh | sh)")
    certs = _load_certs()
    dom = body.domain.strip()
    if not dom:
        raise HTTPException(400, "域名不能为空")
    for c in certs:
        if c.get("domain", "").strip() == dom:
            raise HTTPException(400, "该域名证书已存在")
    if not any(m["key"] == body.provider for m in PROVIDER_META):
        raise HTTPException(400, f"不支持的服务商: {body.provider}")
    _, err = _provider_env(body.provider, body.account)
    if err:
        raise HTTPException(400, err)

    cert = {
        "id": f"c{int(time.time() * 1000)}",
        "name": body.name.strip() or dom,
        "domain": dom,
        "provider": body.provider,
        "ca": body.ca,
        "keylength": body.keylength,
        "auto_renew": body.auto_renew,
        "enabled": body.enabled,
        "account": body.account or {},
        "status": "pending",
        "error": "",
        "created": int(time.time()),
    }
    certs.append(cert)
    _save_certs(certs)
    _issue_async(cert["id"], force=False)
    return {"success": True, "message": "已提交申请", "id": cert["id"]}


@router.put("/{ident}")
async def update_cert(ident: str, body: CertIn):
    """编辑证书配置(名称/域名/服务商/凭据/CA/自动续期等)。
    凭据字段留空时沿用原值(仅同服务商时保留旧字段)。"""
    idx, cert = _find_cert(ident)
    if not cert:
        raise HTTPException(404, "证书不存在")
    certs = _load_certs()
    dom = (body.domain or "").strip()
    if not dom:
        raise HTTPException(400, "域名不能为空")
    for i, c in enumerate(certs):
        if i != idx and c.get("domain", "").strip() == dom:
            raise HTTPException(400, "该域名证书已存在")
    if not any(m["key"] == body.provider for m in PROVIDER_META):
        raise HTTPException(400, f"不支持的服务商: {body.provider}")
    old_account = cert.get("account") or {}
    new_account = {}
    for k, v in (body.account or {}).items():
        if v not in (None, ""):
            new_account[k] = v
        elif k in old_account:
            new_account[k] = old_account[k]
    if body.provider == cert.get("provider"):
        for k, v in old_account.items():
            new_account.setdefault(k, v)
    _, err = _provider_env(body.provider, new_account)
    if err:
        raise HTTPException(400, err)

    certs[idx].update({
        "name": body.name.strip() or dom,
        "domain": dom,
        "provider": body.provider,
        "ca": body.ca,
        "keylength": body.keylength,
        "auto_renew": body.auto_renew,
        "enabled": body.enabled,
        "account": new_account,
        "error": "",
        "updated": int(time.time()),
    })
    _save_certs(certs)
    _log(f"已更新证书配置: {certs[idx].get('name')} ({dom}) 服务商={body.provider}")
    return {"success": True, "message": "已保存"}


@router.post("/renew/{ident}")
async def renew_cert(ident: str):
    idx, cert = _find_cert(ident)
    if not cert:
        raise HTTPException(404, "证书不存在")
    certs = _load_certs()
    certs[idx]["status"] = "pending"
    certs[idx]["error"] = ""
    _save_certs(certs)
    _issue_async(cert.get("id"), force=True)
    return {"success": True, "message": "已提交续期"}


@router.post("/toggle/{ident}")
async def toggle_cert(ident: str):
    idx, cert = _find_cert(ident)
    if not cert:
        raise HTTPException(404, "证书不存在")
    certs = _load_certs()
    certs[idx]["enabled"] = not bool(cert.get("enabled", True))
    _save_certs(certs)
    return {"success": True, "message": "已启用" if certs[idx]["enabled"] else "已停用"}


@router.delete("/{ident}")
async def delete_cert(ident: str):
    idx, cert = _find_cert(ident)
    if not cert:
        raise HTTPException(404, "证书不存在")
    certs = _load_certs()
    certs.pop(idx)
    _save_certs(certs)
    _log(f"已删除证书 {cert.get('domain')}")
    return {"success": True, "message": "已删除"}


# ==================================================================
# 下载(zip 打包 cert + key)
# ==================================================================
@router.get("/download/{ident}")
async def download_cert(ident: str):
    idx, cert = _find_cert(ident)
    if not cert:
        raise HTTPException(404, "证书不存在")
    domain = cert.get("domain", "")
    crt = CERT_OUT_DIR / f"{domain}.crt"
    key = CERT_OUT_DIR / f"{domain}.key"
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        if crt.exists():
            z.write(str(crt), f"{domain}.crt")
        if key.exists():
            z.write(str(key), f"{domain}.key")
    buf.seek(0)
    fname = f"{domain}_cert.zip"
    return StreamingResponse(
        buf, media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


# ==================================================================
# 日志
# ==================================================================
@router.get("/logs")
async def get_logs(n: int = 200):
    return {"success": True, "data": _read_logs(n)}


@router.post("/logs/clear")
async def clear_logs():
    try:
        if CERT_ACTIVITY.exists():
            CERT_ACTIVITY.write_text("", encoding="utf-8")
    except Exception:
        pass
    return {"success": True, "message": "日志已清空"}


@router.get("/log/download")
async def download_log():
    from fastapi.responses import FileResponse
    if not CERT_ACTIVITY.exists():
        CERT_ACTIVITY.parent.mkdir(parents=True, exist_ok=True)
        CERT_ACTIVITY.write_text("[暂无日志]\n", encoding="utf-8")
    return FileResponse(CERT_ACTIVITY, media_type="text/plain; charset=utf-8", filename="cert_activity.log")


# ==================================================================
# 自动续期(供 tasks.py 调用): 到期前 N 天自动 renew
# ==================================================================
_ISSUE_LOCK = threading.Lock()   # 底层 acme.sh 串行保护(阻塞等待, 不跳过)
_ISSUE_QUEUE = []                # 待签发的 FIFO 队列 [{cert_id, force, source}]
_ISSUE_QUEUE_COND = threading.Condition()
_ISSUE_PENDING_COUNTS = {}       # 证书 id -> 排队中+执行中的任务数(防重复提交 + inflight 判断)
_ISSUE_WORKER = None             # 队列消费线程(单线程串行执行)

RENEW_BEFORE_DAYS = 15


def cert_issue_inflight(cert_id):
    """证书是否有任务正在签发或排队等待中。"""
    if not cert_id:
        return False
    cid = str(cert_id)
    with _ISSUE_QUEUE_COND:
        return _ISSUE_PENDING_COUNTS.get(cid, 0) > 0


def _issue_queue_worker():
    """单线程串行消费证书签发队列: 前一个任务完成后自动开始下一个。"""
    while True:
        with _ISSUE_QUEUE_COND:
            while not _ISSUE_QUEUE:
                _ISSUE_QUEUE_COND.wait()
            job = _ISSUE_QUEUE.pop(0)
        cid = str(job.get("cert_id") or "")
        force = bool(job.get("force"))
        try:
            _issue_cert_and_update(cid, force=force)
        except Exception as e:
            try:
                idx, cur = _find_cert(cid)
                if idx >= 0:
                    certs = _load_certs()
                    certs[idx]["status"] = "error"
                    certs[idx]["error"] = str(e)
                    certs[idx]["updated"] = int(time.time())
                    _save_certs(certs)
            except Exception:
                pass
            _log(f"后台签发异常({cid}): {e}")
        finally:
            with _ISSUE_QUEUE_COND:
                cnt = _ISSUE_PENDING_COUNTS.get(cid, 0) - 1
                if cnt > 0:
                    _ISSUE_PENDING_COUNTS[cid] = cnt
                else:
                    _ISSUE_PENDING_COUNTS.pop(cid, None)


def _ensure_issue_worker_locked():
    """确保队列消费线程已启动(调用方需持有 _ISSUE_QUEUE_COND)。"""
    global _ISSUE_WORKER
    if _ISSUE_WORKER is None or not _ISSUE_WORKER.is_alive():
        _ISSUE_WORKER = threading.Thread(
            target=_issue_queue_worker, daemon=True, name="cert-issue-queue"
        )
        _ISSUE_WORKER.start()


def enqueue_cert_issue(cert_id, force=False, source="", dedupe=False):
    """把证书签发/续签任务加入串行 FIFO 队列, 返回是否成功入队。
    - dedupe=False: 即使同一证书已有任务在排队/执行, 也继续追加(手动续签不能被跳过)
    - dedupe=True : 同一证书已有任务在排队/执行时跳过重复提交(自动任务用)
    """
    cid = str(cert_id or "").strip()
    if not cid:
        return False
    with _ISSUE_QUEUE_COND:
        if dedupe and _ISSUE_PENDING_COUNTS.get(cid, 0) > 0:
            return False
        _ISSUE_QUEUE.append({"cert_id": cid, "force": bool(force), "source": source or ""})
        _ISSUE_PENDING_COUNTS[cid] = _ISSUE_PENDING_COUNTS.get(cid, 0) + 1
        _ensure_issue_worker_locked()
        _ISSUE_QUEUE_COND.notify()
    return True


def auto_renew_tick():
    """检查启用证书: 恢复重启遗留的 pending 签发; 剩余天数 <= RENEW_BEFORE_DAYS 则续期。
    自动续期任务同样进入串行队列, 不阻塞也不跳过。"""
    if not acme_available():
        return
    for c in _load_certs():
        try:
            if not c.get("enabled", True):
                continue
            cid = c.get("id")
            dom = (c.get("domain") or "").strip()
            if c.get("status") == "pending" and cid:
                crt = CERT_OUT_DIR / f"{dom}.crt"
                if not crt.exists():
                    if not cert_issue_inflight(cid):
                        _log(f"恢复未完成的证书签发: {c.get('name') or dom} ({dom})")
                        if enqueue_cert_issue(cid, force=False, source="恢复未完成", dedupe=True):
                            _log(f"已加入证书签发队列: {dom}")
                    continue
            if not c.get("auto_renew", True):
                continue
            _, expire = _cert_dates(dom)
            days = _days_left(expire)
            if days is None:
                continue
            if days <= RENEW_BEFORE_DAYS:
                if cert_issue_inflight(cid):
                    _log(f"证书 {dom} 续期任务已在队列/执行中, 跳过重复提交")
                    continue
                _log(f"证书 {dom} 剩余 {days} 天, 自动续期")
                if enqueue_cert_issue(cid, force=True, source="自动续期", dedupe=True):
                    _log(f"自动续期 {dom}: 已加入证书签发队列")
        except Exception as e:
            _log(f"自动续期检查异常({c.get('domain')}): {e}")
