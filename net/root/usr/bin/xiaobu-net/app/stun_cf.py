"""小布的网络设置 - STUN打洞 Cloudflare 对接(独立模块)

只负责 Cloudflare API 操作:
- Token / Zone / Account 校验
- KV Namespace 创建与读写
- 302 跳转 Worker 部署(读取 KV 中按入口域名保存的当前端口)
- Worker 路由(入口域名/*)与 DNS 记录
- 动态直连域名 A 记录更新(域名由 Cloudflare 区域自动推导)

不包含路由/进程监控逻辑, 与 stun.py 分离, 避免影响其他功能。
"""
import json
import uuid
import urllib.parse
import urllib.request
import urllib.error
from .logger import get_logger

log = get_logger("stun_cf")

CF_API = "https://api.cloudflare.com/client/v4"
KV_TITLE = "xiaobu-net-stun"
WORKER_NAME = "xiaobu-stun-redirect"
DUMMY_ORIGIN_IP = "192.0.2.1"
MANAGED_COMMENT = "managed by xiaobu-stun"


def stun_domain_for_zone(zone_name):
    """由 Cloudflare 主域名推导 IPv4 HTTPS 直连子域名: stun.<zone>"""
    z = (zone_name or "").strip().lower().strip(".")
    return f"stun.{z}" if z else ""


def ipv6_domain_for_zone(zone_name):
    """由 Cloudflare 主域名推导 IPv6 解析子域名: ipv6.<zone>"""
    z = (zone_name or "").strip().lower().strip(".")
    return f"ipv6.{z}" if z else ""


class CfError(Exception):
    pass


class DnsConflict(CfError):
    def __init__(self, domain, records):
        self.domain = domain
        self.records = records
        desc = ", ".join(
            f"{r.get('type')} {r.get('content')}" for r in records[:5]
        )
        super().__init__(f"域名 {domain} 已有其他 DNS 记录: {desc}")


def _err_text(data, status):
    if isinstance(data, dict):
        errs = data.get("errors") or []
        if errs:
            parts = []
            for e in errs[:3]:
                if isinstance(e, dict):
                    parts.append(str(e.get("message") or e.get("code") or e))
                else:
                    parts.append(str(e))
            return "; ".join(parts)
        if data.get("message"):
            return str(data.get("message"))
    return f"HTTP {status}"


def _req(token, method, path, body=None, headers=None, timeout=25):
    """统一 Cloudflare API 请求, 返回 (status, dict_or_text)"""
    url = CF_API + path
    h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    data = None
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
            h.setdefault("Content-Type", "application/json")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        elif isinstance(body, bytes):
            data = body
        else:
            data = str(body).encode("utf-8")
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            j = json.loads(raw)
        except Exception:
            j = None
        if j is None:
            return e.code, raw
        return e.code, j
    except Exception as e:
        return -1, {"success": False, "errors": [{"message": str(e)}]}


def _result(status, data, action):
    if 200 <= status < 300 and isinstance(data, dict) and data.get("success"):
        return data.get("result")
    raise CfError(f"{action}失败: {_err_text(data, status)}")


def verify_token(token):
    st, d = _req(token, "GET", "/user/tokens/verify")
    return _result(st, d, "Token 校验")


def get_zone(token, zone_id):
    st, d = _req(token, "GET", f"/zones/{zone_id}")
    res = _result(st, d, "读取区域")
    return {
        "id": res.get("id"),
        "name": res.get("name"),
        "status": res.get("status"),
        "account_id": (res.get("account") or {}).get("id", ""),
        "account_name": (res.get("account") or {}).get("name", ""),
    }


def list_kv_namespaces(token, account_id):
    st, d = _req(token, "GET", f"/accounts/{account_id}/storage/kv/namespaces?per_page=100")
    return _result(st, d, "读取 KV 列表") or []


def ensure_kv_namespace(token, account_id):
    namespaces = list_kv_namespaces(token, account_id)
    for n in namespaces:
        if n.get("title") == KV_TITLE:
            return n.get("id"), False
    st, d = _req(
        token, "POST", f"/accounts/{account_id}/storage/kv/namespaces",
        {"title": KV_TITLE},
    )
    res = _result(st, d, "创建 KV")
    return res.get("id"), True


def kv_put(token, account_id, ns_id, key, value):
    if not isinstance(value, str):
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    path = (
        f"/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/"
        + urllib.parse.quote(key, safe="")
    )
    st, d = _req(token, "PUT", path, value, {"Content-Type": "text/plain"})
    _result(st, d, "写入 KV")


def kv_get(token, account_id, ns_id, key):
    path = (
        f"/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/"
        + urllib.parse.quote(key, safe="")
    )
    st, d = _req(token, "GET", path)
    if st == 404:
        return None
    if 200 <= st < 300:
        if isinstance(d, dict) and d.get("success") is False:
            return None
        if isinstance(d, str):
            return d
        return json.dumps(d, ensure_ascii=False)
    return None


def kv_delete(token, account_id, ns_id, key):
    path = (
        f"/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/"
        + urllib.parse.quote(key, safe="")
    )
    st, d = _req(token, "DELETE", path)
    if st == 404:
        return
    _result(st, d, "删除 KV 键")


def _worker_js():
    return '''export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const host = url.hostname.toLowerCase();
    // WireGuard 双栈发现入口: 返回当前 IPv6 直连地址和 IPv4 打洞地址(不代理 UDP 数据)
    if (url.pathname === "/resolve" || url.pathname === "/resolve/") {
      const headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*"
      };
      const data = await env.NATMAP_KV.get("wg:dual:current", "json");
      if (!data || data.active === false) {
        return new Response(JSON.stringify({ ok: false, message: "WireGuard not ready" }), { status: 503, headers });
      }
      const clientIp = request.headers.get("CF-Connecting-IP") || "";
      const isV6 = clientIp.indexOf(":") !== -1;
      const port = Number(data.port) || 51820;
      const ipv6 = data.ipv6 ? { host: data.ipv6, port: Number(data.ipv6_port) || port } : null;
      const ipv4Port = Number(data.ipv4_port) || 0;
      const ipv4 = (data.ipv4 && ipv4Port > 0) ? { host: data.ipv4, port: ipv4Port } : null;
      const prefer = (isV6 && ipv6) ? "ipv6" : (ipv4 ? "ipv4" : (ipv6 ? "ipv6" : "ipv4"));
      return new Response(JSON.stringify({
        ok: true,
        mode: "dual",
        client_stack: isV6 ? "ipv6" : "ipv4",
        prefer,
        port,
        ipv6,
        ipv4,
        updated_at: data.updated_at || 0
      }), { status: 200, headers });
    }
    const entryPort = url.port || (url.protocol === "https:" ? "443" : "80");
    let cfg = await env.NATMAP_KV.get("tunnel:" + host + ":" + entryPort, "json");
    if (!cfg) {
      // 兼容旧版通用 key: 仅在旧配置默认端口与当前入口端口一致时生效
      const legacy = await env.NATMAP_KV.get("tunnel:" + host, "json");
      if (legacy) {
        const legacyScheme = legacy.scheme === "https" ? "https" : "http";
        const legacyDefault = legacyScheme === "https" ? "443" : "80";
        if (String(entryPort) === String(legacyDefault)) cfg = legacy;
      }
    }
    if (!cfg || cfg.active === false || !Number.isInteger(cfg.port) || cfg.port < 1 || cfg.port > 65535 || (!cfg.ipv4_host && !cfg.target_host)) {
      return new Response("Tunnel not ready\\n", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }
      });
    }
    const clientIp = request.headers.get("CF-Connecting-IP") || "";
    const isV6 = clientIp.indexOf(":") !== -1;
    let targetScheme = cfg.scheme === "https" ? "https" : "http";
    let targetHost = cfg.ipv4_host || cfg.target_host;
    let targetPort = cfg.port;
    if (isV6 && cfg.ipv6_host) {
      targetScheme = cfg.ipv6_scheme === "https" ? "https" : "http";
      targetHost = cfg.ipv6_host;
      targetPort = Number(cfg.ipv6_port) || 0;
    }
    // 仅 zashboard 设置页入口(链接显式带 secret 或 zashboard=1)注入本次打洞的协议/域名/端口,
    // 让面板无需写死随机端口; 其它规则、API 与旧链接保持原样
    const pathname = url.pathname;
    const lowerPath = pathname.toLowerCase();
    const isZashboardEntry = (lowerPath === "/ui/zashboard" || lowerPath === "/ui/zashboard/" || lowerPath === "/ui/zashboard/index.html")
      && (url.searchParams.has("secret") || url.searchParams.has("zashboard"));
    let search = url.search;
    if (isZashboardEntry) {
      const q = new URLSearchParams(url.search);
      q.delete("zashboard");
      q.set("protocol", targetScheme);
      q.set("hostname", targetHost);
      q.set("port", String(targetPort || (targetScheme === "https" ? 443 : 80)));
      search = "?" + q.toString();
    }
    const hostPart = targetHost + (targetPort ? ":" + targetPort : "");
    const location = targetScheme + "://" + hostPart + pathname + search;
    return new Response(null, {
      status: 302,
      headers: { "Location": location, "Cache-Control": "no-store" }
    });
  }
};
'''


def deploy_worker(token, account_id, ns_id):
    worker_js = _worker_js()
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-12-18",
        "bindings": [
            {"type": "kv_namespace", "name": "NATMAP_KV", "namespace_id": ns_id}
        ],
    }
    boundary = "----xiaobu-stun-" + uuid.uuid4().hex
    parts = []

    def add_part(name, content, ctype=None, filename=None):
        parts.append(f"--{boundary}\r\n".encode())
        cd = f'Content-Disposition: form-data; name="{name}"'
        if filename:
            cd += f'; filename="{filename}"'
        parts.append((cd + "\r\n").encode())
        if ctype:
            parts.append(f"Content-Type: {ctype}\r\n".encode())
        parts.append(b"\r\n")
        parts.append(content.encode("utf-8") if isinstance(content, str) else content)
        parts.append(b"\r\n")

    add_part("metadata", json.dumps(metadata), "application/json")
    add_part("worker.js", worker_js, "application/javascript+module", "worker.js")
    parts.append(f"--{boundary}--\r\n".encode())
    body = b"".join(parts)
    st, d = _req(
        token, "PUT",
        f"/accounts/{account_id}/workers/scripts/{WORKER_NAME}",
        body,
        {"Content-Type": f"multipart/form-data; boundary={boundary}"},
        timeout=40,
    )
    _result(st, d, "部署 Worker")


def list_dns_records(token, zone_id, name=None, rtype=None):
    q = {"per_page": "100"}
    if name:
        q["name"] = name
    if rtype:
        q["type"] = rtype
    path = f"/zones/{zone_id}/dns_records?" + urllib.parse.urlencode(q)
    st, d = _req(token, "GET", path)
    return _result(st, d, "读取 DNS 记录") or []


def _is_managed_record(rec):
    comment = str(rec.get("comment") or "")
    if MANAGED_COMMENT in comment or comment.startswith("xiaobu-stun"):
        return True
    return (
        rec.get("type") == "A"
        and rec.get("content") == DUMMY_ORIGIN_IP
        and bool(rec.get("proxied"))
    )


def entry_dns_conflicts(token, zone_id, domain):
    """返回入口域名上非托管的 DNS 记录(冲突检查, 不修改任何记录)"""
    records = list_dns_records(token, zone_id, name=domain)
    return [r for r in records if not _is_managed_record(r)]


def ensure_entry_dns(token, zone_id, domain, overwrite=False):
    """入口域名: Cloudflare 代理占位 A 记录(橙云), 由 Worker 路由接管"""
    records = list_dns_records(token, zone_id, name=domain)
    conflicts = [r for r in records if not _is_managed_record(r)]
    if conflicts and not overwrite:
        raise DnsConflict(domain, conflicts)
    for r in records:
        if not _is_managed_record(r):
            st, d = _req(token, "DELETE", f"/zones/{zone_id}/dns_records/{r['id']}")
            _result(st, d, "删除冲突 DNS 记录")
    managed = [r for r in records if _is_managed_record(r)]
    data = {
        "type": "A",
        "name": domain,
        "content": DUMMY_ORIGIN_IP,
        "ttl": 1,
        "proxied": True,
        "comment": MANAGED_COMMENT,
    }
    if managed:
        rec = managed[0]
        if rec.get("type") == "A" and rec.get("content") == DUMMY_ORIGIN_IP and rec.get("proxied"):
            return rec
        st, d = _req(token, "PUT", f"/zones/{zone_id}/dns_records/{rec['id']}", data)
        return _result(st, d, "更新入口 DNS 记录")
    st, d = _req(token, "POST", f"/zones/{zone_id}/dns_records", data)
    return _result(st, d, "创建入口 DNS 记录")


def delete_entry_dns(token, zone_id, domain):
    try:
        records = list_dns_records(token, zone_id, name=domain)
    except Exception:
        return
    for r in records:
        if _is_managed_record(r):
            try:
                st, d = _req(token, "DELETE", f"/zones/{zone_id}/dns_records/{r['id']}")
                _result(st, d, "删除入口 DNS 记录")
            except Exception as e:
                log.warning(f"删除入口 DNS 失败 {domain}: {e}")


def ensure_go_record(token, zone_id, ip, domain):
    """确保动态跳转域名 A 记录 = 当前公网 IPv4, 灰云(DNS only)"""
    if not (domain or "").strip():
        raise CfError("动态跳转域名未配置")
    domain = domain.strip().lower().strip(".")
    records = list_dns_records(token, zone_id, name=domain, rtype="A")
    data = {
        "type": "A",
        "name": domain,
        "content": ip,
        "ttl": 60,
        "proxied": False,
        "comment": MANAGED_COMMENT,
    }
    if records:
        rec = records[0]
        if (
            rec.get("content") == ip
            and rec.get("proxied") is False
            and int(rec.get("ttl") or 0) in (0, 60)
        ):
            return False
        st, d = _req(token, "PUT", f"/zones/{zone_id}/dns_records/{rec['id']}", data)
        _result(st, d, "更新动态跳转 A 记录")
        return True
    st, d = _req(token, "POST", f"/zones/{zone_id}/dns_records", data)
    _result(st, d, "创建动态跳转 A 记录")
    return True


def get_go_record(token, zone_id, domain):
    if not (domain or "").strip():
        return None
    try:
        records = list_dns_records(token, zone_id, name=domain.strip().lower().strip("."), rtype="A")
        if not records:
            return None
        return {
            "ip": records[0].get("content"),
            "proxied": records[0].get("proxied"),
            "ttl": records[0].get("ttl"),
        }
    except Exception:
        return None


def ensure_ipv6_record(token, zone_id, ipv6, domain, overwrite=False):
    """确保 IPv6 解析域名 AAAA 记录 = 当前公网 IPv6, 灰云(DNS only)
    overwrite=True: 强制覆盖该域名已有记录(删除非 AAAA 记录及多余 AAAA, 复用一条 AAAA 更新)."""
    if not (domain or "").strip():
        raise CfError("IPv6 解析域名未配置")
    if not (ipv6 or "").strip():
        raise CfError("IPv6 地址为空")
    domain = domain.strip().lower().strip(".")
    ipv6 = ipv6.strip()
    records = []
    if overwrite:
        all_recs = list_dns_records(token, zone_id, name=domain)
        aaaa_recs = [r for r in all_recs if r.get("type") == "AAAA"]
        for r in all_recs:
            if r.get("type") == "AAAA":
                continue
            st, d = _req(token, "DELETE", f"/zones/{zone_id}/dns_records/{r['id']}")
            _result(st, d, "删除冲突 DNS 记录")
        managed = [r for r in aaaa_recs if _is_managed_record(r)]
        keep = managed[0] if managed else (aaaa_recs[0] if aaaa_recs else None)
        for r in aaaa_recs:
            if keep is not None and r.get("id") == keep.get("id"):
                continue
            st, d = _req(token, "DELETE", f"/zones/{zone_id}/dns_records/{r['id']}")
            _result(st, d, "删除多余 AAAA 记录")
        if keep is not None:
            records = [keep]
    else:
        records = list_dns_records(token, zone_id, name=domain, rtype="AAAA")
    data = {
        "type": "AAAA",
        "name": domain,
        "content": ipv6,
        "ttl": 60,
        "proxied": False,
        "comment": MANAGED_COMMENT,
    }
    if records:
        rec = records[0]
        if (
            str(rec.get("content") or "").lower() == ipv6.lower()
            and rec.get("proxied") is False
            and int(rec.get("ttl") or 0) in (0, 60)
        ):
            return False
        st, d = _req(token, "PUT", f"/zones/{zone_id}/dns_records/{rec['id']}", data)
        _result(st, d, "更新 IPv6 解析 AAAA 记录")
        return True
    st, d = _req(token, "POST", f"/zones/{zone_id}/dns_records", data)
    _result(st, d, "创建 IPv6 解析 AAAA 记录")
    return True


def get_ipv6_record(token, zone_id, domain):
    if not (domain or "").strip():
        return None
    try:
        records = list_dns_records(token, zone_id, name=domain.strip().lower().strip("."), rtype="AAAA")
        if not records:
            return None
        return {
            "ip": records[0].get("content"),
            "proxied": records[0].get("proxied"),
            "ttl": records[0].get("ttl"),
        }
    except Exception:
        return None


def delete_managed_record(token, zone_id, domain, rtype):
    deleted = 0
    try:
        records = list_dns_records(token, zone_id, name=domain.strip().lower().strip("."), rtype=rtype)
    except Exception:
        return 0
    for r in records:
        if _is_managed_record(r):
            try:
                st, d = _req(token, "DELETE", f"/zones/{zone_id}/dns_records/{r['id']}")
                _result(st, d, "删除托管 DNS 记录")
                deleted += 1
            except Exception as e:
                log.warning(f"删除托管 DNS 记录失败 {domain} {rtype}: {e}")
    return deleted


def list_worker_routes(token, zone_id):
    st, d = _req(token, "GET", f"/zones/{zone_id}/workers/routes")
    return _result(st, d, "读取 Workers 路由") or []


def ensure_worker_route(token, zone_id, domain):
    pattern = f"{domain}/*"
    routes = list_worker_routes(token, zone_id)
    for r in routes:
        if r.get("pattern") == pattern:
            if r.get("script") == WORKER_NAME:
                return r
            st, d = _req(
                token, "PUT", f"/zones/{zone_id}/workers/routes/{r['id']}",
                {"pattern": pattern, "script": WORKER_NAME},
            )
            return _result(st, d, "更新 Worker 路由")
    st, d = _req(
        token, "POST", f"/zones/{zone_id}/workers/routes",
        {"pattern": pattern, "script": WORKER_NAME},
    )
    return _result(st, d, "创建 Worker 路由")


def delete_worker_route(token, zone_id, domain):
    pattern = f"{domain}/*"
    try:
        routes = list_worker_routes(token, zone_id)
    except Exception:
        return
    for r in routes:
        if r.get("pattern") == pattern and r.get("script") == WORKER_NAME:
            try:
                st, d = _req(token, "DELETE", f"/zones/{zone_id}/workers/routes/{r['id']}")
                _result(st, d, "删除 Worker 路由")
            except Exception as e:
                log.warning(f"删除 Worker 路由失败 {pattern}: {e}")


def tunnel_kv_key(domain, entry_port=None):
    d = (domain or "").strip().lower()
    if entry_port:
        try:
            return f"tunnel:{d}:{int(entry_port)}"
        except Exception:
            pass
    return "tunnel:" + d
