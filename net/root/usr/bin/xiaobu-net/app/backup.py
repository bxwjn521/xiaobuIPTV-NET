"""小布的网络设置 - 备份与导入

把各功能模块的配置汇总成一个 JSON 文件, 方便迁移/恢复:
  - OpenClash 设置: 出站接口 / 直连规则 / 直连规则总开关 / 主域后缀表 /
                    Fake-IP 放行 / 域名→DNS 定向 / 联动开关
  - DHCP: 服务参数 / 静态绑定 / 网关(tag) / 自定义设备名
  - 多IPv6地址: 条目 + 手动接口
  - DDNS: 全局设置 / 账号凭据 / 全部记录
  - 端口转发: 全部规则
  - 反向代理: 全部规则
  - WireGuard: 全局设置 / 服务端公私钥 / 全部客户端配置(含旧私钥、公钥、PSK、地址)
  - IPv4公网穿透: Cloudflare 接入配置 / 全局设置 / 全部规则
  - SSL 证书: 证书条目 / 服务商凭据 / 已签发的 crt+key 文件

注意: 备份文件包含 DDNS / SSL / Cloudflare 凭据以及 WireGuard 私钥、PSK 等敏感信息, 请妥善保管。
导入为"全量覆盖"模式: 备份里有的分类会用备份内容替换当前内容。
"""
import base64
import copy
import json
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, HTTPException

from . import system, config as app_config
from . import openclash, dhcp_service, dhcp_bind, gateway, virt_mac, ddns, cert
from . import port_forward, reverse_proxy, firewall_auto
from .logger import get_logger

log = get_logger("backup")
router = APIRouter()

FORMAT_NAME = "xiaobu-net-backup"
FORMAT_VERSION = 1

# 未装 OpenClash 时导入的配置暂存位置; 装上 OpenClash 后项目启动自动应用
OPENCLASH_PENDING = app_config.DATA_DIR / "openclash_pending.json"


# ==================================================================
# 通用工具
# ==================================================================
def _unquote(v):
    v = str(v if v is not None else "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _show(pkg):
    ok, out = system.run(["uci", "show", pkg], timeout=8)
    return out if ok else ""


def _anon_sections(pkg, typ):
    """读取匿名 UCI 段(pkg.@typ[n])为 [{字段:值}], 按 n 排序"""
    secs = {}
    pat = re.compile(rf"^{re.escape(pkg)}\.@{re.escape(typ)}\[(\d+)\]\.(\w+)=(.*)$")
    for line in _show(pkg).splitlines():
        m = pat.match(line)
        if m:
            secs.setdefault(int(m.group(1)), {})[m.group(2)] = _unquote(m.group(3))
    return [secs[i] for i in sorted(secs)]


def _delete_anon(pkg, typ):
    """删除 pkg 下全部匿名段(倒序删除, 避免下标漂移)"""
    idxs = set()
    pat = re.compile(rf"^{re.escape(pkg)}\.@{re.escape(typ)}\[(\d+)\](?:\.|=)")
    for line in _show(pkg).splitlines():
        m = pat.match(line)
        if m:
            idxs.add(int(m.group(1)))
    for i in sorted(idxs, reverse=True):
        system.run(["uci", "delete", f"{pkg}.@{typ}[{i}]"], timeout=8)


def _add_anon(pkg, typ, values):
    """新增一个匿名段并写入字段, 返回段名(失败返回空)"""
    ok, sect = system.run(["uci", "add", pkg, typ], timeout=8)
    sect = (sect or "").strip()
    if not ok or not sect:
        return ""
    full = sect if sect.startswith(pkg + ".") else f"{pkg}.{sect}"
    for k, v in (values or {}).items():
        if not re.match(r"^\w+$", str(k)):
            continue
        if v is None or v == "":
            continue
        if isinstance(v, bool):
            v = "1" if v else "0"
        system.run(["uci", "set", f"{full}.{k}={v}"], timeout=8)
    return full


def _err(e):
    detail = getattr(e, "detail", None)
    return str(detail or e)


def _truthy(v, default=True):
    """把 UCI/JSON 里的 0/1、true/false、yes/no 统一成布尔值"""
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() not in ("0", "false", "no", "off", "")


# ==================================================================
# 采集
# ==================================================================
def _collect_openclash():
    rules = []
    try:
        text = Path(openclash.RULES_FILE).read_text(encoding="utf-8", errors="replace")
        rules = [x.get("value", "") for x in openclash._parse_existing_rules(text) if x.get("value")]
    except Exception as e:
        log.warning(f"读取 OpenClash 直连规则失败: {e}")
    return {
        "outbound_iface": openclash._read_outbound_iface(),
        "rule_enabled": openclash._read_oc_flag("enable_custom_clash_rules"),
        "rules": rules,
        "tlds": openclash._get_tlds(),
        "fake_filter": {
            "enabled": openclash._read_fake_filter_enabled(),
            "domains": openclash._read_fake_filter_list(),
        },
        "dns_map": openclash._read_dns_map(),
        "prereq": openclash._read_oc_req_flags(),
    }


async def _collect_dhcp():
    svc = await dhcp_service.get_dhcp_service()
    gws = (await gateway.list_gateways()).get("data") or []
    return {
        "service": {
            k: svc.get(k, "")
            for k in ("start", "limit", "gateway", "netmask", "dns1", "dns2")
        },
        "gateways": [
            {"id": g.get("id", ""), "title": g.get("title", ""),
             "gateway": g.get("gateway", ""), "dns": g.get("dns", "")}
            for g in gws if not g.get("virtual")
        ],
        "binds": _anon_sections("dhcp", "host"),
        "device_names": dhcp_bind._load_names(),
    }


def _collect_multiipv6():
    cfg = virt_mac._load_global_config()
    return {
        "iface_override": cfg.get("iface_override", ""),
        "entries": virt_mac._load_entries(),
    }


def _collect_ddns():
    unit = str(app_config.get("ddns_interval_unit", "sec"))
    if unit not in ("sec", "min"):
        unit = "sec"
    try:
        interval = int(app_config.get("ddns_interval", 180))
    except (TypeError, ValueError):
        interval = 180
    return {
        "settings": {
            "interval": interval,
            "interval_unit": unit,
        },
        "accounts": ddns.get_accounts(),
        "records": ddns._load_json(ddns.RECORDS_FILE, []),
    }


def _collect_cert(include_files=True):
    certs = cert._load_certs()
    files = {}
    if include_files:
        for c in certs:
            dom = re.split(r"[,\s]+", str(c.get("domain") or "").strip())[0].strip()
            if not dom or not re.match(r"^[A-Za-z0-9.*_-]+$", dom):
                continue
            item = {}
            for ext in ("crt", "key"):
                p = cert.CERT_OUT_DIR / f"{dom}.{ext}"
                try:
                    if p.exists():
                        item[ext] = base64.b64encode(p.read_bytes()).decode("ascii")
                except Exception as e:
                    log.warning(f"读取证书文件失败 {p}: {e}")
            if item:
                files[dom] = item
    return {
        "accounts": cert.get_accounts(),
        "certs": certs,
        "files": files,
    }


def _collect_wireguard():
    """导出 WireGuard 完整配置: 全局设置 + 服务端密钥对 + 全部客户端(含旧密钥/PSK/地址)."""
    from . import wireguard as wg_mod
    wg_mod._ensure_dirs()
    cfg = wg_mod._load_cfg()
    return json.loads(json.dumps(cfg, ensure_ascii=False))


def _collect_stun():
    """导出 IPv4公网穿透完整配置: Cloudflare 接入 + 全局设置 + 全部规则."""
    from . import stun as stun_mod
    stun_mod._ensure_dirs()
    cfg = stun_mod._load_cfg()
    return json.loads(json.dumps(cfg, ensure_ascii=False))


def _collect_share():
    """导出 SMB共享/共享目录配置: SMB挂载 + 分享链接 token + 系统SMB开关."""
    from . import share as share_mod
    from . import smb_ctrl
    mounts = []
    raw_shares = share_mod._load(share_mod.SHARES_FILE, [])
    if isinstance(raw_shares, list):
        for s in raw_shares:
            if not isinstance(s, dict):
                continue
            mounts.append({
                "name": s.get("name", ""),
                "remark": s.get("remark", ""),
                "server": s.get("server", ""),
                "share": s.get("share", ""),
                "username": s.get("username", ""),
                "password": s.get("password", ""),
                "mount_point": s.get("mount_point", ""),
                "enabled": bool(s.get("enabled", True)),
                "options": s.get("options", ""),
            })
    tokens = []
    raw_tokens = share_mod._load(share_mod.TOKENS_FILE, [])
    if isinstance(raw_tokens, list):
        for t in raw_tokens:
            if isinstance(t, dict):
                tokens.append(copy.deepcopy(t))
    system_smb = {"enabled": False}
    try:
        system_smb = {"enabled": bool(smb_ctrl._occupied() or smb_ctrl._auto_start())}
    except Exception as e:
        log.warning(f"读取系统 SMB 状态失败: {e}")
    return {"mounts": mounts, "tokens": tokens, "system_smb": system_smb}


def _collect_ipv6_mode():
    """导出 IPV6设置: 当前 IPv6 模式(pd/nat/relay/half/off)."""
    from . import ipv6_mode
    return {"mode": ipv6_mode.detect_current_mode()}


async def _collect_all(include_cert_files=True):
    # sections 顺序与页面左侧分类顺序一致
    sections = {}
    try:
        sections["openclash"] = _collect_openclash()
    except Exception as e:
        log.error(f"采集 OpenClash 配置失败: {e}")
        sections["openclash"] = {}
    try:
        sections["dhcp"] = await _collect_dhcp()
    except Exception as e:
        log.error(f"采集 DHCP 配置失败: {e}")
        sections["dhcp"] = {}
    try:
        sections["multiipv6"] = _collect_multiipv6()
    except Exception as e:
        log.error(f"采集多IPv6配置失败: {e}")
        sections["multiipv6"] = {}
    try:
        sections["ddns"] = _collect_ddns()
    except Exception as e:
        log.error(f"采集 DDNS 配置失败: {e}")
        sections["ddns"] = {}
    try:
        sections["portfwd"] = _anon_sections("xiaobunet", "portmap")
    except Exception as e:
        log.error(f"采集端口转发失败: {e}")
        sections["portfwd"] = []
    try:
        sections["stun"] = _collect_stun()
    except Exception as e:
        log.error(f"采集 IPv4公网穿透配置失败: {e}")
        sections["stun"] = {}
    try:
        sections["wireguard"] = _collect_wireguard()
    except Exception as e:
        log.error(f"采集 WireGuard 配置失败: {e}")
        sections["wireguard"] = {}
    try:
        sections["rp"] = _anon_sections("xiaobunet", "rprule")
    except Exception as e:
        log.error(f"采集反向代理失败: {e}")
        sections["rp"] = []
    try:
        sections["cert"] = _collect_cert(include_files=include_cert_files)
    except Exception as e:
        log.error(f"采集 SSL 证书失败: {e}")
        sections["cert"] = {}
    try:
        sections["share"] = _collect_share()
    except Exception as e:
        log.error(f"采集 SMB共享配置失败: {e}")
        sections["share"] = {}
    try:
        sections["ipv6"] = _collect_ipv6_mode()
    except Exception as e:
        log.error(f"采集 IPV6设置失败: {e}")
        sections["ipv6"] = {}
    return {
        "app": "xiaobu-net",
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hostname": system.get_hostname(),
        "sections": sections,
    }


def _counts(data):
    s = data.get("sections") or {}
    oc = s.get("openclash") or {}
    dh = s.get("dhcp") or {}
    mi = s.get("multiipv6") or {}
    dn = s.get("ddns") or {}
    ce = s.get("cert") or {}
    wgc = s.get("wireguard") or {}
    stn = s.get("stun") or {}
    sh = s.get("share") or {}
    v6 = s.get("ipv6") or {}
    return {
        "openclash": {
            "rules": len(oc.get("rules") or []),
            "dns_map": len(oc.get("dns_map") or []),
            "fake_domains": len((oc.get("fake_filter") or {}).get("domains") or []),
            "tlds": len(oc.get("tlds") or []),
        },
        "dhcp": {
            "binds": len(dh.get("binds") or []),
            "gateways": len(dh.get("gateways") or []),
        },
        "multiipv6": {"entries": len(mi.get("entries") or [])},
        "ddns": {
            "records": len(dn.get("records") or []),
            "accounts": len(dn.get("accounts") or {}),
        },
        "portfwd": len(s.get("portfwd") or []),
        "stun": {
            "tunnels": len(stn.get("tunnels") or []),
            "cloudflare": bool((stn.get("cloudflare") or {}).get("token")),
        },
        "wireguard": {
            "peers": len(wgc.get("peers") or []),
            "enabled": bool((wgc.get("settings") or {}).get("enabled")),
        },
        "rp": len(s.get("rp") or []),
        "cert": {
            "certs": len(ce.get("certs") or []),
            "accounts": len(ce.get("accounts") or {}),
        },
        "share": {
            "mounts": len(sh.get("mounts") or []),
            "tokens": len(sh.get("tokens") or []),
            "system_smb": bool((sh.get("system_smb") or {}).get("enabled")),
        },
        "ipv6": {"mode": v6.get("mode") or ""},
    }


# ==================================================================
# 导入: 各分类
# ==================================================================
async def _import_openclash(sec):
    """导入 OpenClash 设置.

    即使当前没安装 OpenClash, 也把配置写进标准位置(/etc/openclash/custom 与
    uci openclash / xiaobunet), 这样以后装上 OpenClash 就按这份配置运行。
    未安装时个别步骤失败只记日志, 不把整体导入标记为失败。
    """
    warns = []
    installed = openclash.openclash_installed()
    if not installed:
        log.info("备份导入: 未检测到 OpenClash 插件, 仍保存配置(安装 OpenClash 后自动生效)")

    # 未安装时 /etc/openclash/custom 不存在; 先建目录和最小骨架,
    # 否则出站接口/直连规则/Fake-IP/DNS 定向写文件会失败。
    try:
        os.makedirs(openclash.CUSTOM_DIR, exist_ok=True)
        if not os.path.exists(openclash.OVERWRITE_FILE):
            Path(openclash.OVERWRITE_FILE).write_text(
                "#!/bin/sh\n# 由 xiaobu-net 备份导入自动创建\nexit 0\n", encoding="utf-8")
            os.chmod(openclash.OVERWRITE_FILE, 0o755)
        if not os.path.exists(openclash.RULES_FILE):
            Path(openclash.RULES_FILE).write_text("rules:\n\n", encoding="utf-8")
    except Exception as e:
        warns.append(f"创建 OpenClash 配置目录/骨架失败: {e}")

    def step(label, fn):
        try:
            fn()
        except Exception as e:
            if installed:
                warns.append(f"{label}: {_err(e)}")
            else:
                log.warning(f"备份导入(未装OpenClash, 已保存可用部分) {label}: {_err(e)}")

    async def astep(label, coro_fn):
        try:
            await coro_fn()
        except Exception as e:
            if installed:
                warns.append(f"{label}: {_err(e)}")
            else:
                log.warning(f"备份导入(未装OpenClash, 已保存可用部分) {label}: {_err(e)}")

    # 1) 主域后缀表(必须在直连规则之前, 规则分类依赖它)
    if isinstance(sec.get("tlds"), list):
        await astep("主域后缀表", lambda: openclash.save_tlds(openclash.TldsIn(tlds=sec["tlds"])))

    # 2) 出站接口绑定: 文件不存在时补一个最小 overwrite, 保证能写入
    if sec.get("outbound_iface"):
        if not os.path.exists(openclash.OVERWRITE_FILE):
            step("创建 OpenClash overwrite", lambda: (
                os.makedirs(openclash.CUSTOM_DIR, exist_ok=True),
                Path(openclash.OVERWRITE_FILE).write_text(
                    "#!/bin/sh\n# 由 xiaobu-net 备份导入自动创建\nexit 0\n",
                    encoding="utf-8"),
            ))

    # 3) 出站接口 + 直连规则 + 直连规则总开关
    rules = sec.get("rules")
    if isinstance(rules, list):
        # 文件不存在时补一个最小 rules 文件, 否则 save_config 会因为没有 rules: 行而跳过
        if not os.path.exists(openclash.RULES_FILE):
            step("创建 OpenClash rules 文件", lambda: (
                os.makedirs(openclash.CUSTOM_DIR, exist_ok=True),
                Path(openclash.RULES_FILE).write_text("rules:\n\n", encoding="utf-8"),
            ))
        values = []
        for r in rules:
            v = r.get("value", "") if isinstance(r, dict) else r
            v = str(v or "").strip()
            if v:
                values.append({"value": v})
        await astep("直连规则/出站接口", lambda: openclash.save_config(
            openclash.OCConfigIn(
                outbound_enabled=bool(sec.get("outbound_iface")),
                outbound_iface=str(sec.get("outbound_iface") or ""),
                rule_enabled=_truthy(sec.get("rule_enabled", True), True),
                rules=values,
            )
        ))

    # 4) Fake-IP 放行
    ff = sec.get("fake_filter")
    if isinstance(ff, dict):
        await astep("Fake-IP 放行", lambda: openclash.save_fake_filter(
            openclash.FakeFilterIn(
                enabled=_truthy(ff.get("enabled"), False),
                domains=list(ff.get("domains") or []),
            )
        ))

    # 5) 域名→DNS 定向(会重写 dnsmasq conf 并重启 dnsmasq)
    if isinstance(sec.get("dns_map"), list):
        await astep("域名→DNS 定向", lambda: openclash.save_dns_map(
            openclash.DnsMapIn(items=list(sec.get("dns_map") or []))
        ))

    # 6) OpenClash 插件联动开关(ipv6_dns + enable_custom_clash_rules)
    prereq = sec.get("prereq")
    if isinstance(prereq, dict):
        for flag in openclash._OC_REQ_FLAGS:
            if flag in prereq:
                step(f"OpenClash 选项 {flag}",
                     lambda f=flag: openclash._write_oc_flag(f, _truthy(prereq.get(f), False)))

    # 未安装 OpenClash: 把原始配置暂存到项目数据目录。
    # 以后装上 OpenClash, 项目启动时会自动重新应用一遍(防止安装过程覆盖配置)。
    if not installed:
        try:
            OPENCLASH_PENDING.parent.mkdir(parents=True, exist_ok=True)
            OPENCLASH_PENDING.write_text(json.dumps(sec, ensure_ascii=False), encoding="utf-8")
            log.info("OpenClash 未安装: 配置已暂存, 安装后项目启动自动应用")
        except Exception as e:
            warns.append(f"暂存 OpenClash 配置失败: {e}")
    else:
        try:
            if OPENCLASH_PENDING.exists():
                OPENCLASH_PENDING.unlink()
        except Exception:
            pass

    return warns


def apply_pending_openclash():
    """OpenClash 装好后, 启动时应用备份导入时暂存的配置(未装时导入的)。
    成功应用后 _import_openclash 会自动删除暂存文件。"""
    if not openclash.openclash_installed():
        return False
    try:
        if not OPENCLASH_PENDING.exists():
            return False
        sec = json.loads(OPENCLASH_PENDING.read_text(encoding="utf-8"))
    except Exception as e:
        log.warning(f"读取暂存 OpenClash 配置失败: {e}")
        return False
    if not isinstance(sec, dict):
        return False
    try:
        import asyncio
        asyncio.run(_import_openclash(sec))
        log.info("OpenClash 已安装, 已应用备份导入时暂存的配置")
        return True
    except Exception as e:
        log.error(f"应用暂存 OpenClash 配置失败: {e}")
        return False


def _delete_dhcp_tags():
    for line in _show("dhcp").splitlines():
        m = re.match(r"^dhcp\.([A-Za-z0-9_-]+)=tag$", line)
        if m:
            system.run(["uci", "delete", f"dhcp.{m.group(1)}"], timeout=8)


async def _import_dhcp(sec):
    warns = []

    # 1) 自定义设备名(与静态绑定分开存, 先恢复映射)
    names = sec.get("device_names")
    if isinstance(names, dict):
        try:
            dhcp_bind.NAMES_FILE.parent.mkdir(parents=True, exist_ok=True)
            dhcp_bind.NAMES_FILE.write_text(
                json.dumps(names, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            warns.append(f"设备名: {e}")

    # 2) 网关(tag)
    gws = sec.get("gateways")
    if isinstance(gws, list):
        try:
            _delete_dhcp_tags()
            for g in gws:
                if not isinstance(g, dict):
                    continue
                gid = str(g.get("id") or "").strip()
                if not re.match(r"^[A-Za-z0-9_]+$", gid):
                    warns.append(f"网关 ID 非法, 已跳过: {gid}")
                    continue
                system.run(["uci", "set", f"dhcp.{gid}=tag"], timeout=8)
                if g.get("title"):
                    system.run(["uci", "set", f"dhcp.{gid}.tag_title={g['title']}"], timeout=8)
                for code, key in (("3", "gateway"), ("6", "dns")):
                    val = str(g.get(key) or "").strip()
                    if val:
                        system.run(["uci", "add_list",
                                    f"dhcp.{gid}.dhcp_option={code},{val}"], timeout=8)
            system.run(["uci", "commit", "dhcp"], timeout=8)
        except Exception as e:
            warns.append(f"DHCP 网关: {e}")

    # 3) 静态绑定(含 name/leasetime/duid/tag 原始字段)
    binds = sec.get("binds")
    if isinstance(binds, list):
        try:
            _delete_anon("dhcp", "host")
            for b in binds:
                if not isinstance(b, dict) or not b.get("mac"):
                    continue
                if not _add_anon("dhcp", "host", b):
                    warns.append(f"静态绑定创建失败: {b.get('mac')}")
            system.run(["uci", "commit", "dhcp"], timeout=8)
        except Exception as e:
            warns.append(f"DHCP 静态绑定: {e}")

    # 4) DHCP 服务参数(最后执行, 内部会重启 dnsmasq 使全部改动生效)
    restarted = False
    svc = sec.get("service")
    if isinstance(svc, dict) and svc:
        try:
            await dhcp_service.save_dhcp_service(dhcp_service.ServiceIn(
                start=str(svc.get("start") or ""),
                limit=str(svc.get("limit") or ""),
                dns1=str(svc.get("dns1") or ""),
                dns2=str(svc.get("dns2") or ""),
                gateway=str(svc.get("gateway") or ""),
                netmask=str(svc.get("netmask") or ""),
            ))
            restarted = True
        except Exception as e:
            warns.append(f"DHCP 服务参数: {_err(e)}")

    # 没有服务参数(或保存失败)但改了绑定/网关时, 也要重启 dnsmasq 才生效
    if not restarted and (isinstance(gws, list) or isinstance(binds, list)):
        system.run(["/etc/init.d/dnsmasq", "restart"], timeout=15)
    return warns


async def _import_multiipv6(sec):
    warns = []
    try:
        # 先解绑旧条目的内核地址, 避免导入后新旧地址同时存在
        old_entries = virt_mac._load_entries()
        iface = virt_mac._effective_iface()
        pd = virt_mac._get_pd_prefix(iface)
        if pd:
            for e in old_entries:
                if e.get("rand"):
                    ip = virt_mac._build_ipv6(pd, e["rand"])
                    if ip:
                        virt_mac._apply_to_kernel(iface, ip, enabled=False)

        # 手动接口
        if "iface_override" in sec:
            cfg = virt_mac._load_global_config()
            ov = str(sec.get("iface_override") or "").strip()
            if ov and virt_mac._iface_exists(ov):
                cfg["iface_override"] = ov
            else:
                cfg.pop("iface_override", None)
            virt_mac._save_global_config(cfg)

        # 条目: 保留原 id/rand, 保证 DDNS 绑定关系不丢
        entries = []
        for e in (sec.get("entries") or []):
            if not isinstance(e, dict):
                continue
            rand = str(e.get("rand") or "").strip()
            if not rand:
                warns.append(f"条目缺少 rand, 已跳过: {e.get('name') or e.get('id') or '?'}")
                continue
            eid = str(e.get("id") or "").strip() or virt_mac._gen_id()
            name = virt_mac._safe_name(str(e.get("name") or ""))
            if not name:
                name = ("ipv6-" + eid)[:32]
            item = {
                "id": eid,
                "name": name,
                "rand": rand,
                "enabled": _truthy(e.get("enabled", True), True),
            }
            if e.get("suffix"):
                item["suffix"] = str(e.get("suffix"))
            entries.append(item)
        virt_mac._save_entries(entries)

        # 按当前前缀重新绑定到内核, 并通知 DDNS / 端口转发刷新
        n = virt_mac.apply_enabled_for_real()
        virt_mac._notify_downstream_async()
        log.info(f"备份导入: 多IPv6 条目 {len(entries)} 条, 已绑定 {n} 条")
    except Exception as e:
        warns.append(str(e))
    return warns


async def _import_ddns(sec):
    warns = []
    # 全局轮询设置
    st = sec.get("settings")
    if isinstance(st, dict) and st:
        try:
            val = max(1, int(st.get("interval") or 180))
            unit = st.get("interval_unit") if st.get("interval_unit") in ("sec", "min") else "sec"
            secs = val * 60 if unit == "min" else val
            secs = max(5, min(86400, secs))
            app_config.save_to_uci("ddns_interval", secs)
            app_config.save_to_uci("ddns_interval_unit", unit)
        except Exception as e:
            warns.append(f"DDNS 设置: {e}")

    # 账号凭据
    accounts = sec.get("accounts")
    if isinstance(accounts, dict):
        try:
            ddns._save_json(ddns.ACCOUNTS_FILE, accounts)
        except Exception as e:
            warns.append(f"DDNS 账号: {e}")

    # 全部记录
    records = sec.get("records")
    if isinstance(records, list):
        try:
            cleaned = []
            for r in records:
                if not isinstance(r, dict) or not r.get("domain"):
                    continue
                item = dict(r)
                if not item.get("id"):
                    item["id"] = "d" + str(int(time.time() * 1000)) + str(len(cleaned))
                cleaned.append(item)
            ddns._save_json(ddns.RECORDS_FILE, cleaned)
            ddns._trigger_portfwd_apply_async()
        except Exception as e:
            warns.append(f"DDNS 记录: {e}")
    return warns


async def _import_portfwd(maps):
    warns = []
    if not isinstance(maps, list):
        return warns
    try:
        _delete_anon("xiaobunet", "portmap")
        for m in maps:
            if not isinstance(m, dict):
                continue
            if not _valid_port(m.get("listen_port")) or not _valid_port(m.get("target_port")):
                warns.append(f"端口转发端口非法, 已跳过: {m.get('remark') or m.get('listen_port')}")
                continue
            vals = {
                "id": m.get("id") or ("p" + str(int(time.time() * 1000)) + str(len(warns))),
                "listen_addr": m.get("listen_addr", ""),
                "listen_mode": m.get("listen_mode", ""),
                "listen_source": m.get("listen_source", ""),
                "listen_item_id": m.get("listen_item_id", ""),
                "listen_iface": m.get("listen_iface", ""),
                "listen_index": m.get("listen_index", -1),
                "listen_ip": m.get("listen_ip", ""),
                "listen_port": m.get("listen_port"),
                "target_addr": m.get("target_addr", ""),
                "target_port": m.get("target_port"),
                "remark": m.get("remark", ""),
                "protocol": port_forward._norm_protocol(m.get("protocol", "v6")),
                "enabled": "1" if _truthy(m.get("enabled", True), True) else "0",
            }
            if not _add_anon("xiaobunet", "portmap", vals):
                warns.append(f"端口转发创建失败: {vals.get('remark') or vals.get('listen_port')}")
        system.run(["uci", "commit", "xiaobunet"], timeout=8)
        ok, msg = port_forward._apply_now("导入备份")
        if not ok:
            warns.append(f"端口转发应用: {msg}")
    except Exception as e:
        warns.append(f"端口转发: {e}")
    return warns


async def _import_rp(rules):
    warns = []
    if not isinstance(rules, list):
        return warns
    try:
        _delete_anon("xiaobunet", "rprule")
        for r in rules:
            if not isinstance(r, dict):
                continue
            if not _valid_port(r.get("listen_port")) or not _valid_port(r.get("target_port")):
                warns.append(f"反向代理端口非法, 已跳过: {r.get('remark') or r.get('listen_addr')}")
                continue
            vals = {
                "id": r.get("id") or ("r" + str(int(time.time() * 1000)) + str(len(warns))),
                "listen_addr": r.get("listen_addr", ""),
                "listen_port": r.get("listen_port"),
                "listen_scheme": reverse_proxy._norm_scheme(r.get("listen_scheme", "https"), "https"),
                "cert": r.get("cert", ""),
                "target_addr": r.get("target_addr", ""),
                "target_port": r.get("target_port"),
                "target_scheme": reverse_proxy._norm_scheme(r.get("target_scheme", "http"), "http"),
                "websocket": "1" if _truthy(r.get("websocket", True), True) else "0",
                "remark": r.get("remark", ""),
                "enabled": "1" if _truthy(r.get("enabled", True), True) else "0",
            }
            if not _add_anon("xiaobunet", "rprule", vals):
                warns.append(f"反向代理创建失败: {vals.get('remark') or vals.get('listen_addr')}")
        system.run(["uci", "commit", "xiaobunet"], timeout=8)
        ok, msg = reverse_proxy._apply_now("导入备份")
        if not ok:
            warns.append(f"反向代理应用: {msg}")
        try:
            reverse_proxy._sync_firewall()
        except Exception as e:
            warns.append(f"反向代理防火墙: {e}")
    except Exception as e:
        warns.append(f"反向代理: {e}")
    return warns


def _valid_port(p):
    try:
        return 1 <= int(p) <= 65535
    except (TypeError, ValueError):
        return False


async def _import_cert(sec):
    warns = []
    # 服务商凭据
    accounts = sec.get("accounts")
    if isinstance(accounts, dict):
        try:
            cert._save_json(cert.CERT_ACCT, accounts)
        except Exception as e:
            warns.append(f"证书凭据: {e}")

    # 证书条目(校验域名, 防止异常路径写到证书目录之外)
    certs = sec.get("certs")
    if isinstance(certs, list):
        try:
            safe_certs = []
            for c in certs:
                if not isinstance(c, dict):
                    continue
                doms = [d for d in re.split(r"[,\s]+", str(c.get("domain") or "")) if d]
                if not doms or not all(re.match(r"^[A-Za-z0-9.*_-]+$", d) for d in doms):
                    warns.append(f"证书域名非法, 已跳过: {c.get('domain')}")
                    continue
                safe_certs.append(c)
            cert._save_certs(safe_certs)
        except Exception as e:
            warns.append(f"证书列表: {e}")

    # 证书文件(crt + key)
    files = sec.get("files")
    if isinstance(files, dict):
        try:
            cert.CERT_OUT_DIR.mkdir(parents=True, exist_ok=True)
            for dom, item in files.items():
                if not isinstance(item, dict):
                    continue
                name = str(dom or "").strip()
                if not name or not re.match(r"^[A-Za-z0-9.*_-]+$", name):
                    warns.append(f"证书文件名非法, 已跳过: {name}")
                    continue
                for ext in ("crt", "key"):
                    b64 = item.get(ext)
                    if not b64:
                        continue
                    try:
                        raw = base64.b64decode(b64)
                    except Exception:
                        warns.append(f"证书文件内容无效: {name}.{ext}")
                        continue
                    (cert.CERT_OUT_DIR / f"{name}.{ext}").write_bytes(raw)
        except Exception as e:
            warns.append(f"证书文件: {e}")
    return warns


async def _import_wireguard(sec):
    """恢复 WireGuard 完整配置: 全局设置 / 服务端密钥 / 客户端配置(含旧密钥/PSK/地址)."""
    warns = []
    if not isinstance(sec, dict):
        return ["WireGuard 备份内容格式无效"]
    raw = sec.get("config") if isinstance(sec.get("config"), dict) else sec
    if (not isinstance(raw.get("settings"), dict)
            or not isinstance(raw.get("server"), dict)
            or not isinstance(raw.get("peers"), list)):
        return ["WireGuard 备份内容缺少 settings/server/peers"]
    try:
        from . import wireguard as wg_mod
        wg_mod._ensure_dirs()
        cfg = wg_mod._merge_cfg(raw)
        # 强制使用备份里的服务端公私钥覆盖本地(否则旧客户端配置无法通过握手)
        raw_srv = raw.get("server") or {}
        raw_priv = str(raw_srv.get("private_key") or "").strip()
        raw_pub = str(raw_srv.get("public_key") or "").strip()
        if raw_priv:
            cfg["server"]["private_key"] = raw_priv
            if raw_pub:
                cfg["server"]["public_key"] = raw_pub
            else:
                try:
                    cfg["server"]["public_key"] = wg_mod._wg_pubkey(raw_priv)
                except Exception as e:
                    warns.append(f"WireGuard 服务端公钥补全: {e}")
        raw_peers = [x for x in (raw.get("peers") or []) if isinstance(x, dict)]
        peers = []
        seen_ids = set()
        for i, p in enumerate(cfg.get("peers") or []):
            if not isinstance(p, dict):
                continue
            # 强制使用备份里的客户端私钥/公钥/PSK/隧道地址覆盖本地
            if i < len(raw_peers):
                rp = raw_peers[i]
                for k in ("private_key", "public_key", "preshared_key", "address_v4", "address_v6"):
                    if rp.get(k) not in (None, ""):
                        p[k] = rp.get(k)
            pid = str(p.get("id") or "").strip()
            if not pid or pid in seen_ids:
                pid = "w" + str(int(time.time() * 1000)) + str(i)
            p["id"] = pid
            seen_ids.add(pid)
            p["name"] = str(p.get("name") or "").strip()[:64] or ("客户端 " + str(i + 1))
            p["enabled"] = _truthy(p.get("enabled", True), True)
            p.pop("mode", None)
            peers.append(p)
        cfg["peers"] = peers
        wg_mod._save_cfg(cfg)
        cfg = wg_mod._load_cfg()
        enabled = bool((cfg.get("settings") or {}).get("enabled"))
        wg_mod._rt_update(
            peers={},
            cf_entry_ready=False,
            cf_entry_domain="",
            v6_dns_domain="",
            v6_dns_ip="",
            worker_hash="",
            cf_sync_error="",
            kv_error="",
            published_sig="",
            last_error="",
            status="配置中" if enabled else "未启用",
            cf_last_try=int(time.time()),
        )
        if enabled:
            try:
                wg_mod._apply_interface(cfg)
                try:
                    ok_nat = wg_mod._restart_natmap(cfg)
                    if not ok_nat:
                        warns.append("WireGuard IPv4 打洞启动失败")
                except Exception as e:
                    warns.append(f"WireGuard IPv4 打洞重启: {e}")
            except Exception as e:
                err = str(e) or "应用接口失败"
                warns.append(f"WireGuard 应用接口: {err}")
                wg_mod._rt_update(status="异常", last_error=err)
        else:
            try:
                wg_mod._apply_interface(cfg)
            except Exception as e:
                warns.append(f"WireGuard 停用/应用: {e}")
        wg_mod._save_state()
        s = cfg.get("settings") or {}
        if enabled and (s.get("dual_domain") or s.get("v6_domain")):
            threading.Thread(
                target=wg_mod._sync_discovery_worker,
                args=(None, True),
                daemon=True,
                name="wg-cf-sync",
            ).start()
        try:
            wg_mod._log(f"[WireGuard] 备份导入: {len(peers)} 个客户端配置, 服务端/客户端密钥已恢复")
        except Exception:
            pass
    except Exception as e:
        warns.append(str(e))
    return warns


async def _import_stun(sec):
    """恢复 IPv4公网穿透完整配置: 先清空当前所有规则(打洞/应用端口映射/监听),
    再按备份内容完整覆盖 Cloudflare 接入 / 全局设置 / 打洞规则 / 应用端口映射。"""
    warns = []
    if not isinstance(sec, dict):
        return ["IPv4公网穿透备份内容格式无效"]
    raw = sec.get("config") if isinstance(sec.get("config"), dict) else sec
    if (not isinstance(raw.get("cloudflare"), dict)
            or not isinstance(raw.get("settings"), dict)
            or not isinstance(raw.get("tunnels"), list)):
        return ["IPv4公网穿透备份内容缺少 cloudflare/settings/tunnels"]
    try:
        from . import stun as stun_mod
        stun_mod._ensure_dirs()

        # 先在内存中整理好备份配置, 确认可解析后再清空旧规则
        cfg = stun_mod._merge_cfg(copy.deepcopy(raw))
        tunnels = []
        seen_ids = set()
        for i, t in enumerate(cfg.get("tunnels") or []):
            if not isinstance(t, dict):
                continue
            tid = str(t.get("id") or "").strip()
            if not tid or tid in seen_ids:
                tid = "t" + str(int(time.time() * 1000)) + str(i)
            t["id"] = tid
            seen_ids.add(tid)
            t["enabled"] = _truthy(t.get("enabled", True), True)
            tunnels.append(t)
        cfg["tunnels"] = tunnels

        # 应用端口映射也按备份全量覆盖(备份没有 ipv6_forwards 时 _merge_cfg 默认为空列表)
        fwds = []
        seen_fids = set()
        for i, f in enumerate(cfg.get("ipv6_forwards") or []):
            if not isinstance(f, dict):
                continue
            f = copy.deepcopy(f)
            fid = str(f.get("id") or "").strip()
            if not fid or fid in seen_fids:
                fid = "f" + str(int(time.time() * 1000)) + str(i)
            f["id"] = fid
            seen_fids.add(fid)
            f["enabled"] = _truthy(f.get("enabled", True), True)
            fwds.append(f)
        cfg["ipv6_forwards"] = fwds
        # 备份恢复保持备份里的 IPv6 端口原样, 不触发一次性端口迁移改写
        cfg.setdefault("settings", {})["ipv6_port_fixed_migrated"] = True

        old_cfg = stun_mod._load_cfg()
        old_tunnels = [copy.deepcopy(t) for t in (old_cfg.get("tunnels") or []) if isinstance(t, dict)]
        stun_mod._importing = True
        try:
            # 1) 清空当前规则: 停止所有旧打洞规则并关闭旧防火墙绑定端口
            for t in old_tunnels:
                try:
                    stun_mod._stop_tunnel(t, close_fw=True, delete_kv=False)
                except Exception as e:
                    warns.append(f"停止旧规则 {t.get('remark') or t.get('id')}: {e}")

            # 清空旧 STUN nginx(含 IPv4 HTTPS / IPv6 监听 / 旧应用端口映射), 确保旧规则立即失效
            try:
                stun_mod._clear_https_proxy()
            except Exception as e:
                warns.append(f"停止旧 HTTPS/IPv6 代理: {e}")

            # 清空旧事件队列与运行态
            try:
                for f in stun_mod.EVENTS_DIR.glob("*.event"):
                    f.unlink()
            except Exception:
                pass
            with stun_mod._lock:
                stun_mod._rt.clear()
                stun_mod._provisioning_ids.clear()
                stun_mod._overview.update(public_ip="", last_wan_change=0)

            # 2) 按备份内容全量覆盖配置(旧设置/旧规则/旧应用端口映射全部替换)
            stun_mod._save_cfg(cfg)
            cfg = stun_mod._load_cfg()
            tunnels = cfg.get("tunnels") or []
            fwds = cfg.get("ipv6_forwards") or []

            # 3) 旧规则中已不在备份里的 Cloudflare 资源后台清理
            try:
                stun_mod._cleanup_replaced_tunnels_async(old_cfg, old_tunnels)
            except Exception as e:
                warns.append(f"旧规则云端清理: {e}")

            # 4) 按新配置重建 IPv6 防火墙(回收旧端口)与 HTTPS/IPv6/应用端口映射代理
            try:
                stun_mod._sync_v6_firewall(cfg, reload=True)
            except Exception as e:
                warns.append(f"IPv6 防火墙同步: {e}")
            try:
                stun_mod._sync_https_proxy()
            except Exception as e:
                warns.append(f"HTTPS/IPv6 代理同步: {e}")

            # 5) 初始化新规则运行态并重新启动打洞
            enabled = [t for t in tunnels if t.get("enabled")]
            cf_ready = stun_mod._cf_ready(cfg)
            for t in enabled:
                stun_mod._rt_update(
                    t["id"],
                    cf_entry_ready=False,
                    status="配置中",
                    last_error="",
                    sync_error="",
                    next_start_at=0,
                    pid=0,
                )
            if enabled and not cf_ready:
                for t in enabled:
                    stun_mod._rt_update(t["id"], status="未配置 Cloudflare", last_error="Cloudflare 未配置")
                warns.append("Cloudflare 未配置，已恢复规则配置但未启动打洞")
            stun_mod._save_state()
            if enabled and cf_ready:
                for t in enabled:
                    tid = t["id"]
                    with stun_mod._lock:
                        stun_mod._provisioning_ids.add(tid)
                    threading.Thread(
                        target=stun_mod._provision_tunnel_async,
                        args=(tid, False),
                        daemon=True,
                        name=f"stun-provision-{tid}",
                    ).start()
            try:
                stun_mod._log(
                    f"[IPv4公网穿透] 备份导入: 已清空当前规则并覆盖为备份内容"
                    f"（打洞规则 {len(tunnels)} 条，应用端口映射 {len(fwds)} 条）"
                )
            except Exception:
                pass
        finally:
            stun_mod._importing = False
    except Exception as e:
        warns.append(str(e))
    return warns


async def _import_share(sec):
    """恢复 SMB共享/共享目录配置: SMB挂载 / 分享链接 token / 系统SMB开关。"""
    warns = []
    if not isinstance(sec, dict):
        return ["SMB共享备份内容格式无效"]
    raw_mounts = sec.get("mounts")
    if not isinstance(raw_mounts, list):
        return ["SMB共享备份内容缺少 mounts"]
    from . import share as share_mod
    from . import smb_ctrl

    # 先整理备份里的挂载(只保留合法条目), 再清空当前 SMB 挂载
    mounts = []
    seen_names = set()
    for i, m in enumerate(raw_mounts):
        if not isinstance(m, dict):
            continue
        name = str(m.get("name") or "").strip()
        if not re.match(r"^[a-zA-Z0-9_-]{1,32}$", name):
            warns.append(f"SMB挂载名称无效已跳过: {name or i}")
            continue
        if name in seen_names:
            warns.append(f"SMB挂载名称重复已跳过: {name}")
            continue
        server = str(m.get("server") or "").strip()
        if not server.startswith("//"):
            warns.append(f"SMB挂载 {name} 服务器格式无效已跳过")
            continue
        share_name = str(m.get("share") or "").strip()
        if not share_name:
            warns.append(f"SMB挂载 {name} 共享名为空已跳过")
            continue
        seen_names.add(name)
        mounts.append({
            "name": name,
            "remark": str(m.get("remark") or ""),
            "server": server,
            "share": share_name,
            "username": str(m.get("username") or ""),
            "password": str(m.get("password") or ""),
            "mount_point": f"{share_mod.FSTAB_MOUNT_PREFIX}{name}",
            "enabled": _truthy(m.get("enabled", True), True),
            "options": str(m.get("options") or ""),
        })

    raw_tokens = sec.get("tokens")
    tokens = []
    if isinstance(raw_tokens, list):
        for t in raw_tokens:
            if isinstance(t, dict) and t.get("token"):
                tokens.append(copy.deepcopy(t))
    elif raw_tokens is not None:
        warns.append("分享链接备份内容格式无效, 已忽略")

    # 清空当前 SMB 挂载: 卸载旧挂载点
    old_shares = share_mod._load(share_mod.SHARES_FILE, [])
    for s in (old_shares if isinstance(old_shares, list) else []):
        if not isinstance(s, dict):
            continue
        mp = s.get("mount_point") or f"{share_mod.FSTAB_MOUNT_PREFIX}{s.get('name', '')}"
        if not mp:
            continue
        try:
            if share_mod._mount_point_exists(mp):
                share_mod._do_umount(mp)
            share_mod._rmdir_quiet(mp)
        except Exception as e:
            warns.append(f"清理旧SMB挂载 {s.get('name') or mp}: {e}")
    try:
        share_mod._mount_retry.clear()
    except Exception:
        pass

    # 写入备份的 SMB 挂载 / 分享链接, 重建 fstab, 后台重新挂载
    share_mod._save(share_mod.SHARES_FILE, mounts)
    share_mod._save(share_mod.TOKENS_FILE, tokens)
    try:
        share_mod._rewrite_fstab(mounts)
    except Exception as e:
        warns.append(f"重建 fstab: {e}")
    try:
        await share_mod.apply_smb()
    except Exception as e:
        warns.append(f"启动 SMB 挂载: {e}")

    # 恢复系统 SMB(samba4) 开关状态(如有记录)
    sys_smb = sec.get("system_smb")
    if isinstance(sys_smb, dict) and "enabled" in sys_smb:
        want = _truthy(sys_smb.get("enabled"), False)
        try:
            cur = bool(smb_ctrl._occupied() or smb_ctrl._auto_start())
            if cur != want:
                res = smb_ctrl.apply_enabled(want)
                if bool(res.get("enabled")) != want:
                    warns.append(f"系统 SMB 服务状态恢复未完全生效: {res.get('detail', '')}")
        except Exception as e:
            warns.append(f"系统 SMB 服务状态恢复失败: {e}")
    return warns


async def _import_ipv6_mode(sec):
    """恢复 IPV6设置: 应用备份里的 IPv6 模式(pd/nat/relay/half/off)。"""
    mode = None
    if isinstance(sec, str):
        mode = sec
    elif isinstance(sec, dict):
        mode = sec.get("mode")
    valid = ("pd", "nat", "relay", "half", "off")
    if mode not in valid:
        return [f"IPv6 模式备份内容无效: {mode!r}"]
    try:
        from . import ipv6_mode
        if ipv6_mode.detect_current_mode() == mode:
            return []
        res = ipv6_mode.apply_mode(mode)
        if not isinstance(res, dict) or not res.get("success"):
            return [(res or {}).get("message") or f"应用 IPv6 模式失败: {mode}"]
    except Exception as e:
        return [str(e)]
    return []


# ==================================================================
# 接口
# ==================================================================
@router.get("/summary")
async def backup_summary():
    """备份分类与条目数量概览(用于前端展示)"""
    data = await _collect_all(include_cert_files=False)
    return {"success": True, "data": {"counts": _counts(data), "created_at": data["created_at"]}}


@router.get("/export")
async def backup_export():
    """导出完整配置(JSON)"""
    data = await _collect_all(include_cert_files=True)
    data["counts"] = _counts(data)
    log.info("已生成配置备份")
    return {"success": True, "data": data}


@router.post("/import")
async def backup_import(body: dict):
    """导入备份(全量覆盖备份中存在的分类)"""
    if not isinstance(body, dict):
        raise HTTPException(400, "备份文件格式不正确")
    fmt = body.get("format")
    if fmt not in (None, "", FORMAT_NAME):
        raise HTTPException(400, "这不是小布网络设置的备份文件")
    ver = body.get("version")
    if isinstance(ver, int) and ver > FORMAT_VERSION:
        raise HTTPException(400, f"备份文件版本过新 (v{ver}), 请先升级小布的网络设置")
    sections = body.get("sections")
    if not isinstance(sections, dict):
        # 兼容直接给出分类字段的旧格式
        sections = {k: v for k, v in body.items()
                    if k in ("openclash", "dhcp", "multiipv6", "ddns", "portfwd", "stun",
                             "wireguard", "rp", "cert", "share", "ipv6")}
    if not sections:
        raise HTTPException(400, "备份文件里没有可导入的配置")

    results = {}
    warnings = []

    async def run(name, label, fn):
        if name not in sections:
            results[name] = {"ok": True, "message": "备份中无此项, 已跳过"}
            return
        try:
            w = await fn(sections[name])
            if w:
                warnings.extend(f"{label}: {x}" for x in w)
                results[name] = {"ok": False, "message": "；".join(str(x) for x in w)}
            else:
                results[name] = {"ok": True, "message": "已导入"}
        except Exception as e:
            log.exception(f"导入 {label} 失败")
            msg = _err(e)
            warnings.append(f"{label}: {msg}")
            results[name] = {"ok": False, "message": msg}

    # 证书要先于反向代理导入(反向代理 https 依赖证书文件)
    await run("cert", "SSL证书", _import_cert)
    await run("openclash", "OpenClash设置", _import_openclash)
    await run("dhcp", "DHCP", _import_dhcp)
    await run("multiipv6", "多IPv6地址", _import_multiipv6)
    await run("ddns", "DDNS", _import_ddns)
    await run("portfwd", "端口转发", _import_portfwd)
    await run("stun", "IPv4公网穿透", _import_stun)
    await run("wireguard", "WireGuard", _import_wireguard)
    await run("rp", "反向代理", _import_rp)
    await run("share", "SMB共享", _import_share)
    # IPv6 模式放最后(切换会重载网络/odhcpd/dnsmasq)
    await run("ipv6", "IPV6设置", _import_ipv6_mode)

    # 统一同步防火墙(端口转发/反向代理端口放行)
    try:
        firewall_auto.sync_firewall()
    except Exception as e:
        warnings.append(f"同步防火墙: {e}")

    # 所有分类写完后再后台重启一次 OpenClash, 避免导入中途反复扰动网络
    oc_restarting = False
    if "openclash" in sections and openclash.openclash_installed():
        system.run_shell("/etc/init.d/openclash restart >/dev/null 2>&1 &", timeout=5)
        oc_restarting = True

    all_ok = all(v.get("ok") for v in results.values())
    msg = "导入完成" if all_ok else "导入完成, 但有部分项目失败, 请查看详情"
    if oc_restarting:
        msg += "；OpenClash 正在后台重启"
    # 结果按页面左侧分类顺序返回
    order = ("openclash", "dhcp", "multiipv6", "ddns", "portfwd", "stun",
             "wireguard", "rp", "cert", "share", "ipv6")
    ordered_results = {k: results[k] for k in order if k in results}
    for k, v in results.items():
        if k not in ordered_results:
            ordered_results[k] = v
    log.info(f"备份导入完成: {ordered_results}")
    return {
        "success": all_ok,
        "message": msg,
        "data": {"results": ordered_results, "warnings": warnings},
    }
