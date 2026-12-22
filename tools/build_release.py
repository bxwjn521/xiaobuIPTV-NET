#!/usr/bin/env python3
"""构建并发布 xiaobuIPTV-NET 在线升级 Release。

用法示例:
  python3 tools/build_release.py \
    --version 2026.12.20 \
    --iptv-src /path/to/项目1/代码快照 \
    --net-src /path/to/项目2/代码快照 \
    --key /path/to/private_ed25519.pem \
    --out dist \
    --changelog "修复..." \
    --installer /path/to/istoreos-install-all.run \
    --publish

如果 --iptv-src/--net-src 不指定, 默认使用仓库内 iptv/ 和 net/。
注意: 仓库内默认不包含大体积 static/不要动 和 static/wg, 构建 assets 包时
请通过 --iptv-src/--net-src 指定包含完整大文件的本地源码目录。
"""
import argparse
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_SLUG_DEFAULT = "bxwjn521/xiaobuIPTV-NET"
ARCH_LABEL = {"aarch64": "ARM64", "x86_64": "X86_64"}

PROJECTS = {
    "iptv": {
        "dir_rel": "iptv",
        "app_rel": "usr/bin/iptv-server",
        "version_rel": "root/usr/bin/iptv-server/VERSION",
        "replace_dirs": [
            "usr/bin/iptv-server/app",
            "usr/bin/iptv-server/static/js",
            "usr/lib/lua/luci/view/iptv-server",
        ],
        "replace_files": [
            "usr/bin/iptv-server/VERSION",
            "usr/bin/iptv-server/nginx.conf",
            "usr/bin/iptv-server/requirements.txt",
            "usr/bin/iptv-server/static/index.html",
            "usr/bin/iptv-server/static/favicon.svg",
            "etc/init.d/iptv-server",
            "usr/lib/lua/luci/controller/iptv-server.lua",
            "usr/lib/lua/luci/model/cbi/iptv-server.lua",
        ],
        "asset_dirs": [
            "usr/bin/iptv-server/static/不要动",
        ],
        "asset_marker": "usr/bin/iptv-server/static/不要动/.xiaobu_assets_version",
    },
    "net": {
        "dir_rel": "net",
        "app_rel": "usr/bin/xiaobu-net",
        "version_rel": "root/usr/bin/xiaobu-net/VERSION",
        "replace_dirs": [
            "usr/bin/xiaobu-net/app",
            "usr/bin/xiaobu-net/bin",
            "usr/bin/xiaobu-net/static/js",
            "usr/bin/xiaobu-net/static/tutorial",
            "usr/lib/lua/luci/model/cbi/xiaobunet",
            "usr/lib/lua/luci/view/xiaobunet",
        ],
        "replace_files": [
            "usr/bin/xiaobu-net/VERSION",
            "usr/bin/xiaobu-net/nginx.conf",
            "usr/bin/xiaobu-net/requirements.txt",
            "usr/bin/xiaobu-net/uninstall.sh",
            "usr/bin/xiaobu-net/static/index.html",
            "usr/bin/xiaobu-net/static/file.html",
            "usr/bin/xiaobu-net/static/favicon.svg",
            "usr/bin/xiaobu-net/static/stun-tutorial.html",
            "usr/bin/xiaobu-net/static/stun-app-guide.html",
            "etc/init.d/xiaobu-net",
            "usr/lib/lua/luci/controller/xiaobunet.lua",
        ],
        "asset_dirs": [
            "usr/bin/xiaobu-net/static/wg",
        ],
        "asset_marker": "usr/bin/xiaobu-net/static/wg/.xiaobu_assets_version",
    },
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def file_mode(rel):
    if rel.startswith("etc/init.d/") or "/bin/" in ("/" + rel) or rel.endswith(".sh"):
        return 0o755
    return 0o644


def add_file(tf, src, arcname, content=None, mode=None):
    ti = tf.gettarinfo(str(src), arcname=arcname)
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.mode = mode if mode is not None else file_mode(arcname)
    ti.mtime = int(time.time())
    if content is not None:
        ti.size = len(content)
        import io
        f = io.BytesIO(content)
        tf.addfile(ti, f)
    else:
        with open(src, "rb") as f:
            tf.addfile(ti, f)


def add_rel(tf, src_root, rel, marker_override=None):
    """rel 为相对根目录路径; marker_override: (marker_rel, bytes)"""
    src = Path(src_root) / rel
    if not src.exists():
        return False
    if src.is_file():
        add_file(tf, src, rel)
        return True
    if not src.is_dir():
        return False
    # 添加目录条目(保证空目录存在)
    ti = tarfile.TarInfo(rel.rstrip("/"))
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = "root"
    ti.mtime = int(time.time())
    tf.addfile(ti)
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = sorted([d for d in dirnames if d != "__pycache__"])
        dirnames = [d for d in dirnames if d not in ("__pycache__",)]
        for fn in sorted(filenames):
            if fn.endswith(".pyc") or fn == "__pycache__":
                continue
            full = Path(dirpath) / fn
            rel_full = full.relative_to(Path(src_root)).as_posix()
            if marker_override and rel_full == marker_override[0]:
                add_file(tf, full, rel_full, content=marker_override[1], mode=0o644)
            else:
                add_file(tf, full, rel_full)
    return True


def build_core_tar(src_root, project_cfg, version, out_path):
    root_dir = Path(src_root) / "root"
    with tarfile.open(out_path, "w:gz", compresslevel=9) as tf:
        for rel in project_cfg["replace_dirs"]:
            if not add_rel(tf, root_dir, rel):
                raise RuntimeError(f"缺少源码目录: {root_dir}/{rel}")
        for rel in project_cfg["replace_files"]:
            if not add_rel(tf, root_dir, rel):
                raise RuntimeError(f"缺少源码文件: {root_dir}/{rel}")
    return out_path


def build_assets_tar(src_root, project_cfg, version, out_path):
    src_root = Path(src_root)
    has_any = False
    with tarfile.open(out_path, "w:gz", compresslevel=1) as tf:
        for rel in project_cfg["asset_dirs"]:
            if not (src_root / "root" / rel).is_dir():
                continue
            has_any = True
            marker = project_cfg["asset_marker"]
            if not add_rel(tf, src_root / "root", rel, marker_override=(marker, (version + "\n").encode())):
                raise RuntimeError(f"添加资源目录失败: {rel}")
        if not has_any:
            # 没有大文件资源目录: 不生成 assets 包
            tf.close()
            try:
                Path(out_path).unlink()
            except Exception:
                pass
            return None
    return out_path


def sign_manifest(manifest_path, sig_path, key_path):
    r = subprocess.run(
        ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-rawin",
         "-in", str(manifest_path), "-out", str(sig_path) + ".bin"],
        capture_output=True, text=True, timeout=60,
    )
    if r.returncode != 0:
        raise RuntimeError(f"签名失败: {r.stderr}")
    raw = Path(str(sig_path) + ".bin").read_bytes()
    Path(str(sig_path) + ".bin").unlink()
    if len(raw) != 64:
        raise RuntimeError("签名长度异常")
    Path(sig_path).write_text(raw.hex() + "\n", encoding="utf-8")


def read_token():
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if tok:
        return tok.strip()
    hosts = Path("/root/.config/gh/hosts.yml")
    if hosts.exists():
        import re
        m = re.search(r"oauth_token:\s*(\S+)", hosts.read_text(encoding="utf-8"))
        if m:
            return m.group(1).strip()
    raise RuntimeError("未找到 GitHub Token（设置 GITHUB_TOKEN 或 gh hosts.yml）")


def api(token, method, path, data=None, timeout=60):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        "https://api.github.com" + path, data=body, method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "xiaobu-release",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw) if raw else {}
        except Exception:
            return e.code, {"message": raw}


def upload_asset(token, slug, release_id, path, name=None, timeout=1800):
    path = Path(path)
    name = name or path.name
    size = path.stat().st_size
    conn = http.client.HTTPSConnection("uploads.github.com", timeout=timeout)
    q = urllib.parse.urlencode({"name": name})
    conn.putrequest("POST", f"/repos/{slug}/releases/{release_id}/assets?{q}")
    conn.putheader("Authorization", "Bearer " + token)
    conn.putheader("Accept", "application/vnd.github+json")
    conn.putheader("User-Agent", "xiaobu-release")
    conn.putheader("Content-Type", "application/octet-stream")
    conn.putheader("Content-Length", str(size))
    conn.endheaders()
    sent = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            conn.send(chunk)
            sent += len(chunk)
            if size > 50 * 1024 * 1024 and sent % (20 * 1024 * 1024) < 1024 * 1024:
                print(f"  上传 {name}: {sent // 1024 // 1024}/{size // 1024 // 1024} MB", flush=True)
    resp = conn.getresponse()
    body = resp.read().decode(errors="replace")
    conn.close()
    if resp.status not in (201, 200):
        raise RuntimeError(f"上传 {name} 失败: HTTP {resp.status} {body[:500]}")
    return json.loads(body)


def publish_release(slug, token, tag, title, body, files, log=print):
    st, rel = api(token, "GET", f"/repos/{slug}/releases/tags/{tag}")
    if st == 200:
        release = rel
        log(f"Release {tag} 已存在，更新说明并替换同名资源")
        api(token, "PATCH", f"/repos/{slug}/releases/{release['id']}", {"body": body, "name": title})
    elif st == 404:
        st, rel = api(token, "POST", f"/repos/{slug}/releases", {
            "tag_name": tag,
            "name": title,
            "body": body,
            "draft": False,
            "prerelease": False,
        })
        if st != 201:
            raise RuntimeError(f"创建 Release 失败: HTTP {st} {rel}")
        release = rel
    else:
        raise RuntimeError(f"查询 Release 失败: HTTP {st} {rel}")
    existing = {a["name"]: a["id"] for a in api(token, "GET", f"/repos/{slug}/releases/{release['id']}/assets?per_page=100")[1] or []}
    for f in files:
        f = Path(f)
        name = f.name
        if name in existing:
            api(token, "DELETE", f"/repos/{slug}/releases/assets/{existing[name]}")
        log(f"上传 {name} ({f.stat().st_size // 1024 // 1024} MB)...")
        upload_asset(token, slug, release["id"], f, name)
    return release


def apply_asset_labels(slug, token, release, log=print):
    """更新用文件在 Release 页面显示为（更新用勿下）xxx；安装包与安装说明保持清晰。"""
    rid = release["id"]
    st, assets = api(token, "GET", f"/repos/{slug}/releases/{rid}/assets?per_page=100")
    if st != 200 or not isinstance(assets, list):
        log(f"设置资源标签失败: HTTP {st}")
        return
    for a in assets:
        name = a.get("name") or ""
        if name.endswith(".run"):
            label = ""
        elif name.endswith("install.txt"):
            label = "安装说明.txt"
        else:
            label = "（更新用勿下）" + name
        if (a.get("label") or "") != label:
            st2, _ = api(token, "PATCH", f"/repos/{slug}/releases/assets/{a['id']}", {"label": label})
            log(f"设置资源显示名 {name} -> {label}: HTTP {st2}")


def cleanup_old_releases(slug, token, keep_tag, files, log=print):
    """只保留最新 Release: 上传完成后删除其它旧 Release(以及对应 tag), 避免用户误下载旧安装包。
    若当前 manifest 里引用了其它 Release 的资源 URL, 则保留该 Release 不删除。"""
    protected = {keep_tag}
    for f in files:
        if Path(f).name == "latest.json":
            try:
                m = json.loads(Path(f).read_text(encoding="utf-8"))
                s = json.dumps(m, ensure_ascii=False)
                for tag in re.findall(r"/releases/download/([^/]+)/", s):
                    protected.add(tag)
            except Exception:
                pass
    st, rels = api(token, "GET", f"/repos/{slug}/releases?per_page=100")
    if st != 200 or not isinstance(rels, list):
        log(f"清理旧 Release 失败: 读取列表 HTTP {st}")
        return
    for rel in rels:
        tag = rel.get("tag_name") or ""
        if not tag or tag in protected:
            continue
        st2, _ = api(token, "DELETE", f"/repos/{slug}/releases/{rel['id']}")
        log(f"删除旧 Release {tag}: HTTP {st2}")
        if st2 in (200, 204, 404):
            try:
                api(token, "DELETE", f"/repos/{slug}/git/refs/tags/{urllib.parse.quote(tag)}")
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="")
    ap.add_argument("--assets-version", default="", help="大文件资源版本(默认同 --version；内容不变时复用旧版本号可避免重复下载)")
    ap.add_argument("--iptv-src", default=str(ROOT / "iptv"))
    ap.add_argument("--net-src", default=str(ROOT / "net"))
    ap.add_argument("--key", default=os.environ.get("XIAOBU_SIGN_KEY", ""))
    ap.add_argument("--out", default=str(ROOT / "dist"))
    ap.add_argument("--repo", default=REPO_SLUG_DEFAULT)
    ap.add_argument("--changelog", default="")
    ap.add_argument("--changelog-file", default="")
    ap.add_argument("--release-body", default="")
    ap.add_argument("--release-body-file", default="")
    ap.add_argument("--install-txt", default="", help="安装说明 txt 路径(Release 中实际文件名 0-install.txt，页面显示 安装说明.txt)")
    ap.add_argument("--min-version", default="")
    ap.add_argument("--installer", action="append", default=[], help="单文件安装包路径(可多次指定，按原文件名上传)")
    ap.add_argument("--extra-file", action="append", default=[], help="额外上传文件，可多次指定")
    ap.add_argument("--reuse-manifest", default="", help="复用旧 manifest 中的 assets 信息(配合 --skip-assets)")
    ap.add_argument("--skip-assets", action="store_true", help="不重新构建 assets 大文件包")
    ap.add_argument("--publish", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    iptv_src = Path(args.iptv_src)
    net_src = Path(args.net_src)
    changelog = args.changelog
    if args.changelog_file:
        changelog = Path(args.changelog_file).read_text(encoding="utf-8")
    release_body = args.release_body
    if args.release_body_file:
        release_body = Path(args.release_body_file).read_text(encoding="utf-8")
    prev_manifest = {}
    if args.reuse_manifest:
        prev_manifest = json.loads(Path(args.reuse_manifest).read_text(encoding="utf-8"))
    versions = {}
    for pid, src in (("iptv", iptv_src), ("net", net_src)):
        vf = src / PROJECTS[pid]["version_rel"]
        if not vf.exists():
            raise RuntimeError(f"缺少版本文件: {vf}")
        versions[pid] = vf.read_text(encoding="utf-8").strip()
    if not args.version:
        args.version = versions["iptv"]
    if not args.version:
        raise RuntimeError("缺少 --version")
    for pid, v in versions.items():
        if v != args.version:
            raise RuntimeError(f"{pid} VERSION={v} 与 --version={args.version} 不一致")
    if not args.key:
        raise RuntimeError("必须指定 Ed25519 私钥 --key（可用 XIAOBU_SIGN_KEY 环境变量）")

    tag = "v" + args.version
    assets_version = args.assets_version or args.version
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    print(f"构建版本 {args.version} -> {out}")

    manifest = {
        "schema": 1,
        "release": tag,
        "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "changelog": changelog,
        "projects": {},
    }
    files = []
    base_url = f"https://github.com/{args.repo}/releases/download/{tag}"
    for pid, src in (("iptv", iptv_src), ("net", net_src)):
        cfg = PROJECTS[pid]
        p = {
            "version": args.version,
            "min_version": args.min_version,
            "full_required": False,
            "core": {},
        }
        for arch in ("aarch64", "x86_64"):
            name = f"{pid}-core-{args.version}-{ARCH_LABEL.get(arch, arch)}.tar.gz"
            fp = out / name
            print(f"构建 {name} ...")
            build_core_tar(src, cfg, args.version, fp)
            p["core"][arch] = {
                "url": f"{base_url}/{name}",
                "sha256": sha256_file(fp),
                "size": fp.stat().st_size,
            }
            files.append(fp)
        if args.skip_assets:
            old_assets = ((prev_manifest.get("projects") or {}).get(pid) or {}).get("assets")
            if isinstance(old_assets, dict) and old_assets.get("url"):
                p["assets"] = old_assets
                print(f"复用旧 assets 信息: {pid}")
        else:
            asset_name = f"{pid}-assets-{assets_version}.tar.gz"
            asset_fp = out / asset_name
            print(f"构建 {asset_name} ...")
            built = build_assets_tar(src, cfg, assets_version, asset_fp)
            if built:
                p["assets"] = {
                    "version": assets_version,
                    "url": f"{base_url}/{asset_name}",
                    "sha256": sha256_file(asset_fp),
                    "size": asset_fp.stat().st_size,
                }
                files.append(asset_fp)
            elif prev_manifest:
                old_assets = ((prev_manifest.get("projects") or {}).get(pid) or {}).get("assets")
                if isinstance(old_assets, dict) and old_assets.get("url"):
                    p["assets"] = old_assets
        manifest["projects"][pid] = p

    manifest_path = out / "latest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    sig_path = out / "latest.json.sig"
    sign_manifest(manifest_path, sig_path, args.key)
    files.extend([manifest_path, sig_path])

    for inst_arg in (args.installer or []):
        inst = Path(inst_arg)
        if not inst.exists():
            raise RuntimeError(f"单文件安装包不存在: {inst}")
        dst = out / inst.name
        if inst.resolve() != dst.resolve():
            import shutil
            shutil.copy2(inst, dst)
        files.append(dst)
    for ef in args.extra_file:
        fp = Path(ef)
        if not fp.exists():
            raise RuntimeError(f"额外文件不存在: {fp}")
        dst = out / fp.name
        if fp.resolve() != dst.resolve():
            import shutil
            shutil.copy2(fp, dst)
        files.append(dst)
    if args.install_txt:
        it = Path(args.install_txt)
        if not it.exists():
            raise RuntimeError(f"安装说明文件不存在: {it}")
        dst = out / "0-install.txt"
        import shutil
        if it.resolve() != dst.resolve():
            shutil.copy2(it, dst)
        files.append(dst)

    print("构建完成:")
    for f in files:
        print(f"  {f.name}  {f.stat().st_size} bytes  sha256={sha256_file(f)[:16]}...")
    if args.publish and not args.dry_run:
        token = read_token()
        body = release_body if release_body != "" else changelog
        rel = publish_release(args.repo, token, tag, f"小布 IPTV + NET {args.version}", body, files)
        apply_asset_labels(args.repo, token, rel)
        cleanup_old_releases(args.repo, token, tag, files)
        print("Release 发布完成")
    else:
        print("未发布（未指定 --publish 或 dry-run）")


if __name__ == "__main__":
    main()
