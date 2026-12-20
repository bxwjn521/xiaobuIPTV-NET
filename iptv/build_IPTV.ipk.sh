#!/bin/bash
# ============================================================
#  项目1: IPTV 管理系统 - 从权威目录重建 IPTV.ipk
#  用法:  在本目录执行  ./build_IPTV.ipk.sh
#         指定架构: TARGET_ARCH=aarch64 ./build_IPTV.ipk.sh
#  产物:  上级目录的 IPTV.ipk (与 install.sh 配套)
#  说明:  本目录是"以测试机为准"重建的干净权威源(root/ + control/)
#         以后改代码直接改本目录 root/usr/bin/iptv-server/, 再跑本脚本重打包
#
#  架构相关:
#    - arch/x86_64/ngx_stream_module.so   x86_64 的 nginx stream 模块
#    - arch/aarch64/ngx_stream_module.so  aarch64 的 nginx stream 模块
#    打包时会按 TARGET_ARCH 自动放入包内并校验所有 ELF 架构,
#    避免再次出现"aarch64 包里混进 x86_64 模块"导致 nginx 启动失败。
# ============================================================
set -e
BUILD_DIR=$(cd "$(dirname "$0")" && pwd)

TARGET_ARCH="${TARGET_ARCH:-x86_64}"
case "$TARGET_ARCH" in
    x86_64)  IPK_ARCH="x86_64" ;          ELF_MACHINE=62 ;;
    aarch64) IPK_ARCH="aarch64_generic" ; ELF_MACHINE=183 ;;
    *) echo "❌ 不支持的 TARGET_ARCH: $TARGET_ARCH (仅 x86_64 / aarch64)"; exit 1 ;;
esac

OUT_DIR="${OUT_DIR:-$BUILD_DIR/../输出}"
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/IPTV.ipk"

cd "$BUILD_DIR"

# 防呆: 打包前确认无备份文件混入
BAK=$(find root -name '*.bak*' | wc -l)
PYC=$(find root -name '__pycache__' -type d | wc -l)
if [ "$BAK" -gt 0 ] || [ "$PYC" -gt 0 ]; then
    echo "❌ 检测到打包源里有备份/缓存文件 (bak=$BAK, __pycache__=$PYC), 请先清理"
    exit 1
fi

# 架构模块必须存在
MODULE_SRC="$BUILD_DIR/arch/$TARGET_ARCH/ngx_stream_module.so"
if [ ! -f "$MODULE_SRC" ]; then
    echo "❌ 缺少 $TARGET_ARCH 的 nginx stream 模块: $MODULE_SRC"
    exit 1
fi

# 在临时目录组装，避免污染源码
STAGE=$(mktemp -d /tmp/build-iptv.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT
cp -a control root "$STAGE/"
mkdir -p "$STAGE/root/usr/lib/nginx/modules"
cp -f "$MODULE_SRC" "$STAGE/root/usr/lib/nginx/modules/ngx_stream_module.so"
chmod 755 "$STAGE/root/usr/lib/nginx/modules/ngx_stream_module.so"

# aarch64 需要外置 aapt2: apktool.jar 自带的 linux aapt2 是 x86_64, 在 ARM 上无法执行
if [ "$TARGET_ARCH" = "aarch64" ]; then
    AAPT2_SRC="$BUILD_DIR/arch/aarch64/aapt2"
    if [ ! -f "$AAPT2_SRC" ]; then
        echo "❌ 缺少 aarch64 版 aapt2: $AAPT2_SRC"
        exit 1
    fi
    mkdir -p "$STAGE/root/usr/lib/IPTV/apktool"
    cp -f "$AAPT2_SRC" "$STAGE/root/usr/lib/IPTV/apktool/aapt2-aarch64"
    chmod 755 "$STAGE/root/usr/lib/IPTV/apktool/aapt2-aarch64"
fi

# 按目标架构写 control
sed "s/^Architecture:.*/Architecture: $IPK_ARCH/" "$STAGE/control/control" > "$STAGE/control/control.new"
mv -f "$STAGE/control/control.new" "$STAGE/control/control"

# 修复: 确保所有 CGI 脚本可执行(避免安装后漏 x 权限导致 403 Forbidden)
find "$STAGE/root/www/cgi-bin" -name '*.cgi' -type f -exec chmod +x {} \; 2>/dev/null || true
find "$STAGE/root" -name '*.sh' -type f -exec chmod +x {} \; 2>/dev/null || true
# 目录权限统一 755: 源目录是 700, 直接打包会在安装时把系统 /etc、/usr/lib 等
# 目录权限改成 700, 造成 LuCI/nginx/其它服务读不到配置(权限事故)。
find "$STAGE/root" -type d -exec chmod 755 {} \; 2>/dev/null || true
chmod 755 "$STAGE/root/etc/init.d/"* 2>/dev/null || true

# 校验: 包内所有 ELF 必须是目标架构
python3 - "$STAGE" "$ELF_MACHINE" <<'PY'
import os, struct, sys
stage, exp = sys.argv[1], int(sys.argv[2])
bad = []
for root, dirs, files in os.walk(stage):
    for f in files:
        p = os.path.join(root, f)
        try:
            with open(p, 'rb') as fh:
                d = fh.read(20)
        except Exception:
            continue
        if d[:4] == b'\x7fELF':
            m = struct.unpack('<H', d[18:20])[0]
            if m != exp:
                bad.append((p, m))
if bad:
    for p, m in bad:
        print(f"❌ ELF 架构不符: machine={m} (期望 {exp})  {p}")
    sys.exit(1)
print(f"✅ ELF 架构校验通过 (machine={exp})")
PY

# 校验: 离线 opkg 包名架构必须匹配
if [ -d "$STAGE/root/usr/lib/IPTV/opkg" ]; then
    python3 - "$STAGE" "$TARGET_ARCH" <<'PY'
import glob, sys
stage, arch = sys.argv[1], sys.argv[2]
want = "_x86_64.ipk" if arch == "x86_64" else "_aarch64_generic.ipk"
bad = []
for p in glob.glob(f"{stage}/root/usr/lib/IPTV/opkg/*.ipk"):
    if not (p.endswith(want) or p.endswith("_all.ipk") or p.endswith("_noarch.ipk")):
        bad.append(p)
if bad:
    for p in bad:
        print(f"❌ 离线包架构不符: {p}")
    sys.exit(1)
print("✅ 离线 opkg 包架构校验通过")
PY
fi

# 校验: pip wheel 架构必须匹配(orjson/pydantic_core 是二进制包)
if [ -d "$STAGE/root/usr/lib/IPTV/pip" ]; then
    python3 - "$STAGE" "$TARGET_ARCH" <<'PY'
import glob, sys
stage, arch = sys.argv[1], sys.argv[2]
key = "x86_64" if arch == "x86_64" else "aarch64"
bad = []
for p in glob.glob(f"{stage}/root/usr/lib/IPTV/pip/*.whl"):
    if p.rsplit("/", 1)[-1].startswith(("orjson-", "pydantic_core-")):
        if key not in p.rsplit("/", 1)[-1]:
            bad.append(p)
if bad:
    for p in bad:
        print(f"❌ wheel 架构不符: {p}")
    sys.exit(1)
print("✅ pip wheel 架构校验通过")
PY
fi

cd "$STAGE/control" && tar -czf "$STAGE/control.tar.gz" ./*
cd "$STAGE/root" && tar -czf "$STAGE/data.tar.gz" ./*
cd "$STAGE" && echo "2.0" > debian-binary
rm -f "$OUT"
tar -zcf "$OUT" debian-binary control.tar.gz data.tar.gz

echo "✅ IPTV.ipk ($IPK_ARCH) 打包完成: $OUT ($(stat -c %s "$OUT") 字节)"
