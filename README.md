# 小布 IPTV 管理系统 + 小布的网络设置

本仓库同时包含两个 iStoreOS / OpenWrt 项目：

| 目录 | 项目 | 功能 |
|---|---|---|
| `iptv/` | 小布 IPTV 管理系统（项目1） | EPG 管理、M3U、频道台标、IPTV 软件、UDPXY、IGMP 代理、端口转发、代理转发、IP 分流 |
| `net/` | 小布的网络设置（项目2） | DHCP、多 IPv6 地址、DDNS、端口转发、IPV4 公网穿透、WireGuard、反向代理、SSL 证书、共享目录、备份导入 |

支持架构：`x86_64`、`aarch64`

---

## 一、初次安装（单文件安装包）

单文件安装包**不放在源码文件树里**（每个约 600MB，超过 GitHub 单文件 100MB 限制），放在本仓库的 **Releases** 下载区，按你的设备系统选择：

| 设备系统 | 下载文件 |
|---|---|
| **X86 / X86_64 系统** | [1-xiaobu-IPTV-NET-X86_64-full-installer.run](https://github.com/bxwjn521/xiaobuIPTV-NET/releases/latest/download/1-xiaobu-IPTV-NET-X86_64-full-installer.run) |
| **ARM / ARM64（aarch64）系统** | [2-xiaobu-IPTV-NET-ARM64-full-installer.run](https://github.com/bxwjn521/xiaobuIPTV-NET/releases/latest/download/2-xiaobu-IPTV-NET-ARM64-full-installer.run) |

单文件安装包包含：

- 项目1 IPTV 管理系统完整程序
- 项目2 小布的网络设置完整程序
- 对应架构的安装包
- 大体积静态资源（项目1 `static/不要动`、项目2 `static/wg`）
- 离线 Python 依赖、JRE、apktool、opkg 离线包等
- **断网也可以完成安装**

### 安装步骤

1. 按设备系统下载 `1-xiaobu-IPTV-NET-X86_64-full-installer.run` 或 `2-xiaobu-IPTV-NET-ARM64-full-installer.run`，上传到路由器的 `/tmp/` 目录
2. 通过 SSH 登录路由器执行（按实际下载的文件名）：

```bash
cd /tmp
sh 1-xiaobu-IPTV-NET-X86_64-full-installer.run    # X86 设备
# 或
sh 2-xiaobu-IPTV-NET-ARM64-full-installer.run    # ARM 设备
```

也支持指定安装模式：

```bash
sh 1-xiaobu-IPTV-NET-X86_64-full-installer.run 1   # 全部安装（IPTV + NET）
sh 1-xiaobu-IPTV-NET-X86_64-full-installer.run 2   # 只安装 IPTV
sh 1-xiaobu-IPTV-NET-X86_64-full-installer.run 3   # 只安装 NET
```

安装完成后访问：

- 项目1 IPTV：`http://<路由器IP>:1232/`
- 项目2 NET：`http://<路由器IP>:1235/`

默认登录账号密码与项目1/2 一致（首次安装默认 `666 / 666`，建议登录后修改）。

---

## 二、在线升级

项目1、项目2 均支持在线升级：

- 页面右上角「退出登录」后面有 **「🔄 检查更新」** 按钮
- 点击按钮打开升级弹窗，检查更新、更新进度、结果都在弹窗中显示
- 支持手动点击「立即更新」
- 同时默认开启 **后台静默自动升级**：每 6 小时检查一次，发现新版本自动下载、校验签名/SHA256、备份、替换、重启并做健康检查，失败自动回滚
- 只更新当前已安装的项目：如果 IPTV 被卸载，NET 升级只更新 NET，不会重新安装 IPTV；反之亦然
- 升级不会修改数据目录（`/app/data`、`/etc/config`、证书、DDNS、防火墙规则等）
- 更新成功后自动清理旧文件备份和临时文件

### 更新包说明

- `*-core-<版本>-X86_64.tar.gz` / `*-core-<版本>-ARM64.tar.gz`：程序核心更新包（体积小，用于日常在线升级）
- `*-assets-<版本>.tar.gz`：大文件静态资源包（`static/不要动`、`static/wg`，仅版本变化时更新）
- `1-xiaobu-IPTV-NET-X86_64-full-installer.run`：X86 系统完整单文件安装包（全新安装 / 完整重装）
- `2-xiaobu-IPTV-NET-ARM64-full-installer.run`：ARM 系统完整单文件安装包（全新安装 / 完整重装）
- `latest.json` + `latest.json.sig`：版本清单与 Ed25519 签名，路由器更新前会校验签名和 SHA256

如果新版本需要更新底层依赖（更新清单中 `full_required=true`），不会静默强制升级，会提示下载完整单文件安装包。

---

## 三、仓库说明

```text
.
├── README.md
├── iptv/       # 项目1 源码（不含大体积静态资源、离线依赖和构建产物）
├── net/        # 项目2 源码（不含大体积静态资源、离线依赖和构建产物）
├── tools/      # 构建更新包、生成 latest.json、签名、发布 GitHub Release 的脚本
└── docs/       # 升级协议/维护说明
```

> 说明：源码仓库不包含 `iptv/root/usr/bin/iptv-server/static/不要动/`、`net/root/usr/bin/xiaobu-net/static/wg/`、`usr/lib/IPTV`、`usr/lib/xiaobu-net` 等大文件/二进制依赖；这些都在 Releases 的单文件安装包和完整 IPK 中提供。

---

## 四、发布新版本（维护说明）

1. 修改 `iptv/` 或 `net/` 源码
2. 同步更新两个项目中的 `VERSION`：当天首次发版使用 `YYYY.MM.DD`（如 `2026.12.21`），同一天再次发版在日期后依次追加 `.1`、`.2`……（如 `2026.12.21.1`、`2026.12.21.2`）；跨日必须使用当天日期，不沿用前一天日期
3. 推送源码到 GitHub
4. 在本地构建并发布 Release：

```bash
python3 tools/build_release.py \
  --version 2026.12.21 \
  --iptv-src /path/to/项目1/代码快照 \
  --net-src /path/to/项目2/代码快照 \
  --key /path/to/private_ed25519.pem \
  --out dist \
  --changelog "本次更新内容" \
  --installer /path/to/1-xiaobu-IPTV-NET-X86_64-full-installer.run \
  --installer /path/to/2-xiaobu-IPTV-NET-ARM64-full-installer.run \
  --publish
```

签名私钥只保存在本地构建环境，不提交到仓库；公钥已内置在项目1/2 的 `app/updater.py` 中。
