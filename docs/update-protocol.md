# 在线升级协议说明

## 固定地址

- 清单：`https://github.com/bxwjn521/xiaobuIPTV-NET/releases/latest/download/latest.json`
- 签名：`https://github.com/bxwjn521/xiaobuIPTV-NET/releases/latest/download/latest.json.sig`

## 校验顺序

1. 下载 `latest.json` 与 `latest.json.sig`
2. 使用内置 Ed25519 公钥验证签名，验签失败直接放弃
3. 按当前安装项目读取 `projects.<iptv|net>`
4. 对比本地 `VERSION`
5. 按 `uname -m` 选择 `core.aarch64` 或 `core.x86_64`
6. 下载更新包，校验文件大小与 SHA256
7. 安全解压（路径白名单，仅允许项目受管路径）
8. 独立 runner 进程：停服务 -> 备份旧文件 -> 原子替换 -> 启动服务 -> 健康检查
9. 成功：删除旧文件备份和临时文件；失败：自动回滚旧版本

## 已安装判断

- 更新器只由项目自身进程启动；如果项目已卸载，其页面与更新接口都不存在
- runner 执行前还会检查 `APP_DIR` 与 `/etc/init.d/<service>` 是否存在，不存在直接拒绝，绝不重装已卸载项目

## 版本目录

`VERSION` 文件采用日期格式，两个项目同步发版但独立更新：

- 当天首次发版：`YYYY.MM.DD`（如 `2026.12.21`）
- 同一天再次发版：在日期后依次追加 `.1`、`.2`……（如 `2026.12.21.1`、`2026.12.21.2`）
- 跨日必须使用当天日期，不沿用前一天日期
