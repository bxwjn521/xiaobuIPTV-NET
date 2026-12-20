#!/bin/sh
# 小布的网络设置 - 独立卸载脚本
# 系统级卸载入口。彻底清除本项目所有数据/文件/配置/离线依赖目录。
# 与 /usr/bin/xiaobu-net/uninstall.sh 保持同一套清理逻辑(nginx 停止/配置删除/端口释放/精确杀进程)
echo "=== 小布的网络设置 - 开始卸载 ==="

# 1. 停止服务并禁用开机自启
if [ -f /etc/init.d/xiaobu-net ]; then
    /etc/init.d/xiaobu-net stop >/dev/null 2>&1
    /etc/init.d/xiaobu-net disable >/dev/null 2>&1
    echo "已停止并禁用服务"
fi

# 2. 兜底杀掉残留进程(仅本项目, 不误伤 iptv-server/其他项目)
#    注意: BusyBox 无 pkill, 用遍历 /proc 按命令行特征精确杀 nginx(BusyBox 兼容)
_nginx_kill() {
    # $1 = 配置文件名(xiaobu-http.conf / xiaobu-stream.conf)
    local conf="$1"
    for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
        if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "nginx.*$conf"; then
            kill "$pid" 2>/dev/null
        fi
    done
}
# 2.1 停对外 http 双栈 nginx(独立 pid)
if [ -f /run/xiaobu-http-nginx.pid ]; then
    nginx -s stop -c /etc/nginx/xiaobu-http.conf >/dev/null 2>&1
    rm -f /run/xiaobu-http-nginx.pid
fi
_nginx_kill "xiaobu-http.conf"
# 2.2 停端口转发 stream nginx(独立 pid /run/xiaobu-portfwd-nginx.pid)
if [ -f /run/xiaobu-portfwd-nginx.pid ]; then
    nginx -s stop -c /etc/nginx/xiaobu-stream.conf >/dev/null 2>&1
    rm -f /run/xiaobu-portfwd-nginx.pid
fi
_nginx_kill "xiaobu-stream.conf"
# 2.3 停反向代理 nginx(独立配置 /etc/nginx/xiaobu-rp.conf)
if [ -f /run/xiaobu-rp-nginx.pid ]; then
    kill "$(cat /run/xiaobu-rp-nginx.pid 2>/dev/null)" 2>/dev/null
    rm -f /run/xiaobu-rp-nginx.pid
fi
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "xiaobu-rp.conf"; then
        kill "$pid" 2>/dev/null
    fi
done
# 2.4 只杀本项目后端回环 uvicorn(精确按 cwd 属于 /usr/bin/xiaobu-net, 不误杀 iptv-server)
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "uvicorn.*--host 127.0.0.1"; then
        cwd=$(ls -l /proc/$pid/cwd 2>/dev/null | awk '{print $NF}')
        case "$cwd" in
            */xiaobu-net) kill "$pid" 2>/dev/null ;;
        esac
    fi
done
# 兜底: 确保 init.d 已卸载时也清掉项目2 的残留进程(按 xiaobu-net 命令行特征, BusyBox 兼容)
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "xiaobu-net"; then
        cwd=$(ls -l /proc/$pid/cwd 2>/dev/null | awk '{print $NF}')
        # 只杀属本项目目录或明确 xiaobu-net 的进程, 不误杀系统/其他
        case "$cwd" in */xiaobu-net*) kill "$pid" 2>/dev/null ;; esac
    fi
done

# 3. 删除 init 脚本与 nginx 配置(只删本项目独立文件, 不碰系统 nginx.conf 默认目录)
rm -f /etc/init.d/xiaobu-net
rm -f /etc/rc.d/S*xiaobu-net /etc/rc.d/K*xiaobu-net 2>/dev/null
rm -f /etc/nginx/xiaobu-http.conf
rm -f /etc/nginx/xiaobu-stream.conf
rm -rf /etc/nginx/xiaobu-net-stream 2>/dev/null
rm -f /etc/nginx/xiaobu-rp.conf 2>/dev/null
rm -rf /etc/nginx/xiaobu-net-rp 2>/dev/null
# nginx stream 模块为两个项目共用；仅在 IPTV 也卸载后才删除
if [ ! -d /usr/bin/iptv-server ] && [ ! -f /etc/init.d/iptv-server ]; then
    rm -f /usr/lib/nginx/modules/ngx_stream_module.so 2>/dev/null
fi
echo "已删除 init 脚本与 nginx 配置"

# 4. 删除 UCI 配置
uci -q delete xiaobunet >/dev/null 2>&1
uci -q commit xiaobunet >/dev/null 2>&1
rm -f /etc/config/xiaobunet
echo "已删除 UCI 配置"

# 5. 卸载 SMB 挂载(只卸本项目 /mnt/share/ 前缀的挂载点)
for mp in /mnt/share/*/; do
    [ -d "$mp" ] && umount -l "$mp" 2>/dev/null
done
# 清理 fstab 里本项目 /mnt/share/ 的 cifs 条目(保留系统其他条目)
if [ -f /etc/fstab ]; then
    sed -i '\|/mnt/share/|{/cifs/d}' /etc/fstab 2>/dev/null
fi

# 6. 移除本项目防火墙规则(前缀 xiaobu-port-, 只删本项目, 不影响其他)
uci show firewall 2>/dev/null | grep 'name=xiaobu-port-' | while read -r line; do
    idx=$(echo "$line" | grep -o 'firewall\.@rule\[[0-9]*\]' | head -1)
    [ -n "$idx" ] && uci delete "$idx" 2>/dev/null
done
uci commit firewall 2>/dev/null

# 7. 删除程序目录(含程序内卸载脚本)
rm -rf /usr/bin/xiaobu-net
echo "已删除程序目录 /usr/bin/xiaobu-net"

# 8. 删除离线依赖目录(105个opkg包等)
rm -rf /usr/lib/xiaobu-net
echo "已删除离线依赖目录 /usr/lib/xiaobu-net"

# 9. 删除 LuCI 文件
rm -rf /usr/lib/lua/luci/controller/xiaobunet.lua
rm -rf /usr/lib/lua/luci/model/cbi/xiaobunet
rm -rf /usr/lib/lua/luci/view/xiaobunet
echo "已删除 LuCI 文件"

# 10. 删除运行数据/日志/临时文件(端口随进程退出自然释放)
rm -f /var/log/xiaobu-net.log
rm -f /var/log/xiaobu-http-nginx.log
rm -f /var/run/xiaobu-net-*.pid /var/run/xiaobu-http-nginx.pid /var/run/xiaobu-portfwd-nginx.pid
rm -f /run/xiaobu-portfwd-nginx.pid /run/xiaobu-net-tasks.lock 2>/dev/null
rm -rf /tmp/xiaobu-net* 2>/dev/null
rm -f /tmp/log/xiaobu-net-uninstall.log /tmp/log/xiaobu-net.log 2>/dev/null
rm -f /tmp/run/xiaobu-net-tasks.lock /tmp/run/xiaobu-portfwd-nginx.pid 2>/dev/null
rm -rf /usr/share/xiaobu-net 2>/dev/null
# 删除本项目运行数据(/app/data/xiaobu-net: ddns/multiipv6/config 等)
rm -rf /app/data/xiaobu-net 2>/dev/null
# 删除本项目写入 OpenClash 的备份目录(.xiaobu_backup)
rm -rf /etc/openclash/custom/.xiaobu_backup 2>/dev/null
# 删除随包部署的 acme.sh 与已申请证书
rm -rf /root/.acme.sh 2>/dev/null
rm -rf /etc/ssl/xiaobu 2>/dev/null
# 删除 dropbear 补丁备份
rm -f /etc/init.d/dropbear.bak_xiaobu 2>/dev/null
# 删除临时脚本
rm -f /tmp/xiaobu-rp-restart.sh 2>/dev/null
echo "已删除日志与运行数据(端口已释放)"

# 11. 清理 LuCI 菜单缓存
rm -rf /tmp/luci-modulecache/* 2>/dev/null
rm -f /tmp/luci-indexcache* 2>/dev/null

# 12. 删除本卸载脚本自身
rm -f /usr/bin/xiaobu-net-uninstall.sh

echo "=== 卸载完成,所有数据已清除 ==="
exit 0
