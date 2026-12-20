#!/bin/sh
# 小布的网络设置 - 卸载脚本
# 彻底清除本项目所有数据/文件/配置, 不留一丝痕迹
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
# 2.1 停对外 http nginx(独立 pid)
HTTP_NGINX_PID=/run/xiaobu-http-nginx.pid
if [ -f "$HTTP_NGINX_PID" ]; then
    nginx -s stop -c /etc/nginx/xiaobu-http.conf >/dev/null 2>&1
    rm -f "$HTTP_NGINX_PID"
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

# 2.4 只杀本项目后端回环 uvicorn(绑 127.0.0.1 且属 xiaobu-net 目录, 不误伤 iptv-server)
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "uvicorn.*127.0.0.1.*xiaobu-net/app/main"; then
        kill "$pid" 2>/dev/null
    fi
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "uvicorn.*-m uvicorn app.main:app.*--host 127.0.0.1"; then
        # 兜底: 明确是回环 app.main:app 且目录是 xiaobu-net 则杀
        cwd=$(ls -l /proc/$pid/cwd 2>/dev/null | awk '{print $NF}')
        case "$cwd" in
            *xiaobu-net*) kill "$pid" 2>/dev/null ;;
        esac
    fi
done

# 3. 删除 init 脚本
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

# 5. 删除程序目录(含卸载脚本自身)
rm -rf /usr/bin/xiaobu-net
echo "已删除程序目录 /usr/bin/xiaobu-net"

# 5.1 删除离线依赖目录(105个opkg包等)
rm -rf /usr/lib/xiaobu-net
echo "已删除离线依赖目录 /usr/lib/xiaobu-net"

# 6. 删除 LuCI 文件
rm -rf /usr/lib/lua/luci/controller/xiaobunet.lua
rm -rf /usr/lib/lua/luci/model/cbi/xiaobunet
rm -rf /usr/lib/lua/luci/view/xiaobunet
echo "已删除 LuCI 文件"

# 7. 删除运行数据/日志/临时文件(含后端回环端口由进程退出自然释放)
rm -f /var/log/xiaobu-net.log
rm -f /var/log/xiaobu-http-nginx.log
rm -f /var/run/xiaobu-net-*.pid /var/run/xiaobu-http-nginx.pid /var/run/xiaobu-portfwd-nginx.pid
rm -f /run/xiaobu-portfwd-nginx.pid /run/xiaobu-net-tasks.lock 2>/dev/null
rm -rf /tmp/xiaobu-net* 2>/dev/null
rm -f /tmp/log/xiaobu-net-uninstall.log /tmp/log/xiaobu-net.log 2>/dev/null
rm -f /tmp/run/xiaobu-net-tasks.lock /tmp/run/xiaobu-portfwd-nginx.pid 2>/dev/null
# 删除本项目安装的数据文件(/usr/share/xiaobu-net 含 firewall.nat6)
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
echo "已删除日志与运行数据(端口随进程退出已释放)"

# 8. 清理 LuCI 菜单缓存
rm -rf /tmp/luci-modulecache/* 2>/dev/null
rm -f /tmp/luci-indexcache* 2>/dev/null

echo "=== 卸载完成,所有数据已清除 ==="
exit 0
