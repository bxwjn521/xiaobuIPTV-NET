#!/bin/sh
# iptv-server 一键卸载脚本(由 LuCI 页面右上角"卸载"按钮调用)
# 彻底删除本项目安装的全部内容: 程序/LuCI/依赖/JRE/apktool/nginx/数据
# 2026-08-08

LOG=/tmp/iptv-uninstall.log
echo "==== iptv-server 卸载开始 $(date) ====" > "$LOG"

# ==================================================================
# 1. 停止本项目服务与进程
# ==================================================================
if [ -f /etc/init.d/iptv-server ]; then
	/etc/init.d/iptv-server stop >>"$LOG" 2>&1
fi
# 停掉本项目的独立 nginx(端口映射)
if [ -f /run/iptv-server-nginx.pid ]; then
	pid=$(cat /run/iptv-server-nginx.pid 2>/dev/null)
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	rm -f /run/iptv-server-nginx.pid
fi
# 停掉本项目的 igmpproxy / udpxy 进程(释放端口)
# 注意: BusyBox 无 pkill, 用遍历 /proc 按命令行特征精确杀
for pid in $(ls /proc 2>/dev/null | grep -E '^[0-9]+$'); do
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "igmpproxy"; then kill "$pid" 2>/dev/null; fi
    if tr "\0" " " < /proc/$pid/cmdline 2>/dev/null | grep -q "udpxy"; then kill "$pid" 2>/dev/null; fi
done

# ==================================================================
# 2. 处理接管依赖(udpxy / igmpproxy)归属：本项目装的移除；系统原有的恢复；未知只 enable
# ==================================================================
DEP_MARK_FILE=/etc/iptv-server/managed-deps.json
for _dep in udpxy igmpproxy; do
    _dep_origin=$(sed -n "s/.*\"$_dep\"[[:space:]]*:[[:space:]]*\"\([a-z_]*\)\".*/\1/p" "$DEP_MARK_FILE" 2>/dev/null | head -1)
    echo "[2] $_dep 归属: ${_dep_origin:-unknown}" >>"$LOG"
    if [ "$_dep_origin" = "project_installed" ]; then
        opkg remove --force-depends "$_dep" >>"$LOG" 2>&1
        if [ "$_dep" = "igmpproxy" ]; then
            rm -f /etc/config/igmpproxy /etc/igmpproxy.conf /var/etc/igmpproxy.conf
        fi
    elif [ -f /etc/init.d/$_dep ]; then
        if [ "$_dep" = "igmpproxy" ] && [ -f /etc/iptv-server/igmpproxy.config.orig ]; then
            cp -f /etc/iptv-server/igmpproxy.config.orig /etc/config/igmpproxy
        fi
        /etc/init.d/$_dep enable >>"$LOG" 2>&1
        [ "$_dep_origin" = "pre_installed" ] && /etc/init.d/$_dep start >>"$LOG" 2>&1
    fi
done

# ==================================================================
# 3. 删除程序本体 / LuCI / cgi / 服务 / UCI 配置
# ==================================================================
rm -rf /usr/bin/iptv-server
rm -f /usr/lib/lua/luci/controller/iptv-server.lua
rm -f /usr/lib/lua/luci/model/cbi/iptv-server.lua
rm -f /usr/lib/lua/luci/menu.d/iptv-server.json
rm -f /usr/lib/lua/luci/menu.d/10_iptv-server.lua
rm -f /www/cgi-bin/iptv_pw.cgi
rm -f /www/cgi-bin/iptv_port.cgi
rm -f /www/cgi-bin/iptv_ipv6.cgi
rm -f /etc/init.d/iptv-server
rm -f /etc/config/iptvserver
# 删除开机自启软链(init.d 删除后会变成死链接)
rm -f /etc/rc.d/K10iptv-server /etc/rc.d/S90iptv-server 2>/dev/null

# ==================================================================
# 4. 删除 JRE 与 Java 软链(仅删我们建的)
# ==================================================================
# 仅当本项目安装过 JRE(有标记)才删除，避免误删系统同名目录
if [ -f /etc/iptv-server/jre-managed ]; then
	rm -rf /usr/lib/jvm/jre-lite
	rm -f /usr/lib/jvm/iptv-jre
fi
if [ -L /usr/local/bin/java ] && [ "$(readlink /usr/local/bin/java)" = "/usr/lib/jvm/iptv-jre/bin/java" ]; then
	rm -f /usr/local/bin/java
fi

# ==================================================================
# 5. 删除 apktool
# ==================================================================
rm -f /usr/bin/apktool.jar
rm -f /usr/bin/apktool

# ==================================================================
# 6. 删除独立 nginx 配置（只删本项目自己的目录，不动公共 stream.d）
# ==================================================================
rm -f /etc/nginx/iptv-stream.conf
rm -rf /etc/nginx/iptv-server-stream
rm -f /run/iptv-server-nginx.pid
rm -f /var/log/iptv-server-nginx.log

# 删除随包安装的 nginx stream 模块
# 注意: 项目2(小布)也依赖该模块；若其仍在安装则保留，避免卸载本项目把小布搞坏
if [ ! -d /usr/bin/xiaobu-net ] && [ ! -f /etc/init.d/xiaobu-net ]; then
    rm -f /usr/lib/nginx/modules/ngx_stream_module.so 2>/dev/null
fi

# ==================================================================
# 7. 删除离线依赖目录 / 运行数据 / 日志
#    只删本项目自己的数据(json/xml/m3u/logs/config/icons/share + APK打包目录 .ku9_data),
#    绝不 rm -rf /app/data 整个目录(以免误删其他项目如 xiaobu-net 的 /app/data/xiaobu-net)。
# ==================================================================
rm -rf /usr/lib/IPTV
# 仅删除本项目在 /app/data 下用到的子目录; 不碰 /app/data 本身及其他项目的子目录
for d in json xml m3u logs config icons share; do
    [ -d "/app/data/$d" ] && rm -rf "/app/data/$d" 2>/dev/null
done
# APK 打包专属数据目录(本项目独有, 独立于 /app/data)
rm -rf /app/.ku9_data 2>/dev/null
rm -f /var/log/iptv-server.log
rm -rf /var/lib/iptv-server

echo "[7] 数据已删除(仅本项目, 未动 /app/data 下其他项目)" >>"$LOG"

# ==================================================================
# 7.5 清理本项目防火墙规则(只删带标签/旧名, 先收集名字再逐个重查索引)
# ==================================================================
_names=$(uci show firewall 2>/dev/null | sed -n "s/^firewall\.@rule\[[0-9]*\]\.name='\(.*\)'\$/\1/p" | grep -E '^(iptvserver-owned-|iptv-server$|iptv-server-fwd$)')
for _name in $_names; do
    _idx=$(uci show firewall 2>/dev/null | sed -n "s/^firewall\.@rule\[\([0-9]*\)\]\.name='${_name}'\$/\1/p" | head -1)
    [ -n "$_idx" ] && uci delete "firewall.@rule[$_idx]" 2>/dev/null
done
uci commit firewall 2>/dev/null
/etc/init.d/firewall reload >/dev/null 2>&1
rm -rf /etc/iptv-server 2>/dev/null

# ==================================================================
# 8. 删除本卸载脚本自身(最后删)
# ==================================================================
rm -f /usr/bin/iptv-server-uninstall.sh
# cgi 也删
rm -f /www/cgi-bin/iptv_uninstall.cgi

echo "==== 卸载完成 $(date) ====" >> "$LOG"
rm -f "$LOG" 2>/dev/null
exit 0
