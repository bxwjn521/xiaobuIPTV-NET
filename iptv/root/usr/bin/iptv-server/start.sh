#!/bin/bash
# ============================================================================
# iptv-server 启动脚本 - nginx + uvicorn
# ============================================================================
set -e

echo "=== iptv-server 启动 ==="
echo "时间: $(date)"

# 确保数据目录存在
mkdir -p /app/data/json /app/data/xml /app/data/m3u /app/data/logs /app/data/config

# 确保 nginx stream 配置目录存在（端口映射用，独立目录不与其他项目共享），如果nginx安装了才需要
if which nginx >/dev/null 2>&1; then
    mkdir -p /etc/nginx/iptv-server-stream
    # 生成初始 stream 配置（含空 server 块避免 nginx 报错）
    cat > /etc/nginx/iptv-server-stream/port_maps.conf << 'NGXEOF'
# 端口映射规则（由 WEB 界面管理）
server {
    listen 127.0.0.1:1;
    proxy_pass 127.0.0.1:1;
}
NGXEOF
fi

# 读取 UCI 配置的对外端口(默认 1232)
WEB_PORT=$(uci get iptvserver.config.port 2>/dev/null)
WEB_PORT=${WEB_PORT:-1232}

# 直接启动 uvicorn 监听 0.0.0.0:$WEB_PORT，不需要nginx反向代理
# (注意: 此方式为单端口直连; 若由 init.d 管理则为 nginx 双栈 12320 后端)
echo "[启动] 启动 uvicorn (端口 $WEB_PORT)..."
cd /usr/bin/iptv-server
uvicorn app.main:app --host 0.0.0.0 --port "$WEB_PORT" --log-level info --proxy-headers --forwarded-allow-ips '*'
