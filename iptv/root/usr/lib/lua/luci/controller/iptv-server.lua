module('luci.controller.iptv-server', package.seeall)

local AUTH_FILE = "/app/data/config/auth.json"

local function jsonc()
    return require("luci.jsonc")
end

local function redirect_msg(msg)
    local base = luci.dispatcher.build_url("admin", "services", "iptvserver")
    luci.http.redirect(base .. "?accmsg=" .. (msg or "err_bad"))
end

local function sha256(text)
    local tmp = "/tmp/iptv_pw_" .. tostring(os.time()) .. "_" .. tostring(math.random(100000, 999999))
    local f = io.open(tmp, "w")
    if not f then return nil end
    f:write(text)
    f:close()
    local h = luci.sys.exec("sha256sum '" .. tmp .. "' | cut -d' ' -f1")
    os.remove(tmp)
    return (h or ""):gsub("%s+", "")
end

local function read_auth()
    local f = io.open(AUTH_FILE, "r")
    if not f then return nil end
    local s = f:read("*a")
    f:close()
    local ok, t = pcall(jsonc().parse, s)
    if ok and type(t) == "table" and t.username and t.password_hash then
        return t
    end
    return nil
end

local function write_auth(t)
    local f = io.open(AUTH_FILE, "w")
    if not f then return false end
    f:write(jsonc().stringify(t), "\n")
    f:close()
    return true
end

function index()
    entry({'admin', 'services', 'iptvserver'}, cbi('iptv-server'), _('IPTV管理系统'), 1).dependent = false
    entry({'admin', 'services', 'iptvserver', 'enabled'}, call('action_enabled')).leaf = true
    entry({'admin', 'services', 'iptvserver', 'port'}, call('action_port')).leaf = true
    entry({'admin', 'services', 'iptvserver', 'ipv6'}, call('action_ipv6')).leaf = true
    entry({'admin', 'services', 'iptvserver', 'pw'}, call('action_pw')).leaf = true
    entry({'admin', 'services', 'iptvserver', 'uninstall'}, call('action_uninstall')).leaf = true
    entry({'admin', 'services', 'iptvserver', 'restart'}, call('action_restart')).leaf = true
end

function action_enabled()
    local v = (luci.http.formvalue("v") or "1"):gsub("%s+", "")
    local on = (v ~= "0")
    luci.sys.call("uci set iptvserver.config.enabled=" .. (on and "1" or "0"))
    luci.sys.call("uci commit iptvserver")
    if on then
        luci.sys.call("/etc/init.d/iptv-server start >/dev/null 2>&1 &")
    else
        luci.sys.call("/etc/init.d/iptv-server stop >/dev/null 2>&1 &")
    end
    luci.http.prepare_content("application/json")
    luci.http.write('{"success":true,"enabled":' .. (on and "true" or "false") .. '}')
end

function action_port()
    local p = (luci.http.formvalue("port") or ""):gsub("%s+", "")
    local n = tonumber(p)
    if not n or n < 1 or n > 65535 then
        redirect_msg("err_port")
        return
    end
    luci.sys.call("uci set iptvserver.config.port=" .. tostring(n))
    luci.sys.call("uci commit iptvserver")
    luci.sys.call("/etc/init.d/iptv-server restart >/dev/null 2>&1 &")
    redirect_msg("ok_port")
end

function action_ipv6()
    local raw = (luci.http.formvalue("ipv6") or "all"):gsub("%s+", "")
    local ok = false
    if raw == "all" or raw == "none" or raw == "wan" then
        ok = true
    elseif raw:match("^item:[0-9a-fA-F_%-]+$") then
        ok = true
    elseif raw:match("^[0-9a-fA-F:]+$") then
        local low = raw:lower()
        if not (low:find("^fe80") or low:find("^fd") or low:find("^fc") or low:find("^::") or low == "::1") then
            ok = true
        end
    end
    if not ok then
        redirect_msg("err_ipv6")
        return
    end
    -- 保存前检查目标地址是否被项目2/首页占用(按当前解析出的完整 IPv6 比较)
    local out = luci.sys.exec("python3 /usr/bin/iptv-server/app/ipv6_resolve.py check '" .. raw .. "' 2>/dev/null")
    local okc, c = pcall(function() return require("luci.jsonc").parse(out) end)
    if okc and c and c.addr and c.addr ~= "" then
        if c.xb and c.xb == c.addr then
            redirect_msg("err_occupied")
            return
        end
        if c.ui and c.ui == c.addr then
            redirect_msg("err_luci")
            return
        end
    end
    luci.sys.call("uci set iptvserver.config.ipv6_listen='" .. raw .. "'")
    luci.sys.call("uci commit iptvserver")
    luci.sys.call("/etc/init.d/iptv-server restart >/dev/null 2>&1 &")
    redirect_msg("ok_ipv6")
end

function action_pw()
    local act = luci.http.formvalue("action") or ""
    local auth = read_auth()
    if not auth then
        redirect_msg("err_nofile")
        return
    end

    if act == "username" then
        local nu = (luci.http.formvalue("new_username") or ""):gsub('"', ''):gsub("%s+", "")
        if nu == "" then redirect_msg("err_user_empty"); return end
        if #nu > 20 then redirect_msg("err_user_long"); return end
        auth.username = nu
        if write_auth(auth) then redirect_msg("ok_user") else redirect_msg("err_save") end
        return
    end

    if act == "password" then
        local old = luci.http.formvalue("old_password") or ""
        local new = luci.http.formvalue("new_password") or ""
        local confirm = luci.http.formvalue("confirm_password") or ""
        if old == "" then redirect_msg("err_old_empty"); return end
        if #new < 3 then redirect_msg("err_short"); return end
        if new ~= confirm then redirect_msg("err_mismatch"); return end
        if sha256(old) ~= auth.password_hash then redirect_msg("err_old"); return end
        auth.password_hash = sha256(new)
        auth.token_version = (tonumber(auth.token_version) or 0) + 1
        if write_auth(auth) then redirect_msg("ok_pw") else redirect_msg("err_save") end
        return
    end

    redirect_msg("err_bad")
end

function action_restart()
    -- 后台重启全部服务(对外 nginx + 后端 uvicorn + 端口转发 nginx), 立即返回避免页面等待
    luci.sys.call("/etc/init.d/iptv-server restart >/dev/null 2>&1 &")
    luci.http.prepare_content("application/json")
    luci.http.write('{"success":true,"message":"IPTV 服务已重启"}')
end

function action_uninstall()
    luci.http.prepare_content("text/html; charset=utf-8")
    luci.http.write([[
<!DOCTYPE html>
<html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="3;url=/cgi-bin/luci/admin/services">
<title>IPTV 卸载</title>
<style>body{font-family:sans-serif;background:#f5f5f5;padding:40px;text-align:center}
.box{background:#fff;max-width:520px;margin:0 auto;padding:30px;border-radius:10px}
h2{color:#c62828;margin-top:0} a{color:#1565c0}</style>
</head><body><div class="box">
<h2>🗑️ 正在卸载 IPTV 管理系统...</h2>
<p>卸载完成后将自动返回 LuCI 服务页面。</p>
<p><a href="/cgi-bin/luci/admin/services">返回 LuCI</a></p>
</div></body></html>
]])
    luci.sys.call("/usr/bin/iptv-server-uninstall.sh >/tmp/iptv-uninstall.log 2>&1 &")
end
