-- 小布的网络设置 - LuCI 控制器
-- 入口: 网络分类下「小布的网络设置」(排首位)
-- 使用 cbi() 保留 LuCI 标准布局(左侧菜单/顶部栏)
module("luci.controller.xiaobunet", package.seeall)

function index()
    local e = entry({"admin", "network", "xiaobunet"},
          cbi("xiaobunet/app"), _("小布的网络设置"), 1)
    e.dependent = false
    -- 隐藏 CBI 默认按钮(Save & Apply / Save / Reset), 用自定义模板按钮
    e.hideapplybtn = true
    e.hidesavebtn = true
    e.hideresetbtn = true
    -- 配置API(读取/保存配置并重启服务)
    entry({"admin", "network", "xiaobunet", "xbapi", "config"},
          call("handle_xbapi")).leaf = true
    entry({"admin", "network", "xiaobunet", "xbapi", "save"},
          call("handle_xbapi")).leaf = true
    entry({"admin", "network", "xiaobunet", "xbapi", "uninstall"},
          call("handle_xbapi")).leaf = true
    -- 重启全部服务(网页/端口转发/反向代理 nginx + 后端), 供页面「重启服务」按钮调用
    entry({"admin", "network", "xiaobunet", "xbapi", "restart"},
          call("handle_xbapi")).leaf = true
    -- 账户管理(改用户名/改密码, 与项目1 同一套 auth.json)
    entry({"admin", "network", "xiaobunet", "xbapi", "pw"},
          call("handle_xbapi")).leaf = true
end

-- ============ 认证文件辅助(与项目1 同格式) ============
local AUTH_FILE = "/app/data/xiaobu-net/auth.json"

local function _sha256(text)
    local tmp = "/tmp/xb_pw_" .. tostring(os.time()) .. "_" .. tostring(math.random(100000, 999999))
    local f = io.open(tmp, "w")
    if not f then return nil end
    f:write(text)
    f:close()
    local h = luci.sys.exec("sha256sum '" .. tmp .. "' | cut -d' ' -f1")
    os.remove(tmp)
    return (h or ""):gsub("%s+", "")
end

local function _read_auth()
    local f = io.open(AUTH_FILE, "r")
    if not f then return nil end
    local s = f:read("*a")
    f:close()
    local ok, t = pcall(function() return require("luci.jsonc").parse(s) end)
    if ok and type(t) == "table" then return t end
    return nil
end

local function _write_auth(t)
    local f = io.open(AUTH_FILE, "w")
    if not f then return false end
    f:write(require("luci.jsonc").stringify(t), "\n")
    f:close()
    return true
end

function handle_xbapi()
    local http = require("luci.http")
    local uci = require("luci.model.uci").cursor()
    local json = require("luci.jsonc")

    local path = http.getenv("PATH_INFO") or ""
    local is_save = path:match("xbapi/save$") ~= nil
    local is_uninstall = path:match("xbapi/uninstall$") ~= nil
    local is_pw = path:match("xbapi/pw$") ~= nil
    local is_restart = path:match("xbapi/restart$") ~= nil

    if is_restart then
        -- 后台重启全部服务, 立即返回(restart 需要几秒, 避免前端等待超时)
        http.prepare_content("application/json")
        luci.sys.call("/etc/init.d/xiaobu-net restart >/dev/null 2>&1 &")
        http.write(json.stringify({success=true, message="服务已重启"}))
        return
    end

    if is_uninstall then
        -- 卸载: 清除本项目所有数据
        http.prepare_content("application/json")
        local ok_run, code = pcall(function()
            return luci.sys.call("sh /usr/bin/xiaobu-net/uninstall.sh >/var/log/xiaobu-net-uninstall.log 2>&1")
        end)
        http.write(json.stringify({success=true, message="卸载完成"}))
        return
    end

    -- 账户管理: 改用户名 / 改密码(写 auth.json, 与项目1 同格式)
    if is_pw then
        http.prepare_content("application/json")
        local body = http.content() or ""
        local okp, p = pcall(function() return json.parse(body) end)
        if not okp or not p then
            http.write(json.stringify({success=false, message="参数错误"}))
            return
        end
        local auth = _read_auth()
        if not auth then
            auth = {username="666", password_hash=_sha256("666")}
            _write_auth(auth)
        end
        local act = p.action or ""
        if act == "username" then
            local nu = tostring(p.new_username or ""):gsub('"', ''):gsub("%s+", "")
            if nu == "" then
                http.write(json.stringify({success=false, message="用户名不能为空"}))
                return
            end
            if #nu > 20 then
                http.write(json.stringify({success=false, message="用户名最多20个字符"}))
                return
            end
            auth.username = nu
            if _write_auth(auth) then
                http.write(json.stringify({success=true, message="用户名已修改"}))
            else
                http.write(json.stringify({success=false, message="保存失败"}))
            end
            return
        elseif act == "password" then
            local old = tostring(p.old_password or "")
            local new = tostring(p.new_password or "")
            local confirm = tostring(p.confirm_password or "")
            if old == "" then
                http.write(json.stringify({success=false, message="请输入旧密码"}))
                return
            end
            if #new < 3 then
                http.write(json.stringify({success=false, message="新密码至少3位"}))
                return
            end
            if new ~= confirm then
                http.write(json.stringify({success=false, message="两次输入的新密码不一致"}))
                return
            end
            if _sha256(old) ~= auth.password_hash then
                http.write(json.stringify({success=false, message="旧密码错误"}))
                return
            end
            auth.password_hash = _sha256(new)
            auth.token_version = (tonumber(auth.token_version) or 0) + 1
            if _write_auth(auth) then
                http.write(json.stringify({success=true, message="密码已修改"}))
            else
                http.write(json.stringify({success=false, message="保存失败"}))
            end
            return
        end
        http.write(json.stringify({success=false, message="非法操作"}))
        return
    end

    if not is_save then
        -- 读取配置
        local enabled = uci:get("xiaobunet", "config", "enabled")
        local port = uci:get("xiaobunet", "config", "port")
        local dlport = uci:get("xiaobunet", "config", "download_port")
        http.prepare_content("application/json")
        http.write(json.stringify({
            success = true,
            data = {
                enabled = enabled,
                port = port or "1235",
                download_port = dlport or "8090"
            }
        }))
        return
    end

    -- 保存配置
    http.prepare_content("application/json")
    local body = http.content() or ""
    local ok, parsed = pcall(function() return json.parse(body) end)
    if not ok or not parsed or not parsed.key then
        http.write(json.stringify({success=false, message="参数错误"}))
        return
    end
    local key = parsed.key
    local value = tostring(parsed.value or "")
    if key ~= "port" and key ~= "download_port" and key ~= "enabled" and key ~= "ipv6_listen" then
        http.write(json.stringify({success=false, message="不允许的配置项"}))
        return
    end
    if key == "port" or key == "download_port" then
        local pnum = tonumber(value)
        if not pnum or pnum < 1 or pnum > 65535 then
            http.write(json.stringify({success=false, message="端口不合法(1-65535)"}))
            return
        end
    end
    -- IPv6 监听: 保存前检查目标地址是否被项目1/项目2/首页占用(按当前解析出的完整 IPv6 比较)
    if key == "ipv6_listen" then
        if value ~= "none" and value ~= "wan"
           and not value:match("^item:[0-9a-fA-F_%-]+$")
           and not value:match("^[0-9a-fA-F:]+$") then
            http.write(json.stringify({success=false, message="IPv6 监听值非法"}))
            return
        end
        local out = luci.sys.exec("python3 /usr/bin/xiaobu-net/app/ipv6_addr.py check '" .. value .. "' 2>/dev/null")
        local okc, c = pcall(function() return json.parse(out) end)
        if okc and c and c.addr and c.addr ~= "" then
            if c.iptv and c.iptv == c.addr then
                http.write(json.stringify({success=false, message="此条地址已经被占用，不可保存"}))
                return
            end
            if c.ui and c.ui == c.addr then
                http.write(json.stringify({success=false, message="该地址被 LuCI 首页占用，不可保存"}))
                return
            end
        end
    end
    uci:set("xiaobunet", "config", key, value)
    uci:commit("xiaobunet")
    -- 后台重启生效(立即返回, 与项目1一致, 避免保存按钮等待 5-10 秒)
    pcall(function()
        luci.sys.call("/etc/init.d/xiaobu-net restart >/dev/null 2>&1 &")
    end)
    http.write(json.stringify({success=true, message="已保存并重启服务", key=key, value=value}))
end
