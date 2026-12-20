-- IPTV 管理系统 - LuCI CBI 模型
-- 页面布局已迁移到 view/iptv-server/settings.htm(左右卡片, 与项目2 一致)
-- 端口/IPv6/账户管理/卸载 仍走 controller 的 action_* 接口
local m = Map("iptvserver", "IPTV管理系统")

-- 隐藏 CBI 默认按钮(自定义模板按钮)
m.flow = m.flow or {}
m.flow.hidesavebtn  = true
m.flow.hideapplybtn = true
m.flow.hideresetbtn = true

m:append(Template("iptv-server/settings"))

return m
