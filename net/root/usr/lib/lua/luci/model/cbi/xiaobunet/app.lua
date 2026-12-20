-- 小布的网络设置 - LuCI CBI 模型
-- 使用 CBI 标准布局(保留左侧菜单/顶部栏)
-- 隐藏默认的 Save & Apply / Save / Reset 按钮(改用自定义保存按钮)
local m = Map("xiaobunet", "小布的网络设置")

-- 隐藏 CBI 底部默认按钮(设置由自定义模板后端API处理)
m.flow = m.flow or {}
m.flow.hidesavebtn  = true
m.flow.hideapplybtn = true
m.flow.hideresetbtn = true

-- 渲染定制设置模板(启用+打开页+两个端口保存按钮)
m:append(Template("xiaobunet/settings"))

return m
