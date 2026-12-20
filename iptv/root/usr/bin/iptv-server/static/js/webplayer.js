/**
 * webplayer.js - 仪表盘「电脑播放」卡片初始化
 * 独立文件，不改 app.js 主逻辑。
 * 功能：点击卡片弹窗选择 单文件版(.exe) 或 绿色版(.zip)，再下载 Windows 版播放器。
 * 文件：static/不要动/IPTV播放器.exe(单文件版) / IPTV播放器.zip(绿色版)
 *       (均已打进 Docker 镜像/IPK, 普通操作删不到)
 */

// ---------- 电脑播放 (弹窗选择版本下载) ----------
// 仪表盘「电脑播放」卡片点击 → 弹 modal → 选择 单文件版 / 绿色版
function downloadExe() {
  // 复用仪表盘现有的 modal 框架(app.js 已定义 $ / closeModal / modal 元素)
  var modal = document.getElementById('modal');
  var box = document.getElementById('modalBody');
  if (!modal || !box) {
    // 兜底: modal 结构缺失时直接下载单文件版
    startDownloadPlayer('exe');
    return;
  }
  document.getElementById('modalTitle').textContent = '⬇️ 下载 Windows 播放器';
  box.innerHTML =
    '<p style="font-size:13px;color:#666;margin-bottom:14px">选择播放器版本：</p>' +
    '<div style="display:flex;flex-direction:column;gap:10px">' +
      '<button class="btn btn-primary" style="padding:14px;font-size:14px;text-align:left;display:flex;align-items:center;gap:10px" onclick="startDownloadPlayer(\'exe\')">' +
        '<span style="font-size:22px">📦</span>' +
        '<span style="flex:1"><b>单文件版</b><br><span style="font-size:12px;opacity:.8">一个 .exe 文件，免安装直接运行</span></span>' +
      '</button>' +
      '<button class="btn" style="padding:14px;font-size:14px;text-align:left;display:flex;align-items:center;gap:10px" onclick="startDownloadPlayer(\'zip\')">' +
        '<span style="font-size:22px">🗜️</span>' +
        '<span style="flex:1"><b>绿色版</b><br><span style="font-size:12px;opacity:.8">.zip 压缩包，解压即用，含绿色运行环境</span></span>' +
      '</button>' +
    '</div>';
  document.getElementById('modalActions').innerHTML =
    '<button class="btn" onclick="closeModal()">取消</button>';
  modal.classList.add('active');
}

// 开始下载指定版本: type = 'exe' | 'zip'
function startDownloadPlayer(type) {
  if (typeof closeModal === 'function') closeModal();
  var file = type === 'zip' ? 'IPTV播放器.zip' : 'IPTV播放器.exe';
  var a = document.createElement('a');
  // 指向镜像内 static/不要动/ 下的播放器文件(中文文件名, 浏览器自动处理 URL 编码)
  a.href = '/static/不要动/' + encodeURIComponent(file);
  a.download = file;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  if (typeof showToast === 'function') showToast('开始下载 ' + file);
}
