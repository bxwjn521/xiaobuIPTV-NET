/* 小布的网络设置 - STUN打洞前端(独立文件, 不影响其他功能) */
'use strict';

var stunState = { cf: null, overview: null, tunnels: [], ipv6_forwards: [] };
var stunCfEditing = false;
var stunEditId = null;
var stunFwdEditId = null;
var stunIpv6PortManual = false;
var stunPollTimer = null;
var stunBusy = false;
var stunCfrBusy = false;
var stunSort = { key: '', dir: 'asc' };
var STUN_SORT_KEYS = ['remark', 'domain', 'target', 'protocol', 'port', 'status'];
function stunCmpText(a, b, dir) {
  a = String(a || ''); b = String(b || '');
  if (typeof cmpGroupKey === 'function') return cmpGroupKey(a, b, dir);
  var la = a.toLowerCase(), lb = b.toLowerCase();
  if (la === lb) return a.length - b.length;
  return (la < lb ? -1 : 1) * (dir === 'desc' ? -1 : 1);
}
function stunCmpNum(a, b, dir) {
  var d = Number(a || 0) - Number(b || 0);
  if (d === 0) return 0;
  return d * (dir === 'desc' ? -1 : 1);
}
function stunParseIpv4(host) {
  var parts = String(host || '').trim().split('.');
  if (parts.length !== 4) return null;
  var out = [];
  for (var i = 0; i < 4; i++) {
    if (!/^\d+$/.test(parts[i])) return null;
    var n = parseInt(parts[i], 10);
    if (n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}
function stunCmpHostPort(ha, pa, hb, pb, dir) {
  ha = String(ha || ''); hb = String(hb || '');
  var ia = stunParseIpv4(ha), ib = stunParseIpv4(hb), c = 0;
  if (ia && ib) {
    for (var i = 0; i < 4; i++) {
      if (ia[i] !== ib[i]) { c = (ia[i] - ib[i]) * (dir === 'desc' ? -1 : 1); break; }
    }
  } else {
    c = stunCmpText(ha, hb, dir);
  }
  if (c !== 0) return c;
  return stunCmpNum(pa, pb, dir);
}
function stunStatusRank(t) {
  var healthBad = (t.status === '运行中' && t.health_ok === false);
  var s = healthBad ? '异常' : String(t.status || '');
  if (s === '运行中') return 0;
  if (s.indexOf('异常') >= 0 || s.indexOf('未同步') >= 0) return 3;
  if (s === '已停止' || s === '已停用' || s === '已禁用') return 2;
  return 1;
}
function stunUpdateSortArrows() {
  var map = {
    remark: 'stunSortRemark', domain: 'stunSortDomain', target: 'stunSortTarget',
    protocol: 'stunSortProtocol', port: 'stunSortPort', status: 'stunSortStatus'
  };
  Object.keys(map).forEach(function (k) {
    var el = $(map[k]);
    if (el) el.textContent = stunSort.key === k ? (stunSort.dir === 'asc' ? '▾' : '▴') : '▾';
  });
}
async function stunLoadSortPrefs() {
  try {
    var d = await api('/api/multiipv6/ui-sort');
    if (d && d.success && d.data && d.data.stun) {
      var key = STUN_SORT_KEYS.indexOf(d.data.stun.key) >= 0 ? d.data.stun.key : '';
      stunSort = { key: key, dir: d.data.stun.dir === 'desc' ? 'desc' : 'asc' };
    }
  } catch (e) {}
  stunUpdateSortArrows();
  renderStunTunnels();
}
function stunSaveSortPrefs() {
  api('/api/multiipv6/ui-sort', 'POST', { stun_key: stunSort.key, stun_dir: stunSort.dir }).catch(function () {});
}
function toggleStunSort(key) {
  if (STUN_SORT_KEYS.indexOf(key) < 0) return;
  if (stunSort.key === key) {
    stunSort.dir = stunSort.dir === 'asc' ? 'desc' : 'asc';
  } else {
    stunSort.key = key;
    stunSort.dir = 'asc';
  }
  stunUpdateSortArrows();
  renderStunTunnels();
  stunSaveSortPrefs();
}
/* Cloudflare 橙云代理支持的入口端口 */
var STUN_HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
var STUN_HTTPS_PORTS = [443, 2053, 2083, 2087, 2096, 8443];

function stunFmtTime(ts) {
  if (!ts) return '-';
  try {
    var d = new Date(Number(ts) * 1000);
    function p(n) { return n < 10 ? '0' + n : '' + n; }
    return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  } catch (e) { return '-'; }
}

function stunBadge(status) {
  var s = String(status || '');
  var color = '#888', bg = '#f0f0f0';
  if (s === '运行中') { color = '#389e0d'; bg = '#f6ffed'; }
  else if (s.indexOf('异常') >= 0 || s.indexOf('未同步') >= 0) { color = '#cf1322'; bg = '#fff1f0'; }
  else if (s === '已停止') { color = '#888'; bg = '#f5f5f5'; }
  else if (s === '配置中' || s === '打孔中' || s.indexOf('更新') >= 0 || s === '等待网络' || s === '等待启动' || s === '重连中') {
    color = '#d46b08'; bg = '#fff7e6';
  }
  return '<span style="display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:' + color + ';background:' + bg + '">' + esc(s || '-') + '</span>';
}

async function stunRefreshCfRecords() {
  if (stunCfrBusy) return;
  stunCfrBusy = true;
  try {
    var d = await api('/api/stun/records');
    if (d && d.success && d.data) {
      if (!stunState.cf) stunState.cf = {};
      stunState.cf.go_record = d.data.go_record || null;
      stunState.cf.ipv6_record = d.data.ipv6_record || null;
      renderStunCf();
      renderStunOverview();
    }
  } catch (e) {} finally {
    stunCfrBusy = false;
  }
}

async function refreshStun(showOkToast) {
  if (stunBusy) return;
  stunBusy = true;
  try {
    var d = await api('/api/stun/status');
    if (d && d.success) {
      var prevCf = stunState.cf || {};
      stunState.cf = d.data.cloudflare || {};
      if (!stunState.cf.go_record && prevCf.go_record) stunState.cf.go_record = prevCf.go_record;
      if (!stunState.cf.ipv6_record && prevCf.ipv6_record) stunState.cf.ipv6_record = prevCf.ipv6_record;
      stunState.overview = d.data.overview || {};
      stunState.tunnels = d.data.tunnels || [];
      stunState.ipv6_forwards = d.data.ipv6_forwards || [];
      renderStunCf();
      renderStunOverview();
      renderStunNat();
      renderStunTunnels();
      renderStunForwards();
      stunRefreshCfRecords();
      if (showOkToast) showToast('✅ STUN打洞 刷新成功', 'success');
    } else if (showOkToast) {
      showToast((d && d.message) || '刷新失败', 'error');
    }
  } catch (e) {
    if (showOkToast) showToast('刷新失败: ' + e.message, 'error');
  } finally {
    stunBusy = false;
  }
}

async function stunLoad() {
  await refreshStun(false);
  await stunLoadLogs(false);
  stunLoadSortPrefs();
  if (!stunPollTimer) {
    stunPollTimer = setInterval(function () {
      try {
        if (currentTab === 'stun' && !document.hidden && !stunBusy) {
          refreshStun(false);
          stunLoadLogs(false);
        }
      } catch (e) {}
    }, 8000);
  }
}

function renderStunCf() {
  var cf = stunState.cf || {};
  var summary = $('stunCfSummary');
  if (!summary) return;
  if (cf.configured) {
    var go = cf.go_record ? (esc(cf.go_record.ip) + (cf.go_record.proxied ? '（橙云）' : '（灰云）')) : '待首次打洞创建';
    summary.innerHTML =
      '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:30px">' +
        '<span style="font-size:14px;font-weight:600;white-space:nowrap">Cloudflare 接入</span>' +
        '<span style="color:#389e0d;font-size:13px;white-space:nowrap">✅ 已就绪（' + esc(cf.zone_name || cf.zone_id) + '）</span>' +
      '</div>' +
      '<div style="font-size:12px;color:#888;line-height:1.6;margin-top:8px;min-height:19px;word-break:break-all">Worker: ' + esc(cf.worker_name || '') + ' · ' + esc(cf.go_domain || '-') + ' → ' + go + (cf.ipv6_domain ? ' · IPv6: ' + esc(cf.ipv6_domain) + (cf.ipv6_record ? ' → ' + esc(cf.ipv6_record.ip) : ' → 未创建') : '') + '</div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:auto;padding-top:12px">' +
        '<button class="btn btn-primary" onclick="stunOpenCfModal()">设置</button>' +
        '<button class="btn btn-primary" onclick="stunRecheckCf()">重新检测</button>' +
      '</div>';
  } else {
    summary.innerHTML =
      '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;min-height:30px">' +
        '<span style="font-size:14px;font-weight:600;white-space:nowrap">Cloudflare 接入</span>' +
        '<span style="color:#d46b08;font-size:13px;white-space:nowrap">未配置</span>' +
      '</div>' +
      '<div style="font-size:12px;color:#888;line-height:1.6;margin-top:8px;min-height:19px">配置后自动创建 KV、Worker 与动态跳转域名</div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:auto;padding-top:12px">' +
        '<button class="btn btn-primary" onclick="stunOpenCfModal()">设置</button>' +
        '<button class="btn btn-primary" onclick="stunRecheckCf()" disabled style="opacity:.5;cursor:not-allowed">重新检测</button>' +
      '</div>';
  }
}

function stunOpenCfModal() {
  var cf = stunState.cf || {};
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '620px';
  var tokenPlaceholder = cf.token_configured
    ? ('已配置 ' + (cf.token_hint || '') + '，留空保持不变')
    : '粘贴 Cloudflare API Token';
  $('modalBox').innerHTML =
    '<h4 style="display:flex;align-items:center;gap:8px"><span>☁️</span> ' + (cf.configured ? '修改 Cloudflare 接入' : 'Cloudflare 接入') + '</h4>' +
    '<div style="font-size:12px;color:#888;margin-bottom:12px;line-height:1.6">只需填写区域 ID 和 API Token，其余由程序自动完成。</div>' +
    '<div id="stunCfModalErr" style="display:none;font-size:12px;color:#cf1322;background:#fff1f0;border:1px solid #ffa39e;border-radius:6px;padding:8px 10px;margin-bottom:10px;line-height:1.6;word-break:break-word"></div>' +
    '<div class="form-row" style="grid-template-columns:80px 1fr"><label class="form-label">区域 ID</label><input type="text" id="stunCfZone" value="' + esc(cf.zone_id || '') + '" placeholder="域名的Zone ID"></div>' +
    '<div class="form-row" style="grid-template-columns:80px 1fr"><label class="form-label">API Token</label><div style="position:relative">' +
      '<input type="password" id="stunCfToken" placeholder="' + esc(tokenPlaceholder) + '" style="width:100%;padding-right:38px">' +
      '<button type="button" onclick="toggleStunCfToken()" class="pw-eye-btn" title="显示密码" aria-label="显示密码"><span id="stunCfEye">' + pwEyeSvg(false) + '</span></button>' +
    '</div></div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="stunCloseModal()">取消</button>' +
      '<button class="btn btn-primary" id="stunCfSaveBtn" onclick="stunSaveCf()">验证并保存</button>' +
    '</div>';
  openModal();
}

function stunShowCfForm() { stunOpenCfModal(); }

function stunCancelCfEdit() { stunCloseModal(); }

function toggleStunCfToken() {
  var inp = $('stunCfToken');
  if (!inp) return;
  var show = inp.type === 'password';
  inp.type = show ? 'text' : 'password';
  var eye = $('stunCfEye');
  if (eye) eye.innerHTML = pwEyeSvg(show);
}

function stunCfErr(msg) {
  var el = $('stunCfModalErr');
  if (el) {
    if (msg) { el.style.display = ''; el.textContent = msg; }
    else { el.style.display = 'none'; el.textContent = ''; }
  }
}

async function stunSaveCf() {
  var token = ($('stunCfToken') && $('stunCfToken').value || '').trim();
  var zone = ($('stunCfZone') && $('stunCfZone').value || '').trim();
  var cf = stunState.cf || {};
  stunCfErr('');
  if (!zone) { stunCfErr('请填写区域 ID'); showToast('请填写区域 ID', 'warning'); return; }
  if (!token && !cf.token_configured) { stunCfErr('请填写 API Token'); showToast('请填写 API Token', 'warning'); return; }
  var btn = $('stunCfSaveBtn');
  if (btn) { btn.disabled = true; btn.textContent = '验证中...'; }
  try {
    var d = await api('/api/stun/cloudflare', 'POST', { token: token, zone_id: zone });
    if (d && d.success) {
      showToast(d.message || 'Cloudflare 配置成功', 'success');
      stunCloseModal();
      await refreshStun(false);
    } else {
      var msg = (d && d.message) || 'Cloudflare 配置失败';
      stunCfErr(msg);
      showToast(msg, 'error', 8000);
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '验证并保存'; }
  }
}

function stunCfRecheckHtml(loading, d) {
  if (loading) {
    return '<div style="padding:18px 0;text-align:center;color:#888;font-size:13px">正在重新检查并部署 Cloudflare 资源，请稍候...</div>';
  }
  if (!d || !d.success) {
    return '<div style="color:#cf1322;font-size:13px;line-height:1.7">' + esc((d && d.message) || '检查失败') + '</div>';
  }
  var data = d.data || {};
  var go = data.go_record
    ? (esc(data.go_record.ip) + (data.go_record.proxied ? '（橙云）' : '（灰云）'))
    : '待首次打洞创建';
  var v6 = data.ipv6_record
    ? (esc(data.ipv6_record.ip) + (data.ipv6_record.proxied ? '（橙云）' : '（灰云）'))
    : '待首次启用 IPv6 解析创建';
  var certHtml = '';
  var certs = data.stun_certs || [];
  if (certs.length) {
    certHtml += '<div style="margin-top:6px;font-weight:600">STUN 证书</div>';
    certs.forEach(function (c) {
      certHtml += '<div>· ' + esc(c.name || '') + '（' + esc(c.domain || '') + '）：' + esc(c.status || '-') + '</div>';
    });
  }
  return '<div style="margin-bottom:10px"><span style="display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:#389e0d;background:#f6ffed">✅ 已就绪</span></div>' +
    '<div style="font-size:13px;color:#444;line-height:1.9">' +
      '<div>区域：<b>' + esc(data.zone_name || '-') + '</b></div>' +
      '<div>Zone ID：' + esc(data.zone_id || '-') + '</div>' +
      '<div>Account ID：' + esc(data.account_id || '-') + '</div>' +
      '<div>KV：' + esc(data.kv_namespace_id || '-') + '</div>' +
      '<div>Worker：' + esc(data.worker_name || '-') + '</div>' +
      '<div>IPv4 动态跳转：' + esc(data.go_domain || '-') + ' → ' + go + '</div>' +
      '<div>IPv6 解析域名：' + esc(data.ipv6_domain || '-') + ' → ' + v6 + '</div>' +
      certHtml +
    '</div>';
}

async function stunRecheckCf() {
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '600px';
  $('modalBox').innerHTML =
    '<h4 style="display:flex;align-items:center;gap:8px"><span>☁️</span> 检查 Cloudflare 接入</h4>' +
    '<div id="stunCfRecheckBody">' + stunCfRecheckHtml(true, null) + '</div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="stunCloseModal()">关闭</button>' +
      '<button class="btn btn-primary" id="stunCfRecheckBtn" onclick="stunRecheckCf()" disabled>重新检测</button>' +
    '</div>';
  openModal();
  var d = await api('/api/stun/cloudflare/recheck', 'POST');
  var body = $('stunCfRecheckBody');
  if (body) body.innerHTML = stunCfRecheckHtml(false, d || { success: false });
  var btn = $('stunCfRecheckBtn');
  if (btn) btn.disabled = false;
  if (d && d.success) {
    showToast(d.message || '检查完成', 'success');
    await refreshStun(false);
  } else {
    showToast((d && d.message) || '检查失败', 'error', 8000);
  }
}

function stunNatBadgeHtml(nat) {
  var t = nat.nat_type || '';
  var color = '#389e0d', bg = '#f6ffed';
  if (t === 'NAT2' || t === 'NAT3') { color = '#d46b08'; bg = '#fff7e6'; }
  else if (t === 'NAT4') { color = '#cf1322'; bg = '#fff1f0'; }
  var html = '<span style="display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:' + color + ';background:' + bg + '">' + esc(nat.nat_name || t || '-') + '</span>';
  if (nat.punch_supported) html += ' <span style="font-size:12px;color:#389e0d">✅ 支持打洞</span>';
  else html += ' <span style="font-size:12px;color:#d46b08">⚠ 打洞可能受限</span>';
  return html;
}

function renderStunNat() {
  var box = $('stunNatResult');
  if (!box) return;
  var nat = (stunState.overview || {}).nat;
  if (!nat) {
    box.innerHTML = '<span style="color:#888">尚未检测</span>';
    return;
  }
  if (!nat.success) {
    box.innerHTML = '<span style="color:#cf1322">检测失败，点击「开始检测」查看详情</span>';
    return;
  }
  // 页面主界面只显示 NAT 类型和是否支持打洞; 详细信息放到检测弹窗
  box.innerHTML = stunNatBadgeHtml(nat);
}

function stunNatModalHtml(nat, loading) {
  var warning = '<div style="font-size:12px;color:#ad6800;background:#fffbe6;border:1px solid #ffe58f;border-radius:8px;padding:8px 12px;margin-bottom:12px;line-height:1.7">如有 OpenClash 等代理，请关闭后检测。</div>';
  var body = '';
  if (loading) {
    body = '<div style="padding:18px 0;text-align:center;color:#888;font-size:13px">正在检测 NAT 类型，请稍候...</div>';
  } else if (!nat || !nat.success) {
    var msg = (nat && (nat.message || nat.msg)) || '检测失败';
    var extra = '';
    if (nat && nat.public_ip) {
      extra = '<div style="font-size:12px;color:#666;line-height:1.8;margin-top:8px">' +
        '<div>公网映射：' + esc(nat.public_ip) + ':' + esc(nat.public_port || '-') + '</div>' +
        '<div>STUN 服务器：' + esc(nat.stun_server || '-') + '</div></div>';
    }
    body = '<div style="color:#cf1322;font-size:13px;line-height:1.7">' + esc(msg) + '</div>' + extra;
  } else {
    var tests = nat.tests || {};
    var states = nat.test_states || {};
    var details = nat.test_details || {};
    function mark(key) {
      var st = states[key] || (tests[key] ? 'pass' : 'fail');
      var txt = st === 'pass' ? '✅ 成功' : (st === 'no_response' ? '⚠ 未响应' : '❌ 未通过');
      var det = details[key] || {};
      if (det.attempts) {
        txt += ' <span style="color:#888;font-size:12px">（尝试 ' + esc(det.attempts) + ' 次' +
          (det.source ? '，来源 ' + esc(det.source) : '') + '）</span>';
      }
      return txt;
    }
    var testRows =
      '<div style="margin-top:8px;padding-top:8px;border-top:1px dashed #e0e0e0">' +
        '<div style="font-weight:600;color:#333;margin-bottom:4px">检测项</div>' +
        '<div>Test I（基础 STUN Binding，获取公网映射）：' + mark('test1') + '</div>' +
        '<div>Test II（CHANGE-REQUEST 换 IP + 换端口）：' + mark('test2') + '</div>' +
        '<div>Test III（CHANGE-REQUEST 只换端口）：' + mark('test3') + '</div>' +
        '<div>Test IV（向 OTHER-ADDRESS 发起请求）：' + mark('test4') + '</div>' +
      '</div>';
    body =
      '<div style="margin-bottom:10px">' + stunNatBadgeHtml(nat) + '</div>' +
      '<div style="font-size:13px;color:#444;line-height:1.9">' +
        '<div>公网映射：<b>' + esc(nat.public_ip || '-') + ':' + esc(nat.public_port || '-') + '</b></div>' +
        '<div>WAN IPv4：' + esc(nat.wan_ip || nat.wan_ipv4 || '-') + (nat.wan_iface ? '（' + esc(nat.wan_iface) + '）' : '') + '</div>' +
        '<div>STUN 服务器：' + esc(nat.stun_server || '-') + '</div>' +
        (nat.other_address ? '<div>OTHER-ADDRESS：' + esc(nat.other_address) + '</div>' : '') +
        testRows +
        (nat.punch_supported ? '<div style="color:#389e0d;margin-top:6px">判定：当前 NAT 支持打洞</div>' : '<div style="color:#d46b08;margin-top:6px">判定：当前 NAT 可能限制打洞</div>') +
        '<div>检测时间：' + stunFmtTime(nat.detected_at) + (nat.elapsed_ms != null ? '（' + esc(nat.elapsed_ms) + ' ms）' : '') + '</div>' +
      '</div>';
  }
  return warning + '<div id="stunNatModalBody">' + body + '</div>';
}

function stunOpenNatModal(nat, loading) {
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '560px';
  $('modalBox').innerHTML =
    '<h4 style="display:flex;align-items:center;gap:8px;margin-bottom:12px">🔍 NAT 类型检测</h4>' +
    stunNatModalHtml(nat, loading) +
    '<div class="modal-actions" style="margin-top:16px">' +
      '<button class="btn" onclick="closeStunNatModal()">关闭</button>' +
      '<button class="btn btn-primary" id="stunNatRedetectBtn" onclick="stunDetectNat()">' + (loading ? '检测中...' : '重新检测') + '</button>' +
    '</div>';
  openModal();
}

function closeStunNatModal() {
  stunCloseModal();
  _noClickClose = false;
}

function stunUpdateNatModal(nat, loading) {
  var box = $('modalBox');
  if (!box) return;
  // 重新渲染整个弹窗内容, 保留按钮状态
  var h4 = box.querySelector('h4');
  var actions = box.querySelector('.modal-actions');
  var oldHtml = box.innerHTML;
  if (h4 && actions) {
    box.innerHTML =
      '<h4 style="display:flex;align-items:center;gap:8px;margin-bottom:12px">🔍 NAT 类型检测</h4>' +
      stunNatModalHtml(nat, loading) +
      '<div class="modal-actions" style="margin-top:16px">' +
        '<button class="btn" onclick="closeStunNatModal()">关闭</button>' +
        '<button class="btn btn-primary" id="stunNatRedetectBtn" onclick="stunDetectNat()"' + (loading ? ' disabled' : '') + '>' + (loading ? '检测中...' : '重新检测') + '</button>' +
      '</div>';
  } else {
    stunOpenNatModal(nat, loading);
  }
}

async function stunDetectNat() {
  var btn = $('stunNatBtn');
  if (btn) { btn.disabled = true; btn.textContent = '检测中...'; }
  stunOpenNatModal(null, true);
  try {
    var d = await api('/api/stun/detect-nat', 'POST');
    var nat = (d && d.data) ? d.data : null;
    if (nat) {
      if (!stunState.overview) stunState.overview = {};
      stunState.overview.nat = nat;
    }
    renderStunNat();
    stunUpdateNatModal(nat, false);
    if (d && d.success) showToast(d.message || 'NAT 检测完成', 'success');
    else showToast((d && d.message) || 'NAT 检测失败', 'error', 8000);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '开始检测'; }
  }
}

function renderStunOverview() {
  var box = $('stunOverviewBody');
  if (!box) return;
  var ov = stunState.overview || {};
  var cf = stunState.cf || {};
  var goTxt = cf.go_record ? (esc(cf.go_record.ip) + (cf.go_record.proxied ? '（橙云）' : '（灰云）')) : '待首次打洞创建';
  box.innerHTML =
    '<div style="font-size:20px;font-weight:700;color:#222;line-height:1.3">' + esc(ov.public_ip || '-') + '</div>' +
    '<div style="font-size:12px;color:#666;line-height:1.8;margin-top:6px">' +
      '<div>WAN 接口：<b>' + esc(ov.wan_iface || '-') + '</b>' + (ov.wan_ipv4 ? ' / ' + esc(ov.wan_ipv4) : '') + '</div>' +
      '<div>后台监控：<b>' + esc(ov.monitor || '-') + '</b></div>' +
      '<div>动态跳转：<b>' + (cf.go_domain || '-') + ' → ' + goTxt + '</b></div>' +
    '</div>';
}

function openStunTutorial() {
  var url = '/static/stun-tutorial.html';
  var w = window.open(url, '_blank');
  if (w) {
    try { w.opener = null; } catch (e) {}
  } else {
    window.location.href = url;
  }
}

function openStunFwdGuide() {
  var url = '/static/stun-app-guide.html';
  var w = window.open(url, '_blank');
  if (w) {
    try { w.opener = null; } catch (e) {}
  } else {
    window.location.href = url;
  }
}

function copyStunUrl(url){
  if (!url) return;
  if (typeof copyToClipboard === 'function') {
    copyToClipboard(url, '外网访问地址已复制到剪贴板');
    return;
  }
  var ta = document.createElement('textarea');
  ta.value = url;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); showToast('外网访问地址已复制到剪贴板', 'success'); }
  catch (e) { showToast('复制失败: ' + url, 'error'); }
  document.body.removeChild(ta);
}

function renderStunTunnels() {
  var body = $('stunBody');
  if (!body) return;
  var list = (stunState.tunnels || []).slice();
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#888;height:72px;vertical-align:middle">暂无打洞规则，点击「添加公网穿透」添加</td></tr>';
    return;
  }
  if (stunSort.key && STUN_SORT_KEYS.indexOf(stunSort.key) >= 0) {
    var dir = stunSort.dir;
    list.sort(function (a, b) {
      switch (stunSort.key) {
        case 'remark':
          return stunCmpText(a.remark || '', b.remark || '', dir);
        case 'domain': {
          var c = stunCmpText(a.domain || '', b.domain || '', dir);
          if (c !== 0) return c;
          var da = a.https ? 443 : 80, db = b.https ? 443 : 80;
          return stunCmpNum(parseInt(a.entry_port || 0, 10) || da, parseInt(b.entry_port || 0, 10) || db, dir);
        }
        case 'target':
          return stunCmpHostPort(a.target_host || '', parseInt(a.target_port || 0, 10), b.target_host || '', parseInt(b.target_port || 0, 10), dir);
        case 'protocol':
          return stunCmpNum(a.https ? 1 : 0, b.https ? 1 : 0, dir);
        case 'port':
          return stunCmpNum(parseInt(a.public_port || 0, 10), parseInt(b.public_port || 0, 10), dir);
        case 'status':
          return stunCmpNum(stunStatusRank(a), stunStatusRank(b), dir);
      }
      return 0;
    });
  }
  var html = '';
  list.forEach(function (t) {
    var id = esc(t.id);
    var target = esc(t.target_host) + ':' + esc(t.target_port);
    var port = t.public_port ? esc(t.public_port) : '-';
    var healthBad = (t.status === '运行中' && t.health_ok === false);
    var statusHtml = stunBadge(healthBad ? '异常' : t.status);
    var sub = [];
    if (t.public_ip) sub.push('公网 ' + esc(t.public_ip));
    if (t.last_sync) sub.push('同步 ' + stunFmtTime(t.last_sync));
    if (t.last_change) sub.push('变更 ' + stunFmtTime(t.last_change));
    if (healthBad && t.health_error) sub.push('<span style="color:#cf1322">⚠ ' + esc(t.health_error) + '</span>');
    if ((t.status === '配置中' || t.status === '更新 Cloudflare') && !t.last_error) sub.push('Cloudflare 同步中，入口跳转可能需几秒生效');
    if (t.last_error) sub.push('<span style="color:#cf1322">' + esc(t.last_error) + '</span>');
    var statusCell = statusHtml + (sub.length ? '<br><div style="display:inline-block;text-align:left;font-size:11px;color:#888;margin-top:3px;line-height:1.5">' + sub.join('<br>') + '</div>' : '');
    var defPort = t.https ? 443 : 80;
    var ep = parseInt(t.entry_port || 0, 10) || defPort;
    var entryScheme = t.https ? 'https' : 'http';
    var entryPortPart = (ep === 80 || ep === 443) ? '' : (':' + ep);
    var entryHost = esc(entryScheme + '://' + t.domain + ':' + ep);
    var entryUrl = entryScheme + '://' + t.domain + entryPortPart;
    html += '<tr>' +
      '<td>' + esc(t.remark || '-') + '</td>' +
      '<td><span data-url="' + esc(entryUrl) + '" onclick="copyStunUrl(this.dataset.url)" title="点击复制" style="color:#1677ff;cursor:pointer">' + entryHost + '</span></td>' +
      '<td>' + target + '</td>' +
      '<td>' + (t.https ? 'HTTPS' : 'HTTP') + '</td>' +
      '<td>' + port + '</td>' +
      '<td>' + statusCell + '</td>' +
      '<td>' +
        '<span style="display:inline-flex;gap:4px;align-items:center;white-space:nowrap">' +
        '<button class="btn btn-sm" onclick="editStun(\'' + id + '\')">编辑</button>' +
        '<button class="btn btn-sm" onclick="restartStun(\'' + id + '\')">重启</button>' +
        '<button class="btn btn-sm" onclick="toggleStun(\'' + id + '\')">' + (t.enabled ? '停用' : '启用') + '</button>' +
        '<button class="btn btn-sm" onclick="deleteStun(\'' + id + '\')" style="color:#cf1322">删除</button>' +
        '</span>' +
      '</td>' +
    '</tr>';
  });
  body.innerHTML = html;
}

function openAddStun() {
  var cf = stunState.cf || {};
  if (!cf.configured) { showToast('请先完成 Cloudflare 接入配置', 'warning'); stunOpenCfModal(); return; }
  stunEditId = null;
  stunOpenModal(null);
}

function editStun(id) {
  var t = (stunState.tunnels || []).find(function (x) { return x.id === id; });
  if (!t) return;
  stunEditId = id;
  stunOpenModal(t);
}

function stunMainDomain() {
  return String(((stunState.cf || {}).zone_name) || '').trim().toLowerCase();
}

function stunDomainPrefix(domain) {
  var zone = stunMainDomain();
  var d = String(domain || '').trim().toLowerCase();
  if (!zone || !d) return '';
  if (d === zone) return '';
  if (d.length > zone.length && d.slice(-(zone.length + 1)) === ('.' + zone)) {
    return d.slice(0, -(zone.length + 1));
  }
  return d;
}

function stunComposeDomain(prefix) {
  var zone = stunMainDomain();
  var p = String(prefix || '').trim().toLowerCase();
  if (!zone) return '';
  return p ? (p + '.' + zone) : zone;
}

function stunSyncEntryPorts(selected) {
  var sel = $('stunEntryPort');
  if (!sel) return;
  var https = !!($('stunHttps') && $('stunHttps').checked);
  var ports = https ? STUN_HTTPS_PORTS : STUN_HTTP_PORTS;
  var cur = (selected !== undefined && selected !== null) ? parseInt(selected, 10) : parseInt(sel.value || '0', 10);
  if (ports.indexOf(cur) === -1) cur = https ? 443 : 80;
  var html = '';
  var defPort = https ? 443 : 80;
  ports.forEach(function (p) {
    var label = (p === defPort) ? '默认' : String(p);
    html += '<option value="' + p + '"' + (p === cur ? ' selected' : '') + '>' + label + '</option>';
  });
  sel.innerHTML = html;
  stunUpdateDomainPreview();
}

function stunUpdateDomainPreview() {
  var zone = stunMainDomain();
  var p = String(($('stunPrefix') && $('stunPrefix').value) || '').trim().toLowerCase();
  var full = p ? (p + '.' + zone) : zone;
  var https = !!($('stunHttps') && $('stunHttps').checked);
  var port = parseInt(($('stunEntryPort') && $('stunEntryPort').value) || '0', 10);
  if (!port) port = https ? 443 : 80;
  var proto = https ? 'https' : 'http';
  var el = $('stunDomainPreview');
  if (el) {
    el.innerHTML = '实际入口：<b>' + esc(full ? (proto + '://' + full + ':' + port) : '请先配置 Cloudflare') + '</b>';
  }
}

function stunCloseModal() {
  var mb = $('modalBox');
  if (mb) mb.style.width = '';
  closeModal();
}

function stunGetEditIpv6Val(t) {
  if (!t) return '';
  var src = String(t.ipv6_source || '').toLowerCase();
  if (src === 'iface') {
    var idx = (t.ipv6_index !== undefined && t.ipv6_index !== null) ? t.ipv6_index : -1;
    return 'iface:' + (t.ipv6_iface || '') + ':' + idx;
  }
  if (t.ipv6_item_id) return 'item:' + t.ipv6_item_id;
  if (src === 'manual' && t.ipv6) return 'ip:' + t.ipv6;
  if (src === 'wan') return 'wan:';
  return '';
}

function stunSyncIpv6PortDefault() {
  var sel = $('stunIpv6Source');
  var inp = $('stunIpv6Port');
  var tp = $('stunTargetPort');
  if (!sel || !inp || !tp) return;
  if (!sel.value) return;
  if (stunIpv6PortManual && inp.value) return;
  var p = parseInt(tp.value || '0', 10);
  if (p >= 1 && p <= 65535) inp.value = p;
}

async function stunInitIpv6Select(selected) {
  var sel = $('stunIpv6Source');
  if (!sel) return;
  var items = [], mip = '';
  try {
    var c = await api('/api/virtmac/candidates');
    (c.data || []).forEach(function (x) {
      var ip = String(x.ipv6 || '');
      if (x.source === 'iface') {
        if (!ip || ip.indexOf('fe80') === 0 || ip.indexOf('fc') === 0 || ip.indexOf('fd') === 0) return;
        items.push({ v: 'iface:' + x.iface + ':' + x.index, t: '(' + esc(x.iface) + ') ' + esc(ip) });
      } else if (x.source === 'wan') {
        if (ip) items.push({ v: 'wan:', t: 'WAN IPv6 ' + esc(ip) });
      } else if (x.id) {
        if (ip && (ip.indexOf('fe80') === 0 || ip.indexOf('fc') === 0 || ip.indexOf('fd') === 0)) return;
        mip += '<option value="item:' + esc(x.id) + '">' + esc(x.label || x.id) + (ip ? ' · ' + esc(ip) : '') + '</option>';
      }
    });
  } catch (e) {}
  var ifOpts = '';
  items.forEach(function (it) { ifOpts += '<option value="' + esc(it.v) + '">' + it.t + '</option>'; });
  var html = '<option value="">禁用</option>';
  if (mip) html += '<optgroup label="多IPv6条目">' + mip + '</optgroup>';
  if (ifOpts) html += '<optgroup label="所有接口地址">' + ifOpts + '</optgroup>';
  sel.innerHTML = html;
  var found = false;
  for (var i = 0; i < sel.options.length; i++) {
    if (sel.options[i].value === selected) { sel.selectedIndex = i; found = true; break; }
  }
  if (!found) sel.value = '';
  stunRenderIpv6Menu();
  stunSyncIpv6PortDefault();
}

function stunRenderIpv6Menu() {
  var sel = $('stunIpv6Source'), menu = $('stunIpv6Menu');
  if (!sel || !menu) return;
  var html = '';
  var cur = sel.value;
  function optHtml(o) {
    if (!o || o.tagName !== 'OPTION') return '';
    var on = (o.value === cur);
    return '<div class="stun-dd-item' + (on ? ' on' : '') + '" data-v="' + esc(o.value) + '" onclick="stunPickIpv6(this)">' + esc(o.textContent) + '</div>';
  }
  Array.prototype.forEach.call(sel.children || [], function (n) {
    if (n.tagName === 'OPTGROUP') {
      html += '<div class="stun-dd-group">' + esc(n.label || '') + '</div>';
      Array.prototype.forEach.call(n.children, function (o) { html += optHtml(o); });
    } else if (n.tagName === 'OPTION') {
      html += optHtml(n);
    }
  });
  menu.innerHTML = html || '<div class="stun-dd-empty">暂无可选项</div>';
  var label = $('stunIpv6Label');
  if (label) {
    var op = sel.options[sel.selectedIndex];
    label.textContent = op ? op.textContent : '加载中...';
  }
}

function stunBindIpv6MenuEvents() {
  if (window._stunDdBound) return;
  window._stunDdBound = true;
  document.addEventListener('mousedown', function (ev) {
    var btn = $('stunIpv6Btn'), menu = $('stunIpv6Menu');
    if (!btn || !menu || menu.style.display !== 'block') return;
    if (btn.contains(ev.target) || menu.contains(ev.target)) return;
    menu.style.display = 'none';
  });
  document.addEventListener('keydown', function (ev) {
    if (ev.key === 'Escape') {
      var m = $('stunIpv6Menu');
      if (m) m.style.display = 'none';
    }
  });
  window.addEventListener('resize', function () {
    var m = $('stunIpv6Menu');
    if (m) m.style.display = 'none';
  });
  document.addEventListener('scroll', function (ev) {
    var m = $('stunIpv6Menu');
    if (m && m.style.display === 'block' && !m.contains(ev.target)) m.style.display = 'none';
  }, true);
}

function stunToggleIpv6Menu() {
  var menu = $('stunIpv6Menu'), btn = $('stunIpv6Btn');
  if (!menu || !btn) return;
  stunBindIpv6MenuEvents();
  if (menu.style.display === 'block') {
    menu.style.display = 'none';
    return;
  }
  stunRenderIpv6Menu();
  var rect = btn.getBoundingClientRect();
  menu.style.position = 'fixed';
  menu.style.left = rect.left + 'px';
  menu.style.width = rect.width + 'px';
  menu.style.top = (rect.bottom + 2) + 'px';
  var avail = Math.max(120, window.innerHeight - rect.bottom - 12);
  menu.style.maxHeight = Math.min(240, avail) + 'px';
  menu.style.display = 'block';
  var active = menu.querySelector('.stun-dd-item.on');
  if (active && active.scrollIntoView) {
    try { active.scrollIntoView({ block: 'nearest' }); } catch (e) {}
  }
}

function stunPickIpv6(el) {
  var sel = $('stunIpv6Source');
  var v = el ? el.getAttribute('data-v') : null;
  if (sel && v !== null) sel.value = v;
  var menu = $('stunIpv6Menu');
  if (menu) menu.style.display = 'none';
  var label = $('stunIpv6Label');
  if (sel && label) {
    var op = sel.options[sel.selectedIndex];
    label.textContent = op ? op.textContent : '';
  }
  stunSyncIpv6PortDefault();
}

function stunOpenModal(t) {
  var isEdit = !!t;
  var domain = isEdit ? (t.domain || '') : '';
  var zone = stunMainDomain();
  var prefix = stunDomainPrefix(domain);
  var host = isEdit ? (t.target_host || '') : '';
  var port = isEdit ? (t.target_port || '') : '';
  var remark = isEdit ? (t.remark || '') : '';
  var https = isEdit ? !!t.https : false;
  var selectedEntryPort = isEdit ? parseInt(t.entry_port || 0, 10) : 0;
  if (!selectedEntryPort) selectedEntryPort = https ? 443 : 80;
  var selectedV6 = stunGetEditIpv6Val(t);
  var v6Port = isEdit ? (t.ipv6_ext_port || '') : '';
  stunIpv6PortManual = !!v6Port;
  var previewDomain = prefix ? (prefix + '.' + zone) : zone;
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '640px';
  var rowStyle = 'grid-template-columns:96px 1fr;align-items:start;margin-bottom:10px';
  var lblStyle = 'padding-top:7px;margin-bottom:0';
  $('modalBox').innerHTML =
    '<h4>' + (isEdit ? '编辑打洞' : '添加打洞') + '</h4>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">备注</label><input type="text" id="stunRemark" value="' + esc(remark) + '" placeholder="可选，例如 IPTV"></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">HTTPS</label><label class="proto-lbl" style="padding-top:7px;margin-bottom:0"><input type="checkbox" class="proto-chk" id="stunHttps" ' + (https ? 'checked' : '') + ' onchange="stunSyncEntryPorts()"><span class="proto-txt">启用 HTTPS</span></label></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">外网地址</label><div style="min-width:0">' +
      '<div style="display:flex;align-items:center;gap:6px">' +
        '<input type="text" id="stunPrefix" value="' + esc(prefix) + '" placeholder="留空表示主域（不能填 stun/ipv6）" style="flex:1" oninput="stunUpdateDomainPreview()">' +
        '<span style="font-size:14px;color:#555;white-space:nowrap">' + (zone ? '.' + esc(zone) : '') + '</span>' +
        '<span style="font-size:14px;color:#555">:</span>' +
        '<select id="stunEntryPort" title="外网访问端口" style="width:96px;flex:0 0 96px" onchange="stunUpdateDomainPreview()"></select>' +
      '</div>' +
      '<div id="stunDomainPreview" style="font-size:12px;color:#888;margin-top:4px">实际入口：<b>' + esc(previewDomain || '请先配置 Cloudflare') + '</b></div>' +
    '</div></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">内网地址</label><div style="display:flex;align-items:center;gap:6px">' +
      '<input type="text" id="stunTargetHost" value="' + esc(host) + '" placeholder="例如 192.168.1.2" style="flex:1">' +
      '<span style="font-size:14px;color:#555">:</span>' +
      '<input type="number" id="stunTargetPort" value="' + esc(port) + '" min="1" max="65535" placeholder="例如 1231" style="width:96px;flex:0 0 96px" oninput="stunSyncIpv6PortDefault()">' +
    '</div></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">IPv6 解析</label><div style="min-width:0">' +
      '<select id="stunIpv6Source" style="display:none"><option value="">加载中...</option></select>' +
      '<div style="display:flex;align-items:center;gap:6px">' +
        '<button type="button" id="stunIpv6Btn" onclick="stunToggleIpv6Menu()" style="flex:1;min-width:0;display:flex;justify-content:space-between;align-items:center;padding:7px 10px;border:1px solid var(--border);border-radius:6px;font-size:13px;background:#fff;color:var(--text);cursor:pointer;text-align:left">' +
          '<span id="stunIpv6Label" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">加载中...</span>' +
          '<span style="color:#888;margin-left:8px;flex:0 0 auto">▾</span>' +
        '</button>' +
        '<span style="font-size:14px;color:#555">:</span>' +
        '<input type="number" id="stunIpv6Port" value="' + esc(v6Port) + '" min="1" max="65535" placeholder="端口" title="IPv6 外网固定端口" style="width:110px;flex:0 0 110px" oninput="stunIpv6PortManual=true">' +
      '</div>' +
      '<div id="stunIpv6Menu" style="display:none;z-index:3000;border:1px solid #d9d9d9;border-radius:6px;background:#fff;box-shadow:0 4px 12px rgba(0,0,0,.15);overflow-y:auto"></div>' +
      '<div style="font-size:12px;color:#888;line-height:1.6;margin-top:4px">可选：为域名添加IPV6解析，由客户端判断使用IPV4/6；IPv6 外网端口固定使用（默认同内网端口，可修改），地址变化端口不变；端口冲突时会提示更换</div>' +
    '</div></div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="stunCloseModal()">取消</button>' +
      '<button class="btn btn-primary" id="stunSaveBtn" onclick="saveStun()">保存</button>' +
    '</div>';
  openModal();
  stunInitIpv6Select(selectedV6);
  stunSyncEntryPorts(selectedEntryPort);
}

function _stunCollectForm() {
  var prefix = String(($('stunPrefix') && $('stunPrefix').value) || '').trim().toLowerCase();
  var v6Val = ($('stunIpv6Source') && $('stunIpv6Source').value) || '';
  var v6 = { ipv6_source: '', ipv6_iface: '', ipv6_index: -1, ipv6_item_id: '', ipv6: '' };
  if (v6Val.indexOf('iface:') === 0) {
    var parts = v6Val.slice(6).split(':');
    v6.ipv6_source = 'iface';
    v6.ipv6_iface = parts[0] || '';
    v6.ipv6_index = parseInt(parts[1] || '-1', 10);
  } else if (v6Val.indexOf('item:') === 0) {
    v6.ipv6_source = 'item';
    v6.ipv6_item_id = v6Val.slice(5);
  } else if (v6Val.indexOf('ip:') === 0) {
    v6.ipv6_source = 'manual';
    v6.ipv6 = v6Val.slice(3);
  } else if (v6Val === 'wan:' || v6Val === 'wan') {
    v6.ipv6_source = 'wan';
  }
  return {
    domain: stunComposeDomain(prefix),
    target_host: ($('stunTargetHost') && $('stunTargetHost').value || '').trim(),
    target_port: parseInt(($('stunTargetPort') && $('stunTargetPort').value) || '0', 10),
    remark: ($('stunRemark') && $('stunRemark').value || '').trim(),
    https: !!($('stunHttps') && $('stunHttps').checked),
    entry_port: parseInt(($('stunEntryPort') && $('stunEntryPort').value) || '0', 10),
    enabled: (function () {
      var cur = stunEditId ? (stunState.tunnels || []).find(function (x) { return String(x.id) === String(stunEditId); }) : null;
      return cur ? !!cur.enabled : true;
    })(),
    overwrite_dns: false,
    ipv6_source: v6.ipv6_source,
    ipv6_iface: v6.ipv6_iface,
    ipv6_index: v6.ipv6_index,
    ipv6_item_id: v6.ipv6_item_id,
    ipv6: v6.ipv6,
    ipv6_ext_port: v6.ipv6_source ? (parseInt(($('stunIpv6Port') && $('stunIpv6Port').value) || '0', 10) || 0) : 0
  };
}

async function saveStun() {
  var zone = stunMainDomain();
  if (!zone) { showToast('请先完成 Cloudflare 接入配置，获取主域名', 'warning'); return; }
  var prefix = String(($('stunPrefix') && $('stunPrefix').value) || '').trim().toLowerCase();
  if (prefix && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(prefix)) {
    showToast('域名前缀只能包含小写字母、数字、中划线，且不能有点', 'error', 8000);
    return;
  }
  if (prefix === 'stun' || prefix === 'ipv6') {
    showToast('stun/ipv6 子域保留给直连入口，不能添加为打洞规则', 'error', 8000);
    return;
  }
  var body = _stunCollectForm();
  if (!body.domain) { showToast('请填写外网访问域名前缀', 'warning'); return; }
  if (!body.target_host) { showToast('请填写内网地址', 'warning'); return; }
  if (!(body.target_port >= 1 && body.target_port <= 65535)) { showToast('内网端口需为 1-65535', 'warning'); return; }
  if (body.ipv6_source && !(body.ipv6_ext_port >= 1 && body.ipv6_ext_port <= 65535)) {
    showToast('请填写 IPv6 外网端口（1-65535）', 'warning'); return;
  }
  var btn = $('stunSaveBtn');
  if (btn) { btn.disabled = true; btn.textContent = '保存中...'; }
  try {
    var url = stunEditId ? ('/api/stun/tunnels/' + encodeURIComponent(stunEditId)) : '/api/stun/tunnels';
    var method = stunEditId ? 'PUT' : 'POST';
    var d = await api(url, method, body);
    if (d && d.success === false && d.need_confirm) {
      var ok = await confirmAction(esc(d.message || '域名已有其他 DNS 记录，继续将替换。'), { title: '确认替换 DNS 记录', okText: '继续保存' });
      if (!ok) return;
      body.overwrite_dns = true;
      d = await api(url, method, body);
    }
    if (d && d.success) {
      showToast(d.message || '已保存', 'success');
      stunCloseModal();
      var item = d.data;
      if (item && item.id) {
        var list = (stunState.tunnels || []).slice();
        var idx = -1;
        for (var i = 0; i < list.length; i++) {
          if (String(list[i].id) === String(item.id)) { idx = i; break; }
        }
        if (idx >= 0) list[idx] = item; else list.push(item);
        stunState.tunnels = list;
        renderStunTunnels();
      }
      refreshStun(false);
      stunLoadLogs(false);
    } else {
      showToast((d && d.message) || '保存失败', 'error', 5000);
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '保存'; }
  }
}

async function toggleStun(id) {
  var d = await api('/api/stun/tunnels/' + encodeURIComponent(id) + '/toggle', 'POST');
  showToast((d && d.message) || (d && d.success ? '已更新' : '操作失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) { await refreshStun(false); await stunLoadLogs(false); }
}

async function restartStun(id) {
  var d = await api('/api/stun/tunnels/' + encodeURIComponent(id) + '/restart', 'POST');
  showToast((d && d.message) || (d && d.success ? '已重启' : '操作失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) { await refreshStun(false); await stunLoadLogs(false); }
}

async function stunRestartAll() {
  var ok = await confirmAction('确定要重启全部已启用的打洞规则吗？', { title: '确认操作', okText: '全部重启' });
  if (!ok) return;
  var d = await api('/api/stun/restart-all', 'POST');
  showToast((d && d.message) || (d && d.success ? '已全部重启' : '操作失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) { await refreshStun(false); await stunLoadLogs(false); }
}

async function deleteStun(id) {
  var ok = await confirmAction('确定要删除该打洞规则吗？将同时删除对应的 Cloudflare 路由、入口 DNS 和 KV 记录。', { title: '确认删除', okText: '确认删除' });
  if (!ok) return;
  var d = await api('/api/stun/tunnels/' + encodeURIComponent(id), 'DELETE');
  showToast((d && d.message) || (d && d.success ? '已删除' : '删除失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) {
    stunState.tunnels = (stunState.tunnels || []).filter(function (x) { return String(x.id) !== String(id); });
    renderStunTunnels();
    refreshStun(false);
    stunLoadLogs(false);
  }
}

/* ===== 应用端口映射 ===== */
function stunFwdTunnelOptions() {
  var list = (stunState.tunnels || []).filter(function (t) { return t.enabled && t.ipv6_source; });
  var out = [], seen = {};
  list.forEach(function (t) {
    var d = String(t.domain || '').trim().toLowerCase();
    if (!d || seen[d]) return;
    seen[d] = true;
    out.push({
      domain: t.domain,
      label: (t.remark ? (t.remark + ': ') : '') + t.domain,
      relay: t.ipv6_relay || ''
    });
  });
  return out;
}

function stunFwdUpdateHint() {
  var sel = $('stunFwdEntryDomain');
  var el = $('stunFwdEntryHint');
  if (!sel || !el) return;
  var op = sel.options[sel.selectedIndex];
  var relay = op ? (op.getAttribute('data-relay') || '') : '';
  el.textContent = relay ? ('实际监听域名：' + relay + '（仅 IPv6 访问生效）') : '仅 IPv6 访问生效';
}

function renderStunForwards() {
  var body = $('stunFwdBody');
  if (!body) return;
  var list = (stunState.ipv6_forwards || []).slice();
  if (!list.length) {
    body.innerHTML = '<tr><td colspan="6" style="text-align:center;color:#888;height:72px;vertical-align:middle">暂无应用端口映射，点击「应用端口映射」添加</td></tr>';
    return;
  }
  var html = '';
  list.forEach(function (f) {
    var id = esc(f.id);
    var host = f.entry_host || f.entry_domain || '-';
    var port = f.entry_port || '-';
    var entry = host + ':' + port;
    var healthBad = (f.status !== '已停用' && f.health_ok === false);
    var statusHtml = stunBadge(f.status);
    var sub = [];
    if (f.ipv6) sub.push('IPv6 ' + esc(f.ipv6));
    if (healthBad && f.health_error) sub.push('<span style="color:#cf1322">⚠ ' + esc(f.health_error) + '</span>');
    var statusCell = statusHtml + (sub.length ? '<br><div style="display:inline-block;text-align:left;font-size:11px;color:#888;margin-top:3px;line-height:1.5">' + sub.join('<br>') + '</div>' : '');
    var url = f.https_url || ((host && port) ? ('https://' + host + ':' + port + '/') : '');
    html += '<tr>' +
      '<td>' + esc(f.remark || '-') + '</td>' +
      '<td><span data-url="' + esc(url) + '" onclick="copyStunUrl(this.dataset.url)" title="点击复制" style="color:#1677ff;cursor:pointer">' + esc(entry) + '</span></td>' +
      '<td>' + esc(f.target_host) + ':' + esc(f.target_port) + '</td>' +
      '<td>HTTPS</td>' +
      '<td>' + statusCell + '</td>' +
      '<td>' +
        '<span style="display:inline-flex;gap:4px;align-items:center;white-space:nowrap">' +
        '<button class="btn btn-sm" onclick="editStunFwd(\'' + id + '\')">编辑</button>' +
        '<button class="btn btn-sm" onclick="toggleStunFwd(\'' + id + '\')">' + (f.enabled ? '停用' : '启用') + '</button>' +
        '<button class="btn btn-sm" onclick="deleteStunFwd(\'' + id + '\')" style="color:#cf1322">删除</button>' +
        '</span>' +
      '</td>' +
    '</tr>';
  });
  body.innerHTML = html;
}

function openAddStunFwd() {
  stunFwdEditId = null;
  stunOpenFwdModal(null);
}

function editStunFwd(id) {
  var f = (stunState.ipv6_forwards || []).find(function (x) { return String(x.id) === String(id); });
  if (!f) return;
  stunFwdEditId = f.id;
  stunOpenFwdModal(f);
}

function stunOpenFwdModal(f) {
  var isEdit = !!f;
  var remark = isEdit ? (f.remark || '') : '';
  var entryDomain = isEdit ? (f.entry_domain || '') : '';
  var entryPort = isEdit ? (f.entry_port || '') : '';
  var targetHost = isEdit ? (f.target_host || '') : '';
  var targetPort = isEdit ? (f.target_port || '') : '';
  var opts = stunFwdTunnelOptions();
  var optHtml = '<option value="">请选择公网穿透规则</option>';
  var found = false;
  opts.forEach(function (o) {
    var on = (o.domain === entryDomain);
    if (on) found = true;
    optHtml += '<option value="' + esc(o.domain) + '" data-relay="' + esc(o.relay) + '"' + (on ? ' selected' : '') + '>' + esc(o.label) + '</option>';
  });
  if (isEdit && entryDomain && !found) {
    optHtml += '<option value="' + esc(entryDomain) + '" data-relay="' + esc(f.entry_host || '') + '" selected>' + esc(entryDomain) + '</option>';
  }
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '640px';
  var rowStyle = 'grid-template-columns:96px 1fr;align-items:start;margin-bottom:10px';
  var lblStyle = 'padding-top:7px;margin-bottom:0';
  $('modalBox').innerHTML =
    '<h4>' + (isEdit ? '编辑应用端口映射' : '添加应用端口映射') + '</h4>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">备注</label><input type="text" id="stunFwdRemark" value="' + esc(remark) + '" placeholder="可选，例如 小布网盘"></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">外网域名</label><div style="min-width:0">' +
      '<div style="display:flex;align-items:center;gap:6px">' +
        '<select id="stunFwdEntryDomain" onchange="stunFwdUpdateHint()" style="flex:1;min-width:0">' + optHtml + '</select>' +
        '<span style="font-size:14px;color:#555">:</span>' +
        '<input type="number" id="stunFwdEntryPort" value="' + esc(entryPort) + '" min="1" max="65535" placeholder="固定端口" style="width:110px;flex:0 0 110px">' +
      '</div>' +
      '<div id="stunFwdEntryHint" style="font-size:12px;color:#888;line-height:1.6;margin-top:4px">仅 IPv6 访问生效</div>' +
    '</div></div>' +
    '<div class="form-row" style="' + rowStyle + '"><label class="form-label" style="' + lblStyle + '">内网地址</label><div style="display:flex;align-items:center;gap:6px">' +
      '<input type="text" id="stunFwdTargetHost" value="' + esc(targetHost) + '" placeholder="例如 192.168.1.2" style="flex:1">' +
      '<span style="font-size:14px;color:#555">:</span>' +
      '<input type="number" id="stunFwdTargetPort" value="' + esc(targetPort) + '" min="1" max="65535" placeholder="端口" style="width:110px;flex:0 0 110px">' +
    '</div></div>' +
    '<div style="font-size:12px;color:#888;line-height:1.6;margin:-2px 0 10px 96px">明文 HTTP 自动 301 跳转 HTTPS；外网域名来自已有公网穿透规则，自动使用其 IPv6 中转域名监听固定端口。</div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="stunCloseModal()">取消</button>' +
      '<button class="btn btn-primary" id="stunFwdSaveBtn" onclick="saveStunFwd()">保存</button>' +
    '</div>';
  openModal();
  stunFwdUpdateHint();
}

var _stunFwdSaving = false;
async function saveStunFwd() {
  if (_stunFwdSaving) return;
  var entryDomain = String(($('stunFwdEntryDomain') && $('stunFwdEntryDomain').value) || '').trim();
  var entryPort = parseInt(($('stunFwdEntryPort') && $('stunFwdEntryPort').value) || '0', 10);
  var targetHost = String(($('stunFwdTargetHost') && $('stunFwdTargetHost').value) || '').trim();
  var targetPort = parseInt(($('stunFwdTargetPort') && $('stunFwdTargetPort').value) || '0', 10);
  if (!entryDomain) { showToast('请选择公网穿透规则的外网域名', 'warning'); return; }
  if (!(entryPort >= 1 && entryPort <= 65535)) { showToast('外网固定端口需为 1-65535', 'warning'); return; }
  if (!targetHost) { showToast('请填写内网地址', 'warning'); return; }
  if (!(targetPort >= 1 && targetPort <= 65535)) { showToast('内网端口需为 1-65535', 'warning'); return; }
  var cur = stunFwdEditId ? (stunState.ipv6_forwards || []).find(function (x) { return String(x.id) === String(stunFwdEditId); }) : null;
  var body = {
    remark: ($('stunFwdRemark') && $('stunFwdRemark').value || '').trim(),
    entry_domain: entryDomain,
    entry_port: entryPort,
    target_host: targetHost,
    target_port: targetPort,
    enabled: cur ? !!cur.enabled : true
  };
  var btn = $('stunFwdSaveBtn');
  _stunFwdSaving = true;
  if (btn) { btn.disabled = true; btn.textContent = '保存中...'; }
  try {
    var url = stunFwdEditId ? ('/api/stun/ipv6-forwards/' + encodeURIComponent(stunFwdEditId)) : '/api/stun/ipv6-forwards';
    var method = stunFwdEditId ? 'PUT' : 'POST';
    var d = await api(url, method, body);
    if (d && d.success) {
      showToast(d.message || '已保存', 'success');
      stunCloseModal();
      await refreshStun(false);
      stunLoadLogs(false);
    } else {
      showToast((d && d.message) || '保存失败', 'error', 6000);
    }
  } finally {
    _stunFwdSaving = false;
    if (btn) { btn.disabled = false; btn.textContent = '保存'; }
  }
}

var _stunFwdToggleBusy = false;
async function toggleStunFwd(id) {
  if (_stunFwdToggleBusy) return;
  var f = (stunState.ipv6_forwards || []).find(function (x) { return String(x.id) === String(id); });
  var body = f ? { enabled: !f.enabled } : undefined;
  _stunFwdToggleBusy = true;
  try {
    var d = await api('/api/stun/ipv6-forwards/' + encodeURIComponent(id) + '/toggle', 'POST', body);
    showToast((d && d.message) || (d && d.success ? '已更新' : '操作失败'), d && d.success ? 'success' : 'error');
    if (d && d.success) { await refreshStun(false); await stunLoadLogs(false); }
  } finally {
    _stunFwdToggleBusy = false;
  }
}

var _stunFwdDelBusy = false;
async function deleteStunFwd(id) {
  if (_stunFwdDelBusy) return;
  _stunFwdDelBusy = true;
  try {
    var ok = await confirmAction('确定要删除该应用端口映射规则吗？', { title: '确认删除', okText: '确认删除' });
    if (!ok) return;
    var d = await api('/api/stun/ipv6-forwards/' + encodeURIComponent(id), 'DELETE');
    showToast((d && d.message) || (d && d.success ? '已删除' : '删除失败'), d && d.success ? 'success' : 'error');
    if (d && d.success) {
      stunState.ipv6_forwards = (stunState.ipv6_forwards || []).filter(function (x) { return String(x.id) !== String(id); });
      renderStunForwards();
      refreshStun(false);
      stunLoadLogs(false);
    }
  } finally {
    _stunFwdDelBusy = false;
  }
}

async function stunLoadLogs(showOk) {
  try {
    var d = await api('/api/stun/log');
    var box = $('stunLog');
    if (box && d && d.success) {
      var lines = d.data || [];
      box.textContent = lines.length ? lines.join('\n') : '暂无日志';
      box.scrollTop = box.scrollHeight;
    }
    if (showOk) showToast('✅ 日志刷新成功', 'success');
  } catch (e) {}
}

async function clearStunLogs() {
  var d = await api('/api/stun/log/clear', 'POST');
  if (d && d.success) { showToast('日志已清空', 'success'); stunLoadLogs(false); }
  else showToast((d && d.message) || '清空失败', 'error');
}

// 页面直接以 #stun 打开时, app.js 先执行(此时 stun.js 尚未加载), 这里补一次加载
try {
  if (typeof currentTab !== 'undefined' && currentTab === 'stun') {
    setTimeout(function () { try { stunLoad(); } catch (e) {} }, 0);
  }
} catch (e) {}
