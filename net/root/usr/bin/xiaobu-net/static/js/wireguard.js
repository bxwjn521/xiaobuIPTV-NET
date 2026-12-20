/* 小布的网络设置 - WireGuard 前端(独立文件) */
'use strict';

var wgState = {
  settings: {},
  server: {},
  runtime: {},
  peers: [],
  client_downloads: {},
  ipv6_candidates: [],
  cloudflare_configured: false,
  zone_name: ''
};
var wgBusy = false;
var wgPollTimer = null;
var wgFormDirty = false;
var wgRenderedOnce = false;
var wgQrPeerId = null;
var wgQrConfigs = null;
var wgQrError = '';
var wgVmCandidates = [];
var wgOptLastLoad = 0;
var wgOptLoading = false;
var wgSelectsPopulated = false;
var wgEditingPeerId = null;
var wgDdnsDomains = [];
var wgSort = { key: 'name', dir: 'asc' };

function wgFmtTrim(s) {
  s = String(s);
  return s.indexOf('.') >= 0 ? s.replace(/0+$/, '').replace(/\.$/, '') : s;
}

function wgFmtBytes(n) {
  n = Number(n || 0);
  if (!isFinite(n) || n < 0) n = 0;
  if (n < 1024) return Math.round(n) + 'B';
  var kb = n / 1024;
  if (kb < 512) { // 小于 0.5MB 仍用 KB
    if (kb >= 100) return kb.toFixed(0) + 'KB';
    return wgFmtTrim(kb.toFixed(kb >= 10 ? 1 : 2)) + 'KB';
  }
  var mb = kb / 1024;
  if (mb < 1024) return wgFmtTrim(mb.toFixed(2)) + 'MB';
  var gb = mb / 1024;
  if (gb < 1024) return wgFmtTrim(gb.toFixed(2)) + 'GB';
  return wgFmtTrim((gb / 1024).toFixed(2)) + 'TB';
}

function wgFmtRate(n) {
  return wgFmtBytes(n) + '/s';
}

function wgPad2(n) { return n < 10 ? '0' + n : '' + n; }

function wgFmtDateTime(ts) {
  ts = Number(ts || 0);
  if (!ts) return '-';
  try {
    var d = new Date(ts * 1000);
    return d.getFullYear() + '-' + wgPad2(d.getMonth() + 1) + '-' + wgPad2(d.getDate()) +
      ' ' + wgPad2(d.getHours()) + ':' + wgPad2(d.getMinutes()) + ':' + wgPad2(d.getSeconds());
  } catch (e) { return '-'; }
}

function wgFmtAgo(ts) {
  ts = Number(ts || 0);
  if (!ts) return '';
  var diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 60) return diff + ' 秒前';
  if (diff < 3600) return Math.floor(diff / 60) + ' 分钟前';
  if (diff < 86400) return Math.floor(diff / 3600) + ' 小时前';
  return Math.floor(diff / 86400) + ' 天前';
}

function wgBadge(status) {
  var s = String(status || '');
  var color = '#888', bg = '#f0f0f0';
  if (s === '运行中' || s === '已映射' || s === '在线') { color = '#389e0d'; bg = '#f6ffed'; }
  else if (s.indexOf('异常') >= 0 || s.indexOf('失败') >= 0 || s === '离线') { color = '#cf1322'; bg = '#fff1f0'; }
  else if (s.indexOf('中') >= 0 || s.indexOf('等待') >= 0) { color = '#d46b08'; bg = '#fff7e6'; }
  return '<span style="display:inline-block;padding:2px 8px;border-radius:10px;font-size:12px;color:' + color + ';background:' + bg + '">' + esc(s || '-') + '</span>';
}

function wgCloseModal() {
  var mb = $('modalBox');
  if (mb) mb.style.width = '';
  closeModal();
}

async function refreshWg(showOkToast, lightPoll, okText) {
  if (wgBusy) return;
  wgBusy = true;
  try {
    var d = await api('/api/wg/status');
    if (d && d.success && d.data) {
      wgState = d.data;
      if (lightPoll) {
        // 高频轮询只刷新状态区与客户端列表, 避免每秒重建设置表单/下拉框打断操作
        wgRenderPowerButtons();
        wgRenderRuntime();
        wgRenderPeers();
        wgSyncIpv6SelectValues();
      } else {
        renderWg();
      }
      if (showOkToast) showToast(okText || '✅ WireGuard 状态刷新成功', 'success');
    } else if (showOkToast) {
      showToast((d && d.message) || 'WireGuard 状态刷新失败', 'error');
    }
  } catch (e) {
    if (showOkToast) showToast('WireGuard 刷新失败: ' + e.message, 'error');
  } finally {
    wgBusy = false;
  }
}

async function wgRefreshList() {
  var btn = $('wgListRefreshBtn');
  if (btn) { btn.disabled = true; btn.textContent = '刷新中...'; }
  try {
    for (var i = 0; i < 30 && wgBusy; i++) {
      await new Promise(function (r) { setTimeout(r, 50); });
    }
    await refreshWg(true, true, '列表已刷新');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '刷新'; }
  }
}

function wgLoad() {
  refreshWg(false);
  wgLoadIpv6Options(true);
  wgLoadSortPrefs();
  wgLoadDdnsDomains();
  if (!wgPollTimer) {
    wgPollTimer = setInterval(function () {
      try {
        if (currentTab === 'wg' && !document.hidden) {
          if (!wgBusy) refreshWg(false, true);
          wgLoadIpv6Options(false);
        }
      } catch (e) {}
    }, 1000);
  }
}

async function wgLoadIpv6Options(force) {
  if (wgOptLoading) return;
  if (!force && Date.now() - wgOptLastLoad < 10000) return;
  wgOptLoading = true;
  wgOptLastLoad = Date.now();
  try {
    var c = await api('/api/virtmac/candidates');
    if (c && c.success) {
      wgVmCandidates = c.data || [];
      var ae = document.activeElement;
      if (ae && (ae.id === 'wgDirectIpv6' || ae.id === 'wgDualIpv6')) {
        wgSyncIpv6SelectValues();
      } else {
        wgRenderIpv6Selects(false);
      }
    }
  } catch (e) {
  } finally {
    wgOptLoading = false;
  }
}

function wgSyncIpv6SelectValues() {
  if (wgFormDirty) return;
  var s = wgState.settings || {};
  var rt = wgState.runtime || {};
  function apply(id, val, item) {
    var sel = $(id);
    if (!sel) return;
    val = String(val || '').trim();
    if (!val) return;
    var found = false;
    for (var i = 0; i < sel.options.length; i++) {
      if (sel.options[i].value === val) { found = true; break; }
    }
    if (!found) {
      var opt = document.createElement('option');
      opt.value = val;
      opt.setAttribute('data-item', item || '');
      opt.textContent = '当前: ' + val;
      sel.appendChild(opt);
    }
    if (sel.value !== val) sel.value = val;
  }
  apply('wgDirectIpv6', rt.resolved_direct_ipv6 || s.direct_ipv6 || '', s.direct_ipv6_item || '');
  apply('wgDualIpv6', rt.resolved_dual_ipv6 || s.dual_ipv6 || '', s.dual_ipv6_item || '');
}

function wgIsPublicV6(ip) {
  var s = String(ip || '').trim().toLowerCase();
  if (!s || s.indexOf(':') < 0) return false;
  if (s === '::' || s === '::1') return false;
  if (s.indexOf('fe80') === 0 || s.indexOf('fc') === 0 || s.indexOf('fd') === 0) return false;
  return true;
}

function wgRenderIpv6Selects(force) {
  var s = wgState.settings || {};
  var rt = wgState.runtime || {};
  var selD = $('wgDirectIpv6'), selU = $('wgDualIpv6');
  if (!selD || !selU) return;
  var useServer = force || !wgFormDirty || !wgSelectsPopulated || !wgRenderedOnce;
  var directVal, dualVal;
  if (useServer) {
    directVal = rt.resolved_direct_ipv6 || s.direct_ipv6 || '';
    dualVal = rt.resolved_dual_ipv6 || s.dual_ipv6 || '';
  } else {
    directVal = selD.value || '';
    dualVal = selU.value || '';
  }
  var cands = wgVmCandidates || [];
  var mipIps = {};
  cands.forEach(function (x) {
    if (x && x.source !== 'iface' && x.source !== 'wan' && wgIsPublicV6(x.ipv6)) {
      mipIps[String(x.ipv6).trim().toLowerCase()] = 1;
    }
  });
  var mipOpts = '', ifOpts = '';
  var ifItems = [];
  cands.forEach(function (x) {
    if (!x) return;
    var ip = String(x.ipv6 || '').trim();
    if (!wgIsPublicV6(ip)) return;
    if (x.source === 'iface') {
      if (mipIps[ip.toLowerCase()]) return;
      ifItems.push({ v: ip, t: '(' + (x.iface || '') + ') ' + ip });
    } else if (x.source === 'wan') {
      // WAN 公网地址已由所有接口地址覆盖，与 DDNS 选择框保持一致
    } else {
      var nm = x.remark || x.label || '';
      mipOpts += '<option value="' + esc(ip) + '" data-item="' + esc(x.id || '') + '">(' + esc(nm) + ') ' + esc(ip) + '</option>';
    }
  });
  ifItems.forEach(function (it) {
    ifOpts += '<option value="' + esc(it.v) + '">' + esc(it.t) + '</option>';
  });
  var groups = '';
  if (mipOpts) groups += '<optgroup label="多IPv6条目">' + mipOpts + '</optgroup>';
  if (ifOpts) groups += '<optgroup label="所有接口地址">' + ifOpts + '</optgroup>';
  function fill(sel, val, item) {
    sel.innerHTML = '<option value="">请选择 IPv6 地址</option>' + groups;
    val = String(val || '').trim();
    if (val) {
      var found = false;
      for (var i = 0; i < sel.options.length; i++) {
        if (sel.options[i].value === val) { found = true; break; }
      }
      if (!found) sel.insertAdjacentHTML('beforeend', '<option value="' + esc(val) + '" data-item="' + esc(item || '') + '">当前: ' + esc(val) + '</option>');
    }
    sel.value = val;
  }
  fill(selD, directVal, s.direct_ipv6_item || '');
  fill(selU, dualVal, s.dual_ipv6_item || '');
  if (cands.length) wgSelectsPopulated = true;
}

function wgMainDomain() {
  return String(wgState.zone_name || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
}

function wgDomainPrefix(full, zone) {
  full = String(full || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!full) return '';
  if (!zone) return full;
  if (full === zone) return '';
  if (full.endsWith('.' + zone)) return full.slice(0, -(zone.length + 1));
  return full;
}

function wgComposeDomain(prefix, zone) {
  prefix = String(prefix || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  zone = String(zone || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!zone || !prefix) return '';
  return prefix + '.' + zone;
}

async function wgLoadDdnsDomains() {
  try {
    var d = await api('/api/ddns/records');
    if (d && d.success && d.data) {
      wgDdnsDomains = (d.data || []).map(function (r) {
        return String(r.domain || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
      }).filter(Boolean);
    }
  } catch (e) {}
  wgValidateDomainInputs();
}

function wgDomainConflictWithDDNS(full) {
  var d = String(full || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  return !!d && wgDdnsDomains.indexOf(d) >= 0;
}

function wgValidateDomainInputs() {
  var zone = wgMainDomain();
  var list = [
    { id: 'wgDualDomain', label: '双栈配置网址' },
    { id: 'wgV6Domain', label: '单栈配置网址' }
  ];
  list.forEach(function (it) {
    var el = $(it.id);
    if (!el) return;
    var full = wgComposeDomain(el.value, zone);
    var conflict = !!full && wgDomainConflictWithDDNS(full);
    el.style.borderColor = conflict ? '#ff4d4f' : '';
    el.title = conflict ? (it.label + ' ' + full + ' 已在 DDNS 中使用，请更换子域名') : '';
  });
}

function wgRenderSettings(force) {
  var s = wgState.settings || {};
  var zone = wgMainDomain();
  var dSuf = $('wgDualDomainSuffix'), vSuf = $('wgV6DomainSuffix');
  if (dSuf) {
    dSuf.textContent = zone ? ('.' + zone) : '请先在公网穿透配置 Cloudflare';
    dSuf.className = 'wg-domain-suffix' + (zone ? '' : ' empty');
    dSuf.title = '主域名来自公网穿透的 Cloudflare 接入配置，不可更改';
  }
  if (vSuf) {
    vSuf.textContent = zone ? ('.' + zone) : '请先在公网穿透配置 Cloudflare';
    vSuf.className = 'wg-domain-suffix' + (zone ? '' : ' empty');
    vSuf.title = '主域名来自公网穿透的 Cloudflare 接入配置，不可更改';
  }
  ['wgDualDomain', 'wgV6Domain'].forEach(function (id) {
    var el = $(id);
    if (el) el.disabled = !zone;
  });
  var setVal = function (id, v) {
    var el = $(id);
    if (el && (force || !wgFormDirty)) el.value = (v === undefined || v === null) ? '' : String(v);
  };
  setVal('wgDualDomain', wgDomainPrefix(s.dual_domain || '', zone));
  setVal('wgV6Domain', wgDomainPrefix(s.v6_domain || '', zone));
  setVal('wgPort', s.port || 51820);
  setVal('wgIpv4Cidr', s.ipv4_cidr || '10.66.66.0/24');
  setVal('wgIpv6Cidr', s.ipv6_cidr || 'fd66:66:66::/64');
  setVal('wgDns', s.dns || '');
  setVal('wgAllowedIps', s.allowed_ips || '0.0.0.0/0, ::/0');
  setVal('wgMtu', s.mtu || 1420);
  setVal('wgKeepalive', (s.keepalive === 0 || s.keepalive) ? s.keepalive : 25);
  var pskEl = $('wgPreshared');
  if (pskEl && (force || !wgFormDirty)) pskEl.checked = s.preshared_key_enabled !== false;
  wgRenderIpv6Selects(force);
  wgValidateDomainInputs();
}

function wgRenderRuntime() {
  var rt = wgState.runtime || {};
  var s = wgState.settings || {};
  var srv = wgState.server || {};
  var badge = $('wgStatusBadge');
  if (badge) badge.innerHTML = wgBadge(rt.status || (s.enabled ? '配置中' : '未启用'));
  var info = $('wgAccountInfo');
  if (!info) return;
  var rows = [];
  if (s.dual_domain) {
    var cfText = rt.cf_entry_ready ? '<span style="color:#389e0d">已就绪</span>' : '<span style="color:#d46b08">同步中/未就绪</span>';
    rows.push('双栈配置网址：<b style="color:#555">https://' + esc(s.dual_domain) + '/resolve</b>（' + cfText + '）');
  } else {
    rows.push('双栈配置网址：<span style="color:#d46b08">未配置</span>');
  }
  if (s.v6_domain) {
    var v6Text = rt.v6_dns_ready ? '<span style="color:#389e0d">已就绪</span>' : '<span style="color:#d46b08">同步中/未就绪</span>';
    rows.push('单栈配置网址：<b style="color:#555">' + esc(s.v6_domain) + '</b> → ' + esc(rt.resolved_direct_ipv6 || s.direct_ipv6 || '-') + '（AAAA ' + v6Text + '）');
  } else {
    rows.push('单栈配置网址：<span style="color:#d46b08">未配置</span>');
  }
  if (rt.public_ipv4 && rt.public_port) {
    rows.push('IPv4 公网映射：<b style="color:#389e0d">' + esc(rt.public_ipv4) + ':' + esc(rt.public_port) + '</b>' +
      '（本机 UDP 绑定端口 ' + esc(rt.bind_port || '-') + '，' + esc(rt.natmap_status || '-') + '）');
  } else {
    rows.push('IPv4 公网映射：' + (rt.natmap_status && rt.natmap_status !== '已停止'
      ? '<span style="color:#d46b08">' + esc(rt.natmap_status) + '</span>'
      : '<span style="color:#888">未映射</span>'));
  }
  if (rt.wan_ipv4) rows.push('WAN IPv4：' + esc(rt.wan_ipv4) + (rt.last_change ? ' · 最近映射变更：' + wgFmtDateTime(rt.last_change) : ''));
  if (rt.last_error) rows.push('<span style="color:#cf1322">运行错误：' + esc(rt.last_error) + '</span>');
  info.innerHTML = rows.join('<br>');

  var cfBox = $('wgCloudflareInfo');
  if (cfBox) {
    var cfRows = [];
    if (!wgState.cloudflare_configured) {
      cfRows.push('<span style="color:#d46b08">未配置 Cloudflare 接入</span>');
      cfBox.innerHTML = cfRows.join('<br>');
      return;
    }
    var okHtml = '<span style="color:#389e0d">已就绪</span>';
    var waitHtml = '<span style="color:#d46b08">同步中/未就绪</span>';
    var noneHtml = '<span style="color:#888">未配置</span>';
    var dualReady = !!(s.dual_domain && rt.cf_entry_ready && rt.cf_entry_domain === s.dual_domain);
    var v6Ready = !!(s.v6_domain && rt.v6_dns_ready);
    cfRows.push('主域名：<b style="color:#555">' + esc(wgState.zone_name || '-') + '</b>');
    cfRows.push('双栈入口（Worker/DNS/路由）：' + (s.dual_domain ? (dualReady ? okHtml : waitHtml) : noneHtml));
    cfRows.push('单栈解析（AAAA）：' + (s.v6_domain ? (v6Ready ? okHtml : waitHtml) : noneHtml));
    if (rt.cf_last_sync) cfRows.push('最近同步：' + esc(wgFmtDateTime(rt.cf_last_sync)));
    if (rt.cf_error) cfRows.push('<span style="color:#cf1322">Cloudflare 错误：' + esc(rt.cf_error) + '</span>');
    if (rt.kv_error) cfRows.push('<span style="color:#cf1322">同步错误：' + esc(rt.kv_error) + '</span>');
    cfBox.innerHTML = cfRows.join('<br>');
  }
}

function wgPeerStatusRank(p) {
  if (p.enabled === false) return 2;
  return !!p.online ? 0 : 1;
}

function wgCmpPeerName(a, b, dir) {
  var sa = String(a || ''), sb = String(b || '');
  if (typeof cmpGroupKey === 'function') return cmpGroupKey(sa, sb, dir);
  var la = sa.toLowerCase(), lb = sb.toLowerCase();
  if (la === lb) return sa.length - sb.length;
  return (la < lb ? -1 : 1) * (dir === 'desc' ? -1 : 1);
}

var WG_SORT_KEYS = ['name', 'status', 'total', 'last', 'rate', 'lastconn'];

function wgUpdateSortArrows() {
  var map = {
    name: 'wgSortName', status: 'wgSortStatus', total: 'wgSortTotal',
    last: 'wgSortLast', rate: 'wgSortRate', lastconn: 'wgSortLastConn'
  };
  Object.keys(map).forEach(function (k) {
    var el = $(map[k]);
    if (el) el.textContent = wgSort.key === k ? (wgSort.dir === 'asc' ? '▾' : '▴') : '▾';
  });
}

function wgSaveSortPrefs() {
  var body = {
    ddns_key: (typeof uiSortDDNS !== 'undefined' ? uiSortDDNS.key : 'domain'),
    ddns_dir: (typeof uiSortDDNS !== 'undefined' ? uiSortDDNS.dir : 'asc'),
    portmap_key: (typeof uiSortPM !== 'undefined' ? uiSortPM.key : 'addr'),
    portmap_dir: (typeof uiSortPM !== 'undefined' ? uiSortPM.dir : 'asc'),
    wg_key: wgSort.key,
    wg_dir: wgSort.dir
  };
  api('/api/multiipv6/ui-sort', 'POST', body).catch(function () {});
}

async function wgLoadSortPrefs() {
  try {
    var d = await api('/api/multiipv6/ui-sort');
    if (d && d.success && d.data && d.data.wg) {
      var key = WG_SORT_KEYS.indexOf(d.data.wg.key) >= 0 ? d.data.wg.key : 'name';
      wgSort = { key: key, dir: d.data.wg.dir === 'desc' ? 'desc' : 'asc' };
    }
  } catch (e) {}
  wgUpdateSortArrows();
  wgRenderPeers();
}

function toggleWgSort(key) {
  if (WG_SORT_KEYS.indexOf(key) < 0) key = 'name';
  if (wgSort.key === key) {
    wgSort.dir = wgSort.dir === 'asc' ? 'desc' : 'asc';
  } else {
    wgSort.key = key;
    wgSort.dir = 'asc';
  }
  wgUpdateSortArrows();
  wgRenderPeers();
  wgSaveSortPrefs();
}

function wgRenderPeers(force) {
  var body = $('wgPeerBody');
  if (!body) return;
  if (wgEditingPeerId && !force) return;
  var peers = (wgState.peers || []).slice();
  if (!peers.length) {
    body.innerHTML = '<tr><td colspan="8" style="text-align:center;color:#888;height:72px;vertical-align:middle">暂无客户端配置，点击「添加客户端配置」生成</td></tr>';
    return;
  }
  function wgCmpNum(a, b) {
    var d = Number(a || 0) - Number(b || 0);
    if (d === 0) return 0;
    return d * (wgSort.dir === 'desc' ? -1 : 1);
  }
  if (wgSort.key === 'name') {
    peers.sort(function (a, b) { return wgCmpPeerName(a.name || '', b.name || '', wgSort.dir); });
  } else if (wgSort.key === 'status') {
    peers.sort(function (a, b) {
      var ra = wgPeerStatusRank(a), rb = wgPeerStatusRank(b);
      if (ra !== rb) return (ra - rb) * (wgSort.dir === 'desc' ? -1 : 1);
      return 0;
    });
  } else if (wgSort.key === 'total') {
    peers.sort(function (a, b) { return wgCmpNum((Number(a.tx_total) || 0) + (Number(a.rx_total) || 0), (Number(b.tx_total) || 0) + (Number(b.rx_total) || 0)); });
  } else if (wgSort.key === 'last') {
    peers.sort(function (a, b) { return wgCmpNum((Number(a.tx) || 0) + (Number(a.rx) || 0), (Number(b.tx) || 0) + (Number(b.rx) || 0)); });
  } else if (wgSort.key === 'rate') {
    peers.sort(function (a, b) { return wgCmpNum((Number(a.tx_rate) || 0) + (Number(a.rx_rate) || 0), (Number(b.tx_rate) || 0) + (Number(b.rx_rate) || 0)); });
  } else if (wgSort.key === 'lastconn') {
    peers.sort(function (a, b) { return wgCmpNum(a.last_handshake || 0, b.last_handshake || 0); });
  }
  var now = Math.floor(Date.now() / 1000);
  var html = '';
  peers.forEach(function (p) {
    var enabled = p.enabled !== false;
    var hs = Number(p.last_handshake || 0);
    var online = enabled && !!p.online;
    var dotClass = !enabled ? 'disabled' : (online ? 'online' : 'offline');
    var dotTitle = (!enabled ? '已禁用，点击启用' : (online ? '在线，点击禁用' : '离线，点击禁用'));
    var connFam = (online && (p.conn_family === 'v4' || p.conn_family === 'v6')) ? p.conn_family : '';
    var connHtml = connFam
      ? '<div class="wg-conn-family ' + connFam + '">' + (connFam === 'v4' ? 'IPv4' : 'IPv6') + '</div>'
      : '';
    var lastHtml = hs > 0
      ? (esc(wgFmtDateTime(hs)) + '<div style="font-size:11px;color:#999;margin-top:2px">' + esc(wgFmtAgo(hs)) + '</div>')
      : '<span style="color:#999">从未连接</span>';
    var addrHtml = '<div style="font-family:monospace;font-size:12px;line-height:1.6">' +
      '<div>' + esc(p.address_v4 || '-') + '</div><div>' + esc(p.address_v6 || '-') + '</div></div>';
    var lastFlow = '<div style="font-size:12px;line-height:1.6"><div>↓ 下行 ' + esc(wgFmtBytes(p.tx)) + '</div><div>↑ 上行 ' + esc(wgFmtBytes(p.rx)) + '</div></div>';
    var totalFlow = '<div style="font-size:12px;line-height:1.6"><div>↓ 下行 ' + esc(wgFmtBytes(p.tx_total)) + '</div><div>↑ 上行 ' + esc(wgFmtBytes(p.rx_total)) + '</div></div>';
    var realFlow = '<div style="font-size:12px;line-height:1.6"><div>↓ 下行 ' + esc(wgFmtRate(p.tx_rate)) + '</div><div>↑ 上行 ' + esc(wgFmtRate(p.rx_rate)) + '</div></div>';
    var nameCell = '';
    if (wgEditingPeerId === String(p.id)) {
      nameCell = '<input id="wgPeerNameInput" type="text" maxlength="64" value="' + esc(p.name || '') + '" style="width:100%;padding:4px 6px;font-size:12px;border:1px solid #91caff;border-radius:4px" onkeydown="wgPeerNameKey(event,\'' + esc(p.id) + '\')">' +
        '<div style="display:flex;gap:4px;margin-top:4px;justify-content:center">' +
          '<button class="btn btn-primary btn-sm" onclick="wgSavePeerName(\'' + esc(p.id) + '\')">保存</button>' +
          '<button class="btn btn-sm" onclick="wgCancelRenamePeer()">取消</button>' +
        '</div>';
    } else {
      nameCell = '<div style="font-weight:600;color:#333;cursor:pointer;line-height:1.5" onclick="wgStartRenamePeer(\'' + esc(p.id) + '\')" title="点击修改名称">' + esc(p.name || '-') + ' <span style="font-size:11px;color:#aaa">✎</span></div>' +
        (p.note ? '<div style="font-size:11px;color:#999;margin-top:2px">' + esc(p.note) + '</div>' : '');
    }
    var toggleBtn = enabled
      ? '<button class="wg-power-btn sm disable" onclick="wgTogglePeer(\'' + esc(p.id) + '\')">禁用</button>'
      : '<button class="wg-power-btn sm enable" onclick="wgTogglePeer(\'' + esc(p.id) + '\')">启用</button>';
    html += '<tr>' +
      '<td>' + nameCell + '</td>' +
      '<td>' + addrHtml + '</td>' +
      '<td>' + totalFlow + '</td>' +
      '<td>' + lastFlow + '</td>' +
      '<td>' + realFlow + '</td>' +
      '<td>' + lastHtml + '</td>' +
      '<td><span class="wg-dot ' + dotClass + '" onclick="wgTogglePeer(\'' + esc(p.id) + '\')" title="' + esc(dotTitle) + '"></span>' + connHtml + '</td>' +
      '<td>' +
        '<button class="btn btn-primary btn-sm" onclick="wgOpenQrModal(\'' + esc(p.id) + '\')">二维码</button>' +
        '<button class="btn btn-success btn-sm" onclick="wgOpenDownloadModal(\'' + esc(p.id) + '\')">下载</button>' +
        '<button class="btn btn-primary btn-sm" onclick="wgOpenConfigModal(\'' + esc(p.id) + '\')">编辑</button>' +
        toggleBtn +
        '<button class="btn btn-danger btn-sm" onclick="wgDeletePeer(\'' + esc(p.id) + '\')">删除</button>' +
      '</td>' +
    '</tr>';
  });
  body.innerHTML = html;
}

function wgStartRenamePeer(pid) {
  wgEditingPeerId = String(pid);
  wgRenderPeers(true);
  setTimeout(function () {
    var el = $('wgPeerNameInput');
    if (el) { el.focus(); try { el.select(); } catch (e) {} }
  }, 50);
}

function wgCancelRenamePeer() {
  wgEditingPeerId = null;
  wgRenderPeers(true);
}

function wgPeerNameKey(ev, pid) {
  if (ev.key === 'Enter') {
    ev.preventDefault();
    wgSavePeerName(pid);
  } else if (ev.key === 'Escape') {
    ev.preventDefault();
    wgCancelRenamePeer();
  }
}

async function wgSavePeerName(pid) {
  var el = $('wgPeerNameInput');
  var name = String((el && el.value) || '').trim();
  if (!name) { showToast('名称不能为空', 'warning'); return; }
  var d = await api('/api/wg/peers/' + encodeURIComponent(pid), 'PUT', { name: name });
  if (d && d.success) {
    wgEditingPeerId = null;
    showToast('名称已保存', 'success');
    await refreshWg(false);
  } else {
    showToast((d && d.message) || '修改失败', 'error', 7000);
  }
}

async function wgTogglePeer(pid) {
  var p = (wgState.peers || []).find(function (x) { return String(x.id) === String(pid); });
  if (!p) return;
  var target = p.enabled === false;
  var d = await api('/api/wg/peers/' + encodeURIComponent(pid), 'PUT', { enabled: target });
  showToast((d && d.message) || (d && d.success ? (target ? '已启用' : '已禁用') : '操作失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) await refreshWg(false);
}

function wgRenderPowerButtons() {
  var enabled = !!((wgState.settings || {}).enabled);
  var b = $('wgPowerBtn');
  if (!b) return;
  b.className = 'wg-power-btn ' + (enabled ? 'disable' : 'enable');
  b.textContent = enabled ? '禁用' : '启用';
  b.setAttribute('aria-pressed', enabled ? 'true' : 'false');
  b.title = enabled ? '点击禁用 WireGuard' : '点击启用 WireGuard';
}

function wgToggleEnabled() {
  var enabled = !!((wgState.settings || {}).enabled);
  return wgSetEnabled(!enabled);
}

function wgPromptCloudflareConfig() {
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '460px';
  $('modalBox').innerHTML =
    '<h4>需要先配置 Cloudflare</h4>' +
    '<div style="font-size:13px;color:#555;line-height:1.8">启用 WireGuard 前，请先在「IPV4公网穿透」中完成 Cloudflare 接入配置（区域 ID 与 API Token）。</div>' +
    '<div class="modal-actions">' +
      '<button class="btn btn-primary" onclick="wgGoCloudflareConfig()">前往配置</button>' +
    '</div>';
  openModal();
}

function wgGoCloudflareConfig() {
  try { wgCloseModal(); } catch (e) {}
  try { history.replaceState(null, '', '#stun'); } catch (e) {}
  if (typeof switchTab === 'function') switchTab('stun');
  var opened = false;
  function openCfModal() {
    if (opened) return;
    opened = true;
    try {
      if (typeof stunOpenCfModal === 'function') stunOpenCfModal();
    } catch (e) {}
  }
  setTimeout(function () {
    try {
      if (typeof refreshStun === 'function') {
        Promise.resolve(refreshStun(false)).then(openCfModal, openCfModal);
      } else {
        openCfModal();
      }
    } catch (e) { openCfModal(); }
    // 防止刷新接口异常/超时导致弹窗不打开
    setTimeout(openCfModal, 800);
  }, 200);
}

function renderWg() {
  wgRenderSettings(!wgRenderedOnce);
  wgRenderedOnce = true;
  wgRenderPowerButtons();
  wgRenderRuntime();
  wgRenderPeers();
}

function wgSelectedOptionItem(id) {
  var el = $(id);
  if (!el) return '';
  var opt = el.options[el.selectedIndex];
  return opt ? (opt.getAttribute('data-item') || '') : '';
}

function wgCollectSettings() {
  var port = parseInt(($('wgPort') && $('wgPort').value) || '0', 10);
  var mtu = parseInt(($('wgMtu') && $('wgMtu').value) || '0', 10);
  var kaRaw = ($('wgKeepalive') && $('wgKeepalive').value) || '0';
  var keepalive = parseInt(kaRaw, 10);
  if (isNaN(keepalive)) keepalive = 0;
  var zone = wgMainDomain();
  return {
    enabled: !!((wgState.settings || {}).enabled),
    dual_domain: wgComposeDomain(($('wgDualDomain') && $('wgDualDomain').value) || '', zone),
    v6_domain: wgComposeDomain(($('wgV6Domain') && $('wgV6Domain').value) || '', zone),
    direct_ipv6: String(($('wgDirectIpv6') && $('wgDirectIpv6').value) || '').trim(),
    dual_ipv6: String(($('wgDualIpv6') && $('wgDualIpv6').value) || '').trim(),
    direct_ipv6_item: wgSelectedOptionItem('wgDirectIpv6'),
    dual_ipv6_item: wgSelectedOptionItem('wgDualIpv6'),
    port: port,
    mtu: mtu,
    ipv4_cidr: String(($('wgIpv4Cidr') && $('wgIpv4Cidr').value) || '').trim(),
    ipv6_cidr: String(($('wgIpv6Cidr') && $('wgIpv6Cidr').value) || '').trim(),
    dns: String(($('wgDns') && $('wgDns').value) || '').trim(),
    allowed_ips: String(($('wgAllowedIps') && $('wgAllowedIps').value) || '').trim(),
    keepalive: keepalive,
    preshared_key_enabled: !!($('wgPreshared') && $('wgPreshared').checked)
  };
}

async function wgSetEnabled(target) {
  target = !!target;
  var s = wgState.settings || {};
  if (!!s.enabled === target) return;
  // 公网映射里未配置好 Cloudflare 时禁止启用, 弹窗提示并自动跳转配置页
  if (target && !wgState.cloudflare_configured) {
    wgPromptCloudflareConfig();
    return;
  }
  var btn = $('wgPowerBtn');
  if (btn) {
    btn.disabled = true;
    btn.textContent = target ? '启用中...' : '禁用中...';
  }
  var body = {
    enabled: target,
    dual_domain: s.dual_domain || '',
    v6_domain: s.v6_domain || '',
    direct_ipv6: s.direct_ipv6 || '',
    dual_ipv6: s.dual_ipv6 || '',
    direct_ipv6_item: s.direct_ipv6_item || '',
    dual_ipv6_item: s.dual_ipv6_item || '',
    port: s.port || 51820,
    mtu: s.mtu || 1420,
    ipv4_cidr: s.ipv4_cidr || '10.66.66.0/24',
    ipv6_cidr: s.ipv6_cidr || 'fd66:66:66::/64',
    dns: s.dns || '',
    allowed_ips: s.allowed_ips || '0.0.0.0/0, ::/0',
    keepalive: (s.keepalive === 0 || s.keepalive) ? s.keepalive : 25,
    preshared_key_enabled: s.preshared_key_enabled !== false
  };
  try {
    var d = await api('/api/wg/settings', 'POST', body);
    if (d && d.success) {
      showToast(d.message || (target ? '已启用' : '已禁用'), 'success');
      await refreshWg(false);
    } else {
      var errMsg = (d && d.message) || (target ? '启用失败' : '禁用失败');
      if (target && /Cloudflare|IPV4公网穿透/.test(errMsg) && /未配置|请先在/.test(errMsg)) {
        await refreshWg(false);
        wgPromptCloudflareConfig();
        return;
      }
      showToast(errMsg, 'error', 7000);
      await refreshWg(false);
    }
  } finally {
    if (btn) btn.disabled = false;
    wgRenderPowerButtons();
  }
}

async function wgSaveSettings() {
  var body = wgCollectSettings();
  if (!(body.port >= 1 && body.port <= 65535)) { showToast('监听端口需为 1-65535', 'warning'); return; }
  if (!(body.mtu >= 576 && body.mtu <= 9000)) { showToast('MTU 建议在 576-9000 之间', 'warning'); return; }
  if (!body.ipv4_cidr || !body.ipv6_cidr) { showToast('请填写 IPv4 / IPv6 隧道 CIDR', 'warning'); return; }
  if (!body.allowed_ips) { showToast('请填写允许的 IP', 'warning'); return; }
  if (!wgMainDomain()) {
    showToast('请先在 IPV4公网穿透 配置 Cloudflare 接入（主域名从 Cloudflare 自动获取）', 'warning');
    return;
  }
  var dPrefix = String(($('wgDualDomain') && $('wgDualDomain').value) || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  var vPrefix = String(($('wgV6Domain') && $('wgV6Domain').value) || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  var pRe = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;
  if (body.dual_domain && !pRe.test(dPrefix)) { showToast('双栈配置网址前缀格式无效', 'warning'); return; }
  if (body.v6_domain && !pRe.test(vPrefix)) { showToast('单栈配置网址前缀格式无效', 'warning'); return; }
  if (body.dual_domain && wgDomainConflictWithDDNS(body.dual_domain)) {
    showToast('双栈配置网址 ' + body.dual_domain + ' 已在 DDNS 中使用，请更换子域名', 'error', 7000); return;
  }
  if (body.v6_domain && wgDomainConflictWithDDNS(body.v6_domain)) {
    showToast('单栈配置网址 ' + body.v6_domain + ' 已在 DDNS 中使用，请更换子域名', 'error', 7000); return;
  }
  if (body.enabled) {
    if (!dPrefix) { showToast('启用 WireGuard 前请填写双栈配置网址前缀', 'warning'); return; }
    if (!vPrefix) { showToast('启用 WireGuard 前请填写 IPv6 单栈配置网址前缀', 'warning'); return; }
    if (dPrefix === vPrefix) { showToast('双栈配置网址和 IPv6 单栈配置网址前缀不能相同', 'warning'); return; }
    if (!body.direct_ipv6 || !body.dual_ipv6) { showToast('启用 WireGuard 前请选择两个 IPv6 绑定地址', 'warning'); return; }
  }
  var btn = $('wgSaveBtn');
  if (btn) { btn.disabled = true; btn.textContent = '保存中...'; }
  try {
    var d = await api('/api/wg/settings', 'POST', body);
    if (d && d.success) {
      showToast(d.message || '已保存并生效', 'success', 5000);
      wgFormDirty = false;
      await refreshWg(false);
    } else {
      var msg = (d && d.message) || '保存失败';
      showToast(msg, 'error', 7000);
      if (msg.indexOf('已保存') >= 0) {
        wgFormDirty = false;
        await refreshWg(false);
      }
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '保存'; }
  }
}

function wgResetState() {
  wgState = {
    settings: {},
    server: {},
    runtime: {},
    peers: [],
    client_downloads: {},
    ipv6_candidates: [],
    cloudflare_configured: false,
    zone_name: ''
  };
  wgVmCandidates = [];
  wgOptLastLoad = 0;
  wgOptLoading = false;
  wgFormDirty = false;
  wgRenderedOnce = false;
  wgSelectsPopulated = false;
  wgEditingPeerId = null;
}

async function wgRefreshStatus() {
  var btn = $('wgRefreshBtn');
  if (btn) { btn.disabled = true; btn.textContent = '刷新中...'; }
  wgBusy = true;
  try {
    var d = await api('/api/wg/refresh', 'POST');
    // 全部从前端到后端重新获取最新参数
    wgResetState();
    wgBusy = false;
    await refreshWg(false);
    await wgLoadIpv6Options(true);
    await wgLoadDdnsDomains();
    if (d && d.success) {
      showToast(d.message || '已刷新：单栈 IPv6 DDNS、双栈打洞与 Cloudflare 数据', 'success', 5000);
    } else {
      showToast((d && d.message) || '刷新失败', 'error', 7000);
    }
  } finally {
    wgBusy = false;
    if (btn) { btn.disabled = false; btn.textContent = '刷新状态'; }
  }
}

function wgOpenAddPeer() {
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '460px';
  $('modalBox').innerHTML =
    '<h4>添加客户端配置</h4>' +
    '<div style="font-size:12px;color:#888;line-height:1.6;margin-bottom:10px">客户端配置统一生成一份：原版 WireGuard 按标准 Endpoint 走 IPv6 直连；专用版识别双栈标记后向云端查询，IPv6 优先、失败回退 IPv4 打洞。</div>' +
    '<div class="form-row" style="grid-template-columns:64px 1fr"><label class="form-label">名称</label><input type="text" id="wgNewPeerName" placeholder="输入名称，例如 手机、家里电脑" maxlength="64" onkeydown="wgNewPeerNameKey(event)"></div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="wgCloseModal()">取消</button>' +
      '<button class="btn btn-primary" id="wgCreatePeerBtn" onclick="wgCreatePeer()">创建</button>' +
    '</div>';
  openModal();
  setTimeout(function () { var el = $('wgNewPeerName'); if (el) el.focus(); }, 50);
}

function wgNewPeerNameKey(ev) {
  if (ev.key === 'Enter') {
    ev.preventDefault();
    wgCreatePeer();
  }
}

async function wgCreatePeer() {
  var nameEl = $('wgNewPeerName');
  var name = String((nameEl && nameEl.value) || '').trim();
  if (!name) { showToast('请输入名称', 'warning'); return; }
  var btn = $('wgCreatePeerBtn');
  if (btn) { btn.disabled = true; btn.textContent = '创建中...'; }
  try {
    var d = await api('/api/wg/peers', 'POST', { name: name });
    if (d && d.success) {
      showToast(d.message || '已添加配置', 'success');
      wgCloseModal();
      await refreshWg(false);
    } else {
      showToast((d && d.message) || '添加失败', 'error', 7000);
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '创建'; }
  }
}

async function wgDeletePeer(pid) {
  var peer = (wgState.peers || []).find(function (x) { return String(x.id) === String(pid); });
  var name = peer ? (peer.name || pid) : pid;
  var ok = await confirmAction('确定要删除客户端配置「' + esc(name) + '」吗？删除后该客户端的密钥和隧道地址将失效。', { title: '确认删除', okText: '确认删除' });
  if (!ok) return;
  var d = await api('/api/wg/peers/' + encodeURIComponent(pid), 'DELETE');
  showToast((d && d.message) || (d && d.success ? '已删除' : '删除失败'), d && d.success ? 'success' : 'error');
  if (d && d.success) await refreshWg(false);
}

function wgOpenClientModal(kind) {
  var isApk = kind === 'apk';
  var d = wgState.client_downloads || {};
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = isApk ? '580px' : '620px';
  function item(key, title, desc, fallbackFile) {
    var x = d[key] || {};
    var fname = x.name || fallbackFile;
    var btn = '';
    if (x.available) {
      btn = '<a class="btn btn-primary" href="' + esc(x.url) + '" download="' + esc(fname) + '" style="text-decoration:none">⤓ 下载 ' + esc(title) + '（' + wgFmtBytes(x.size) + '）</a>';
    } else {
      btn = '<button class="btn" disabled title="请将文件放到 static/wg/' + esc(fname) + '" style="opacity:.55;cursor:not-allowed">⤓ 下载 ' + esc(title) + '（待构建/未放入）</button>';
    }
    return '<div style="border:1px solid #e0e0e0;border-radius:8px;padding:12px 14px;background:#fafbfc">' +
      '<div style="font-size:14px;font-weight:600;margin-bottom:4px">' + esc(title) + '</div>' +
      '<div style="font-size:12px;color:#888;line-height:1.6;margin-bottom:10px">' + esc(desc) + '</div>' + btn + '</div>';
  }
  function archBtn(key, label, fallbackFile) {
    var x = d[key] || {};
    var fname = x.name || fallbackFile;
    var btnStyle = 'display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;width:100%;min-height:54px;padding:8px 6px;box-sizing:border-box;line-height:1.35;text-align:center;text-decoration:none;white-space:nowrap';
    if (x.available) {
      return '<a class="btn btn-primary" href="' + esc(x.url) + '" download="' + esc(fname) + '" style="' + btnStyle + '" title="' + esc(fname) + '">' +
        '<span style="font-weight:600;font-size:13px">⤓ ' + esc(label) + '</span>' +
        '<span style="font-size:11px;font-weight:400;opacity:.85">' + wgFmtBytes(x.size) + '</span></a>';
    }
    return '<button class="btn" disabled title="请将文件放到 static/wg/' + esc(fname) + '" style="' + btnStyle + ';opacity:.55;cursor:not-allowed">' +
      '<span style="font-weight:600;font-size:13px">⤓ ' + esc(label) + '</span>' +
      '<span style="font-size:11px;font-weight:400;opacity:.85">待构建/未放入</span></button>';
  }
  function archGrid(buttons) {
    return '<div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px">' + buttons + '</div>';
  }
  var dedicatedHtml = isApk
    ? item('apk', '专用版 APK', '识别双栈标记后向云端查询端点，IPv6 直连优先，失败自动回退 IPv4 打洞；无标记配置按原版逻辑连接', 'xiaobu-wireguard.apk')
    : '<div style="border:1px solid #d6e4ff;border-radius:10px;padding:14px 16px;background:linear-gradient(180deg,#f8fbff,#fafbfc)">' +
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">' +
          '<span style="font-size:14px;font-weight:600">专用版 EXE</span>' +
          '<span style="font-size:11px;font-weight:500;color:#1677ff;background:#e6f4ff;border-radius:9px;padding:1px 8px">双栈 / IPv4 回退</span>' +
        '</div>' +
        '<div style="font-size:12px;color:#777;line-height:1.7;margin-bottom:12px">识别 <code># xiaobu-dual</code> 后向云端查询端点，IPv6 直连优先，失败自动回退 IPv4 打洞；无标记配置按原版逻辑连接。请按系统架构选择：</div>' +
        archGrid(
          archBtn('exe', 'amd64 / x64', 'xiaobu-wireguard.exe') +
          archBtn('exe_arm64', 'arm64', 'xiaobu-wireguard-arm64.exe') +
          archBtn('exe_x86', 'x86 / 32 位', 'xiaobu-wireguard-x86.exe')
        ) +
      '</div>';
  var officialHtml = isApk
    ? item('official_apk', '原版 APK', '忽略注释，按标准 Endpoint 走 IPv6 直连（客户端网络需支持 IPv6）', 'wireguard-official.apk')
    : '<div style="border:1px solid #e5e7eb;border-radius:10px;padding:14px 16px;background:#fafbfc">' +
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">' +
          '<span style="font-size:14px;font-weight:600">原版 MSI 安装包</span>' +
          '<span style="font-size:11px;font-weight:500;color:#666;background:#eef1f5;border-radius:9px;padding:1px 8px">官方原版</span>' +
        '</div>' +
        '<div style="font-size:12px;color:#777;line-height:1.7;margin-bottom:12px">官方原版 Windows 离线安装包，忽略注释，按标准 Endpoint 走 IPv6 直连（客户端网络需支持 IPv6）。请按系统架构选择：</div>' +
        archGrid(
          archBtn('official_msi_amd64', 'amd64 / x64', 'wireguard-official-amd64.msi') +
          archBtn('official_msi_arm64', 'arm64', 'wireguard-official-arm64.msi') +
          archBtn('official_msi_x86', 'x86 / 32 位', 'wireguard-official-x86.msi')
        ) +
      '</div>';
  $('modalBox').innerHTML =
    '<h4>下载' + (isApk ? '安卓 APK' : ' Windows 客户端') + '</h4>' +
    '<div style="display:flex;flex-direction:column;gap:12px;margin-bottom:10px">' +
      dedicatedHtml +
      officialHtml +
    '</div>' +
    '<div class="modal-actions"><button class="btn" onclick="wgCloseModal()">关闭</button></div>';
  openModal();
}

function wgOpenDownloadModal(pid) {
  var peer = (wgState.peers || []).find(function (x) { return String(x.id) === String(pid); });
  if (!peer) return;
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '580px';
  var idq = encodeURIComponent(pid);
  $('modalBox').innerHTML =
    '<h4>下载配置 - ' + esc(peer.name || '') + '</h4>' +
    '<div style="margin-bottom:8px">' +
      '<div style="border:1px solid #e0e0e0;border-radius:8px;padding:12px 14px;background:#fafbfc">' +
        '<div style="font-size:14px;font-weight:600;margin-bottom:4px">统一客户端配置（一份配置通用）</div>' +
        '<div style="font-size:12px;color:#888;line-height:1.7;margin-bottom:10px">' +
          '<b>原版 WireGuard</b>：忽略顶部注释，按标准 Endpoint 走 IPv6 直连（客户端网络需支持 IPv6）。<br>' +
          '<b>专用版</b>：识别 <code># xiaobu-dual</code> 双栈标记后，忽略标准 Endpoint 的地址和端口，向云端查询当前端点，IPv6 直连优先，失败自动回退 IPv4 打洞。' +
        '</div>' +
        '<a class="btn btn-primary" href="/api/wg/peers/' + idq + '/config" download style="text-decoration:none">⤓ 下载 .conf</a>' +
      '</div>' +
    '</div>' +
    '<div class="modal-actions"><button class="btn" onclick="wgCloseModal()">关闭</button></div>';
  openModal();
}

function wgDownloadConfig(pid) {
  var a = document.createElement('a');
  a.href = '/api/wg/peers/' + encodeURIComponent(pid) + '/config';
  a.download = '';
  document.body.appendChild(a);
  a.click();
  setTimeout(function () { try { a.remove(); } catch (e) {} }, 200);
}

async function wgOpenConfigModal(pid) {
  var peer = (wgState.peers || []).find(function (x) { return String(x.id) === String(pid); });
  if (!peer) return;
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '640px';
  $('modalBox').innerHTML =
    '<h4>编辑配置 - ' + esc(peer.name || '') + '</h4>' +
    '<div style="margin-bottom:10px">' +
      '<textarea id="wgConfigText" readonly wrap="off" placeholder="加载配置中..." style="width:100%;height:330px;box-sizing:border-box;padding:10px;border:1px solid var(--border);border-radius:8px;font-family:monospace;font-size:12px;line-height:1.6;background:#fafbfc;color:#333;resize:vertical;white-space:pre;overflow:auto"></textarea>' +
    '</div>' +
    '<div id="wgConfigHint" style="font-size:12px;color:#888;line-height:1.6;margin-bottom:10px">此文本包含客户端私钥和预共享密钥，请勿泄露给他人。顶部注释 <code># xiaobu-dual</code> 供专用版识别双栈，原版会自动忽略。</div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="wgCloseModal()">关闭</button>' +
      '<button class="btn btn-primary" id="wgConfigCopyBtn" onclick="wgCopyConfigText()" disabled style="opacity:.5">复制配置</button>' +
    '</div>';
  openModal();
  try {
    var d = await api('/api/wg/peers/' + encodeURIComponent(pid) + '/configs');
    var text = (d && d.success && d.data && d.data.config) || '';
    var ta = $('wgConfigText'), copyBtn = $('wgConfigCopyBtn'), hint = $('wgConfigHint');
    if (!ta) return;
    if (!text) {
      var err = (d && d.message) || '生成配置失败';
      ta.placeholder = err;
      if (hint) { hint.style.color = '#cf1322'; hint.textContent = err; }
      return;
    }
    ta.value = text;
    if (copyBtn) { copyBtn.disabled = false; copyBtn.style.opacity = ''; }
  } catch (e) {
    var ta2 = $('wgConfigText'), hint2 = $('wgConfigHint');
    var msg = e.message || String(e);
    if (ta2) ta2.placeholder = '加载失败: ' + msg;
    if (hint2) { hint2.style.color = '#cf1322'; hint2.textContent = '加载失败: ' + msg; }
  }
}

async function wgCopyConfigText() {
  var ta = $('wgConfigText');
  if (!ta || !ta.value) { showToast('没有可复制的配置文本', 'warning'); return; }
  var ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(ta.value);
      ok = true;
    }
  } catch (e) {}
  if (!ok) {
    try {
      ta.focus();
      ta.select();
      ta.setSelectionRange(0, ta.value.length);
      ok = document.execCommand('copy');
    } catch (e) {}
  }
  if (ok) showToast('配置已复制', 'success');
  else showToast('复制失败，请手动全选文本复制', 'warning');
}

async function wgOpenQrModal(pid) {
  var peer = (wgState.peers || []).find(function (x) { return String(x.id) === String(pid); });
  if (!peer) return;
  wgQrPeerId = pid;
  wgQrConfigs = '';
  wgQrError = '';
  _noClickClose = true;
  var mb = $('modalBox');
  if (mb) mb.style.width = '600px';
  $('modalBox').innerHTML =
    '<h4>配置二维码 - ' + esc(peer.name || '') + '</h4>' +
    '<div id="wgQrHint" style="font-size:12px;color:#888;line-height:1.6;margin-bottom:10px"></div>' +
    '<div style="display:flex;justify-content:center;margin-bottom:10px">' +
      '<div id="wgQrBox" style="background:#fff;padding:10px;border:1px solid #e0e0e0;border-radius:8px;width:372px;height:372px;max-width:100%;display:flex;align-items:center;justify-content:center;font-size:13px;color:#888">加载配置中...</div>' +
    '</div>' +
    '<div id="wgQrEndpoint" style="font-size:12px;color:#666;line-height:1.7;margin-bottom:10px;word-break:break-all"></div>' +
    '<div class="modal-actions">' +
      '<button class="btn" onclick="wgCloseModal()">关闭</button>' +
      '<button class="btn btn-primary" id="wgQrDownloadBtn" onclick="wgDownloadQrConfig()">下载 .conf</button>' +
    '</div>';
  openModal();
  try {
    var d = await api('/api/wg/peers/' + encodeURIComponent(pid) + '/configs');
    if (d && d.success && d.data) {
      wgQrConfigs = d.data.config || '';
      if (!wgQrConfigs) wgQrError = '生成配置失败';
    } else {
      wgQrConfigs = '';
      wgQrError = (d && d.message) || '生成配置失败';
    }
  } catch (e) {
    wgQrConfigs = '';
    wgQrError = e.message || '生成配置失败';
  }
  wgRenderQrModal();
}

function wgRenderQrModal() {
  var box = $('wgQrBox'), hint = $('wgQrHint'), ep = $('wgQrEndpoint'), dlBtn = $('wgQrDownloadBtn');
  if (!box) return;
  var text = wgQrConfigs || '';
  if (hint) {
    hint.innerHTML = '统一配置：<b>原版 WireGuard</b> 忽略顶部注释，按标准 Endpoint 走 IPv6 直连（需 IPv6 网络）；<b>专用版</b> 识别 <code># xiaobu-dual</code> 后向云端查询当前端点，<b>IPv6 直连优先</b>，失败自动回退 IPv4 打洞端口。';
  }
  if (!text) {
    box.innerHTML = '<span style="color:#cf1322;line-height:1.7;padding:8px">' + esc(wgQrError || '生成配置失败，请检查配置网址与 IPv6 绑定地址是否已填写') + '</span>';
    if (ep) ep.innerHTML = '';
    if (dlBtn) { dlBtn.disabled = true; dlBtn.style.opacity = '.5'; }
    return;
  }
  if (dlBtn) { dlBtn.disabled = false; dlBtn.style.opacity = ''; }
  try {
    var qr = qrcode(0, 'L');
    qr.addData(text);
    qr.make();
    box.innerHTML = qr.createSvgTag(6, 8);
    var svg = box.querySelector('svg');
    if (svg) {
      svg.style.width = '348px';
      svg.style.height = '348px';
      svg.style.maxWidth = '100%';
      svg.style.display = 'block';
      svg.removeAttribute('width');
      svg.removeAttribute('height');
    }
  } catch (e) {
    box.innerHTML = '<span style="color:#cf1322">二维码生成失败: ' + esc(e.message || e) + '</span>';
  }
  if (ep) {
    var m = text.match(/^Endpoint\s*=\s*(.+)$/m);
    var dm = text.match(/^#\s*xiaobu-dual\s*=\s*(\S+)/m);
    ep.innerHTML = '标准 Endpoint：<b>' + esc(m ? m[1].trim() : '-') + '</b>（原版按 IPv6 直连）' +
      (dm ? '<br>双栈查询入口：<b>https://' + esc(dm[1]) + '/resolve</b>（仅专用版，IPv6 优先，失败回退 IPv4 打洞）' : '');
  }
}

function wgDownloadQrConfig() {
  if (!wgQrPeerId) return;
  var text = wgQrConfigs || '';
  if (!text) { showToast('配置不可用', 'warning'); return; }
  wgDownloadConfig(wgQrPeerId);
}

// 页面直接以 #wg 打开时, app.js 先执行(此时 wireguard.js 尚未加载), 这里补一次加载
try {
  if (typeof currentTab !== 'undefined' && currentTab === 'wg') {
    setTimeout(function () { try { wgLoad(); } catch (e) {} }, 0);
  }
} catch (e) {}
