/* 小布在线升级弹窗前端(项目1/项目2共用同一套接口 /api/update/*) */
'use strict';

var _updModalOpen = false;
var _updPollTimer = null;
var _updCheckData = null;
var _updLastStatus = null;
var _updPollFails = 0;
var _updBusy = false;

function _updEl(id){ return document.getElementById(id); }
function _e(s){ if(typeof esc==='function') return esc(s); return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

function _updFmtSize(n){
  n = Number(n||0);
  if(!n) return '-';
  if(n < 1024) return n + ' B';
  if(n < 1024*1024) return (n/1024).toFixed(1) + ' KB';
  return (n/1024/1024).toFixed(2) + ' MB';
}

function _updFmtTime(ts){
  ts = Number(ts||0);
  if(!ts) return '-';
  try{
    var d = new Date(ts*1000);
    function p(x){ return x<10 ? '0'+x : ''+x; }
    return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
  }catch(e){ return '-'; }
}

function _updStateText(state){
  var m={
    checking:'正在准备更新...',
    downloading:'正在下载更新包...',
    verifying:'正在校验更新包...',
    extracting:'正在解压更新包...',
    installing:'正在安装更新...',
    restarting:'正在重启服务...',
    healthcheck:'正在等待服务就绪...',
    success:'更新成功',
    failed:'更新失败',
    idle:'空闲'
  };
  return m[state] || state || '空闲';
}

function _updRender(html){
  var b=_updEl('updBody');
  if(b) b.innerHTML=html;
}

function _updCurrentView(){
  var cur = (_updLastStatus && _updLastStatus.current_version) || (_updCheckData && _updCheckData.current_version) || '-';
  var h = '';
  h += '<div class="upd-row"><span class="upd-label">当前版本</span><span class="upd-val">'+_e(cur)+'</span></div>';
  if(_updCheckData && _updCheckData.latest_version){
    h += '<div class="upd-row"><span class="upd-label">最新版本</span><span class="upd-val">'+_e(_updCheckData.latest_version)+'</span></div>';
  }
  return h;
}

function _updRenderIdle(msg, ok){
  var h = _updCurrentView();
  if(msg) h += '<div class="upd-notes" style="'+(ok===true?'color:#389e0d;background:#f6ffed;border-color:#b7eb8f':ok===false?'color:#cf1322;background:#fff2f0;border-color:#ffccc7':'')+'">'+_e(msg)+'</div>';
  _updRender(h);
}

function _updRenderCheck(data){
  var cur = data.current_version || '-';
  var latest = data.latest_version || cur;
  var h = '';
  h += '<div class="upd-row"><span class="upd-label">当前版本</span><span class="upd-val">'+_e(cur)+'</span></div>';
  h += '<div class="upd-row"><span class="upd-label">最新版本</span><span class="upd-val">'+_e(latest)+'</span></div>';
  var st=_updLastStatus;
  if(st && (st.state === 'success' || st.state === 'failed') && st.finished_at){
    var lastTxt = st.state === 'success' ? ('成功 ' + (st.from_version||'') + ' → ' + (st.to_version||'')) : ('失败：' + (st.error || st.message || ''));
    h += '<div class="upd-row"><span class="upd-label">上次'+(st.mode==='auto'?'自动':'')+'升级</span><span class="upd-val" style="color:'+(st.state==='success'?'#389e0d':'#cf1322')+'">'+_e(lastTxt)+'（'+_e(_updFmtTime(st.finished_at))+'）</span></div>';
  }
  if(data.has_update){
    h += '<div class="upd-row"><span class="upd-label">更新包大小</span><span class="upd-val">'+_e(_updFmtSize(data.size))+(data.assets_size ? ' + 资源包 '+_e(_updFmtSize(data.assets_size)) : '')+'</span></div>';
    if(data.published_at) h += '<div class="upd-row"><span class="upd-label">发布时间</span><span class="upd-val">'+_e(data.published_at)+'</span></div>';
    if(data.changelog) h += '<div class="upd-notes">'+_e(data.changelog)+'</div>';
    if(data.blocked){
      h += '<div class="upd-notes" style="color:#b45309;background:#fffbe6;border-color:#ffe58f">'+_e(data.message || '该版本需要手动处理')+'</div>';
    }else{
      h += '<div class="upd-status ok" style="margin-top:10px">发现新版本，可点击「立即更新」进行升级</div>';
    }
  }else{
    if(data.changelog) h += '<div class="upd-notes">'+_e(data.changelog)+'</div>';
    h += '<div class="upd-status ok" style="margin-top:10px">'+(data.success ? '✅ 当前已是最新版本' : '❌ '+_e(data.message || '检查更新失败'))+'</div>';
  }
  if(!data.success){
    h += '<div class="upd-status err">'+_e(data.message || '检查更新失败')+'</div>';
  }
  if(data.changelog) {
    // 更新说明已在上面显示
  }
  _updRender(h);
  var btnStart = _updEl('updStartBtn');
  if(btnStart){
    var showStart = !!(data.success && data.has_update && !data.blocked);
    btnStart.style.display = showStart ? '' : 'none';
    btnStart.disabled = _updBusy || data.active;
  }
  var btnCheck = _updEl('updCheckBtn');
  if(btnCheck) btnCheck.disabled = _updBusy;
}

function _updRenderStatus(st){
  _updLastStatus = st;
  var h = _updCurrentView();
  var state = st.state || 'idle';
  if(st.active){
    var progress = Math.max(0, Math.min(100, Number(st.progress||0)));
    var modeTxt = st.mode === 'auto' ? '后台静默自动升级' : (st.mode === 'manual' ? '手动升级' : '升级');
    h += '<div class="upd-status">'+_e(modeTxt+'：'+_updStateText(state))+'</div>';
    if(st.message) h += '<div class="upd-status">'+_e(st.message)+'</div>';
    h += '<div class="upd-progress"><i style="width:'+progress+'%"></i></div>';
    h += '<div class="upd-status" style="text-align:right;font-size:12px;color:#888">'+progress+'%</div>';
    if(st.from_version || st.to_version){
      h += '<div class="upd-row"><span class="upd-label">升级版本</span><span class="upd-val">'+_e((st.from_version||'')+' → '+(st.to_version||''))+'</span></div>';
    }
    h += '<div class="upd-tip">升级过程中请勿关闭路由器电源，服务重启期间页面会短暂断开。</div>';
  }else if(state === 'success'){
    h += '<div class="upd-notes" style="color:#389e0d;background:#f6ffed;border-color:#b7eb8f">✅ '+_e(st.message || '更新成功')+'</div>';
    if(st.from_version || st.to_version){
      h += '<div class="upd-row"><span class="upd-label">已升级</span><span class="upd-val">'+_e((st.from_version||'')+' → '+(st.to_version||''))+'</span></div>';
    }
    if(st.finished_at) h += '<div class="upd-row"><span class="upd-label">完成时间</span><span class="upd-val">'+_e(_updFmtTime(st.finished_at))+'</span></div>';
  }else if(state === 'failed'){
    h += '<div class="upd-notes" style="color:#cf1322;background:#fff2f0;border-color:#ffccc7">❌ '+_e(st.message || '升级失败')+'</div>';
    if(st.error) h += '<div class="upd-status err">原因：'+_e(st.error)+'</div>';
    if(st.finished_at) h += '<div class="upd-row"><span class="upd-label">失败时间</span><span class="upd-val">'+_e(_updFmtTime(st.finished_at))+'</span></div>';
    if(st.log_tail) h += '<details style="margin-top:10px"><summary style="cursor:pointer;font-size:12px;color:#888">查看最近日志</summary><pre style="white-space:pre-wrap;font-size:11px;line-height:1.5;background:#fafafa;border:1px solid #eee;border-radius:6px;padding:8px;margin-top:6px;max-height:160px;overflow:auto">'+_e(st.log_tail)+'</pre></details>';
  }else if(st.message && _updCheckData && _updCheckData.has_update && !_updCheckData.blocked){
    h += '<div class="upd-status">'+_e(st.message)+'</div>';
  }
  _updRender(h);
  var btnStart = _updEl('updStartBtn');
  if(btnStart) btnStart.disabled = _updBusy || !!st.active;
  var btnCheck = _updEl('updCheckBtn');
  if(btnCheck) btnCheck.disabled = _updBusy || !!st.active;
}

function _updRenderLoading(msg){
  _updRender('<div class="upd-status" style="padding:16px 0;text-align:center;color:#666">⏳ '+_e(msg||'正在检查更新...')+'</div>');
}

function openUpdateModal(){
  var m = _updEl('updateModal');
  if(!m) return;
  m.classList.add('active');
  _updModalOpen = true;
  _updPollFails = 0;
  _updCheckData = null;
  _updLastStatus = null;
  _updBusy = true;
  var btnStart = _updEl('updStartBtn');
  if(btnStart){ btnStart.style.display = 'none'; btnStart.disabled = true; }
  var btnCheck = _updEl('updCheckBtn');
  if(btnCheck) btnCheck.disabled = true;
  _updRenderLoading('正在检查更新...');
  _updInitFromOpen();
}

async function _updInitFromOpen(){
  try{
    var pStatus = _updFetchJson('/api/update/status?t='+Date.now()).catch(function(){ return null; });
    var pCheck = _updFetchJson('/api/update/check?t='+Date.now()).catch(function(e){ return {__error: e}; });
    var res = await Promise.all([pStatus, pCheck]);
    if(!_updModalOpen) return;
    var statusResp = res[0], checkResp = res[1];
    var statusData = (statusResp && statusResp.success && statusResp.data) ? statusResp.data : null;
    if(statusData) _updLastStatus = statusData;
    var active = !!(statusData && statusData.active) || !!(checkResp && checkResp.data && checkResp.data.active);
    if(active){
      _updBusy = false;
      await updateRefreshStatus(false);
      return;
    }
    if(checkResp && checkResp.success && checkResp.data){
      _updCheckData = checkResp.data;
      _updBusy = false;
      _updRenderCheck(checkResp.data);
      var btnCheck2 = _updEl('updCheckBtn'); if(btnCheck2) btnCheck2.disabled = false;
      var btnStart2 = _updEl('updStartBtn');
      if(btnStart2 && checkResp.data.has_update && !checkResp.data.blocked) btnStart2.disabled = false;
    }else{
      _updBusy = false;
      var emsg = '';
      if(checkResp && checkResp.__error) emsg = checkResp.__error.message || String(checkResp.__error);
      else if(checkResp && checkResp.message) emsg = checkResp.message;
      _updRenderIdle(emsg || '检查更新失败', false);
      var btnCheck3 = _updEl('updCheckBtn'); if(btnCheck3) btnCheck3.disabled = false;
    }
  }catch(e){
    if(!_updModalOpen) return;
    _updBusy = false;
    _updRenderIdle('检查更新失败：'+(e.message||e), false);
    var btnCheck4 = _updEl('updCheckBtn'); if(btnCheck4) btnCheck4.disabled = false;
  }
}

function closeUpdateModal(){
  var m = _updEl('updateModal');
  if(m) m.classList.remove('active');
  _updModalOpen = false;
  if(_updPollTimer){ clearTimeout(_updPollTimer); _updPollTimer = null; }
}

function _updSchedulePoll(ms){
  if(_updPollTimer) clearTimeout(_updPollTimer);
  _updPollTimer = setTimeout(_updPollOnce, ms);
}

async function _updFetchJson(url, opt){
  var r = await fetch(url, Object.assign({credentials:'include', cache:'no-store'}, opt||{}));
  var d = null;
  try{ d = await r.json(); }catch(e){}
  if(!r.ok) throw new Error((d && (d.message || d.detail)) || ('HTTP '+r.status));
  return d;
}

async function updateRefreshStatus(doCheck){
  if(!_updModalOpen) return;
  try{
    var d = await _updFetchJson('/api/update/status?t='+Date.now());
    _updPollFails = 0;
    if(d && d.success && d.data){
      _updRenderStatus(d.data);
      if(d.data.active){
        var btnStart = _updEl('updStartBtn'); if(btnStart) btnStart.style.display='none';
        _updSchedulePoll(1000);
        return;
      }
      // 刚成功/失败的结果先显示; 若打开弹窗则继续检查一次最新版本
      if(doCheck && !d.data.active){
        if(d.data.state === 'success' || d.data.state === 'failed'){
          // 保留结果展示 1.5 秒? 直接继续检查会把结果覆盖, 所以在检查结果区顶部仍显示状态由 _updRenderCheck 使用 _updLastStatus
        }
        await updateDoCheck(true);
      }
    }
  }catch(e){
    _updPollFails++;
    _updLastStatus = _updLastStatus || {};
    _updRenderIdle('服务可能正在重启，等待恢复...（'+_updPollFails+'）');
    if(_updModalOpen && _updPollFails < 120){
      _updSchedulePoll(1500);
    }
  }
}

async function updateDoCheck(fromStatus){
  if(_updBusy) return;
  _updBusy = true;
  var btnCheck = _updEl('updCheckBtn'); if(btnCheck) btnCheck.disabled = true;
  var btnStart = _updEl('updStartBtn'); if(btnStart) btnStart.style.display = 'none';
  if(!fromStatus){
    var h = _updCurrentView();
    h += '<div class="upd-status">正在检查更新...</div>';
    _updRender(h);
  }
  try{
    var d = await _updFetchJson('/api/update/check?t='+Date.now());
    if(d && d.success && d.data){
      _updCheckData = d.data;
      if(d.data.active){
        await updateRefreshStatus(false);
      }else{
        _updRenderCheck(d.data);
      }
    }else{
      _updRenderIdle((d && d.message) || '检查更新失败', false);
    }
  }catch(e){
    _updRenderIdle('检查更新失败：'+(e.message||e), false);
  }finally{
    _updBusy = false;
    var btnCheck2 = _updEl('updCheckBtn'); if(btnCheck2) btnCheck2.disabled = false;
    var btnStart2 = _updEl('updStartBtn'); if(btnStart2 && _updCheckData && _updCheckData.has_update && !_updCheckData.blocked) btnStart2.disabled=false;
  }
}

async function updateDoStart(){
  if(_updBusy) return;
  _updBusy = true;
  var btnStart = _updEl('updStartBtn'); if(btnStart){ btnStart.disabled = true; btnStart.style.display = 'none'; }
  var btnCheck = _updEl('updCheckBtn'); if(btnCheck) btnCheck.disabled = true;
  // 点击后立即渲染启动中状态，不等待后端检查/启动完成
  var cur = (_updCheckData && _updCheckData.current_version) || (_updLastStatus && _updLastStatus.current_version) || '';
  var latest = (_updCheckData && _updCheckData.latest_version) || '';
  _updRenderStatus({
    state: 'checking', active: true, progress: 0, mode: 'manual',
    message: '正在启动升级...',
    current_version: cur, from_version: cur, to_version: latest
  });
  try{
    var d = await _updFetchJson('/api/update/start', {method:'POST'});
    if(d && d.success){
      _updSchedulePoll(500);
    }else{
      _updBusy = false;
      _updRenderIdle((d && d.message) || '启动升级失败', false);
      var btnStart2 = _updEl('updStartBtn'); if(btnStart2 && _updCheckData && _updCheckData.has_update && !_updCheckData.blocked){ btnStart2.style.display = ''; btnStart2.disabled = false; }
      var btnCheck2 = _updEl('updCheckBtn'); if(btnCheck2) btnCheck2.disabled = false;
    }
  }catch(e){
    _updBusy = false;
    _updRenderIdle('启动升级失败：'+(e.message||e), false);
    var btnStart3 = _updEl('updStartBtn'); if(btnStart3 && _updCheckData && _updCheckData.has_update && !_updCheckData.blocked){ btnStart3.style.display = ''; btnStart3.disabled = false; }
    var btnCheck3 = _updEl('updCheckBtn'); if(btnCheck3) btnCheck3.disabled = false;
  }
}

async function _updPollOnce(){
  if(!_updModalOpen) return;
  try{
    var d = await _updFetchJson('/api/update/status?t='+Date.now());
    _updPollFails = 0;
    if(d && d.success && d.data){
      _updBusy = false;
      _updRenderStatus(d.data);
      if(d.data.active){
        _updSchedulePoll(1000);
      }else{
        // 升级结束: 更新本地检查数据并显示完成状态
        if(d.data.state === 'success' && _updCheckData){
          _updCheckData.current_version = d.data.current_version;
          _updCheckData.has_update = false;
        }
        var btnCheck = _updEl('updCheckBtn'); if(btnCheck) btnCheck.disabled = false;
      }
    }
  }catch(e){
    _updPollFails++;
    _updRenderIdle('服务重启中，等待恢复...（'+_updPollFails+'）');
    if(_updModalOpen && _updPollFails < 120) _updSchedulePoll(1500);
  }
}
