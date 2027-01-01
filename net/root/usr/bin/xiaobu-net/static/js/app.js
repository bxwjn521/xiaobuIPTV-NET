/* 小布的网络设置 - 前端逻辑 */
'use strict';

// 全局: DHCP 默认网关标签(在 refreshDhcp 里更新, 供弹窗复用). 声明+默认值防止 strict 模式提前访问 undefined
var gwDefaultLabelG='默认网关';
// 全局: LAN 网段前缀(如 192.168.1.), 在 refreshDevices 里更新, 供「添加到静态分配」弹窗预填
var lanPrefixG='';

// ==================== 工具 ====================
function $(id){return document.getElementById(id)}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}
// IPv6 不缩写: 展开 :: 补全中间 0 段 + 每段补0到4位(完整规范形式). 仅显示层用, 不涉及后端读取/保存
function expandIPv6(addr){
  if(!addr) return addr;
  var mask=''; var a=String(addr);
  var slash=a.indexOf('/');
  if(slash>=0){ mask=a.slice(slash); a=a.slice(0,slash); }
  var grp=a.split('::');
  var head=grp[0]?grp[0].split(':'):[];
  var tail=(grp.length>1&&grp[1]!==undefined&&grp[1]!=='')?grp[1].split(':'):[];
  while(head.length&&head[0]==='')head.shift();
  var missing=8-head.length-tail.length;
  var groups=head.slice();
  for(var i=0;i<missing;i++) groups.push('0');
  groups=groups.concat(tail);
  groups=groups.map(function(g){ g=g||'0'; while(g.length<4) g='0'+g; return g; });
  return groups.join(':')+mask;
}
function showToast(msg,type,duration){
  type=type||'info';
  var ms=Math.max(duration||5000,5000);  // 提示最低停留 5 秒
  var c=$('toast-container'),t=document.createElement('div');
  t.className='toast toast-'+type;t.textContent=msg;
  c.appendChild(t);
  setTimeout(function(){t.style.opacity='0';t.style.transition='opacity .3s';setTimeout(function(){t.remove()},300)},ms);
  return t;
}
function hideToast(t){
  if(!t||!t.parentNode) return;
  t.style.opacity='0';t.style.transition='opacity .2s';
  setTimeout(function(){try{t.remove()}catch(e){}},200);
}

// ===== 刷新按钮加载回馈 =====
// btnLoading(btn,on): on=true 置「刷新中」加载态并禁用防重复点击; on=false 恢复原样
function btnLoading(btn,on){
  if(!btn) return;
  if(on){
    if(btn.dataset.rfLoading) return;   // 已在加载态, 防重复
    btn.dataset.rfLoading='1';
    btn.dataset.rfOrig=btn.innerHTML;
    btn.dataset.rfDisabled=btn.disabled?'1':'0';
    btn.innerHTML='⏳ 刷新中...';
    btn.disabled=true;
  }else{
    if(!btn.dataset.rfLoading) return;
    btn.innerHTML=btn.dataset.rfOrig;
    btn.disabled=(btn.dataset.rfDisabled==='1');
    delete btn.dataset.rfLoading; delete btn.dataset.rfOrig; delete btn.dataset.rfDisabled;
  }
}
// 按 onclick 文本定位刷新按钮(支持多个同名按钮一并处理), 返回按钮数组
function findRefreshBtns(callExpr){
  var btns=[];
  try{
    var all=document.querySelectorAll('button[onclick]');
    all.forEach(function(b){
      var oc=(b.getAttribute('onclick')||'').trim();
      if(oc===callExpr) btns.push(b);
    });
  }catch(e){}
  return btns;
}
// 刷新成功右上角提示
function toastRefreshOK(name){ showToast('✅ '+name+' 刷新成功','success'); }

// ===== 弹窗基础(默认弹窗规范: 仅按钮关闭, 点击空白不关闭) =====
function openModal(){
  var m=$('modal'); if(m){ m.classList.add('active'); }
}
function closeModal(){
  var m=$('modal'); if(m){ m.classList.remove('active'); }
}

// 通用确认弹窗(用于删除等危险操作): 返回 Promise, 确认返回 true / 取消返回 false
function confirmAction(msg, opts){
  return new Promise(function(resolve){
    opts=opts||{};
    var t=$('confirmActionTitle'), m=$('confirmActionMsg');
    var ok=$('confirmActionOkBtn'), cancel=$('confirmActionCancelBtn');
    var extra=$('confirmActionExtra');
    var modal=$('confirmActionModal');
    if(!modal){ resolve(false); return; }
    if(t){ t.textContent=(opts.title)||'确认操作'; }
    if(m){ m.innerHTML=msg; }
    if(ok){ ok.textContent=(opts.okText)||'确认删除'; ok.style.display=''; }
    if(cancel){ cancel.textContent=(opts.cancelText)||'取消'; cancel.style.display=''; }
    // 额外动作按钮(联动弹窗: 如"仅删条目"/"取消"之外的选项)
    var extBtns=opts.actions||[];
    if(extra){
      extra.innerHTML='';
      extBtns.forEach(function(b){
        var b2=document.createElement('button');
        b2.className='btn'+(b.cls?' '+b.cls:'');
        b2.textContent=b.label;
        b2.style.cssText=(b.style)||'';
        b2.onclick=function(){ done(b.value!==undefined?b.value:true); };
        extra.appendChild(b2);
      });
      extra.style.display=extBtns.length?'flex':'none';
    }
    modal.classList.add('active');
    function done(val){
      modal.classList.remove('active');
      ok&&(ok.onclick=null); cancel&&(cancel.onclick=null);
      resolve(val);
    }
    ok.onclick=function(){ done(true); };
    cancel.onclick=function(){ done(false); };
  });
}

// 密码显隐: 简易线性小眼睛图标(统一风格, 替代 emoji)
var _PW_EYE_OPEN='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/></svg>';
var _PW_EYE_OFF='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18"/><path d="M10.6 6.1A9.7 9.7 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-2.7 3.4M6.2 7.4A17.4 17.4 0 0 0 2.5 12S6 18.5 12 18.5c1.4 0 2.7-.3 3.9-.9"/><path d="M14.1 14.1a2.8 2.8 0 0 1-4.2-4.2"/></svg>';
function pwEyeSvg(visible){ return visible ? _PW_EYE_OFF : _PW_EYE_OPEN; }
function pwEyeSet(eyeId, visible){
  var eye=document.getElementById(eyeId);
  if(!eye) return;
  eye.innerHTML=pwEyeSvg(visible);
  var btn=eye.parentNode;
  if(btn && btn.setAttribute){
    var t=visible?'隐藏密码':'显示密码';
    btn.title=t; btn.setAttribute('aria-label',t);
  }
}
// 表单行: label + 控件 的标准布局(默认弹窗规范), 返回 HTML 字符串
function formRow(label, contentHtml){
  return '<div style="margin-bottom:12px">'+
    '<div style="font-size:13px;margin-bottom:6px">'+esc(label)+'</div>'+
    contentHtml+
  '</div>';
}
// 输入框 + 最右侧清空按钮(×): 点击清空输入框内容
function inputWithClear(id, value){
  return '<div style="position:relative">'+
    '<input type="text" id="'+esc(id)+'" value="'+esc(value||'')+'" style="width:100%;padding-right:30px;box-sizing:border-box">'+
    '<button type="button" onclick="clearInput(\''+esc(id)+'\')" title="清空" style="position:absolute;right:6px;top:50%;transform:translateY(-50%);border:none;background:none;cursor:pointer;font-size:15px;color:#999;line-height:1;padding:2px 4px">×</button>'+
  '</div>';
}
function clearInput(id){
  var el=document.getElementById(id); if(el){ el.value=''; el.focus(); }
}

// MAC 地址规范化(失焦时把输入格式化为 AA:BB:CC:DD:EE:FF)
function normMacEl(el){
  if(!el) return;
  var v=String(el.value||'').replace(/[^a-fA-F0-9]/g,'').toUpperCase();
  var parts=[];
  for(var i=0;i<v.length&&i<12;i+=2){ parts.push(v.slice(i,i+2)); }
  el.value=parts.join(':');
}

async function api(url,method,body){
  try{
    var opt={method:method||'GET',headers:{}};
    if(body){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body)}
    var r=await fetch(url,opt);
    var d=await r.json().catch(function(){return{}});
    // 修复(2026-08-23): 非 2xx 时 FastAPI 出错 body 是 {detail:'原因'}, 提取出来作为 message,
    // 否则调用方 fallback 到"失败"两个字, 看不到具体原因。
    if(!r.ok){
      // 未登录/登录过期: 自动弹回登录遮罩
      if(r.status===401 && typeof checkAuth==='function'){ try{ checkAuth(); }catch(e){} }
      var detail=(d&&d.detail)||(d&&d.message)||('HTTP '+r.status);
      if(typeof detail==='object'&&detail!==null){ try{ detail=JSON.stringify(detail); }catch(e){} }
      return {success:false, message:String(detail)};
    }
    return d;
  }catch(e){showToast('请求失败: '+e.message,'error');return{success:false,message:e.message}}
}

// ==================== Tab 切换(支持刷新记忆) ====================
// 用 URL hash(如 #ddns)记住当前分类,刷新/手动改地址后停留在原分类
function switchTab(tab){
  currentTab=tab;
  document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('active')});
  var t=document.querySelector('.tab[data-tab="'+tab+'"]');
  if(t){t.classList.add('active');}
  document.querySelectorAll('.panel').forEach(function(p){p.classList.remove('active')});
  document.querySelectorAll('.panel').forEach(function(p){
    // 激活当前 tab 的面板: 精确 id=panel-<tab>, 或前缀 panel-<tab>-xxx(dhcp 下有多个子面板)
    if(p.id===('panel-'+tab) || p.id.indexOf('panel-'+tab+'-')===0){ p.classList.add('active'); }
  });
  loadTab(tab);
}
function currentHashTab(){
  var h=location.hash.replace(/^#\/?/,'');
  if(h && document.querySelector('.tab[data-tab="'+h+'"]')){return h;}
  return null;
}
document.querySelectorAll('.tab').forEach(function(t){
  t.onclick=function(){
    var tab=t.getAttribute('data-tab');
    try{ history.replaceState(null,'','#'+tab); }catch(e){ location.hash=tab; }
    switchTab(tab);
  };
});
var currentTab=currentHashTab() || 'openclash';  // 默认 OpenClash(首个分类)
switchTab(currentTab);
function loadTab(tab){
  switch(tab){
    case 'dhcp':refreshDhcp();refreshDevices(false);break;
    case 'ipv6':loadIpv6Modes();break;
    case 'virtmac':refreshVirtMac();break;
    case 'ddns':refreshDdns();break;
    case 'portfwd':refreshPortMap();break;
    case 'stun':if(typeof stunLoad==='function')stunLoad();break;
    case 'wg':if(typeof wgLoad==='function')wgLoad();break;
    case 'rp':refreshRp();break;
    case 'cert':refreshCert();break;
    case 'share':refreshSmb();refreshTokens();loadSmbCtrl();break;
    case 'openclash':refreshOpenclash();break;
    case 'backup':loadBackupPanel();break;
  }
}

// ==================== 访问光猫(位于DHCP) ====================
async function openModemAccess(){
  _noClickClose=true;
  $('modalBox').innerHTML=
    '<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px">'+
      '<span id="modemStatusDot" style="width:10px;height:10px;border-radius:50%;display:inline-block;border:2px solid #bbb;background:#fff"></span>'+
      '<span id="modemStatusText" style="font-size:13px;font-weight:600;color:#888">未生效</span>'+
    '</div>'+
    '<div style="font-size:12px;color:#888;margin-bottom:12px;line-height:1.6">访问光猫网段：填猫的实际地址即可。</div>'+
    formRow('接口','<select id="modemIface"><option value="">自动(主上网接口)</option></select>')+
    formRow('猫的实际地址','<input type="text" id="modemIp" placeholder="例如 192.168.0.1">')+
    '<div class="modal-actions" style="margin-top:18px">'+
      '<div style="display:flex;gap:10px;margin-right:auto">'+
        '<button class="btn btn-primary" id="modemEnableBtn" onclick="modemEnable()">生效</button>'+
        '<button class="btn" id="modemDisableBtn" style="background:#fff1f0;color:#cf1322;border:1px solid #ffa39e" onclick="modemDisable()">恢复</button>'+
      '</div>'+
      '<button class="btn" style="background:#f0f0f0" onclick="closeModal()">关闭</button>'+
    '</div>';
  openModal();
  // 先看当前状态, 再加载接口列表
  var st=await api('/api/dhcp/modem/status');
  var rec=(st.data&&st.data.record)||null;
  var act=(st.data&&st.data.enabled);
  var inj=(st.data&&st.data.injected);
  var dot=$('modemStatusDot'), txt=$('modemStatusText');
  if(act){ txt.textContent=inj?'生效中':'生效(待注入)'; txt.style.color='#52c41a'; dot.style.borderColor='#52c41a'; dot.style.background='#52c41a'; }
  else{ txt.textContent='未生效'; txt.style.color='#888'; dot.style.borderColor='#bbb'; dot.style.background='#fff'; }
  if(rec && rec.iface && rec.src_added===false){ $('modemIface').value=rec.iface; if(rec.modem_ip)$('modemIp').value=rec.modem_ip; }
  else if(rec && rec.modem_ip){ $('modemIp').value=rec.modem_ip; }
  var d=await api('/api/dhcp/modem/ifaces');
  var data=d.data||[];
  // 默认选中主上网接口(自动识别) — 若已配了记录则用记录值
  var hasRecIface=!!(rec&&rec.iface&&data.some(function(x){return x.name===rec.iface;}));
  var defIface=hasRecIface?rec.iface:(d.default_iface||'');
  var roleLabel={main:'主上网',iptv:'IPTV',other:'其他'};
  var opts=data.map(function(x){
    var r=roleLabel[x.role]||'其他';
    return '<option value="'+esc(x.name)+'">'+esc(x.name)+'（'+r+'）</option>';
  }).join('');
  // 组装: 自动选项 + 接口们
  $('modemIface').innerHTML='<option value="">自动(主上网接口)</option>'+opts;
  if(defIface){ $('modemIface').value=defIface; }
}

async function modemEnable(){
  var iface=$('modemIface').value, modemIp=$('modemIp').value.trim();
  if(!modemIp){ showToast('请输入猫的实际地址','warning'); return; }
  var b=$('modemEnableBtn'); b.disabled=true; b.textContent='生效中...';
  var d=await api('/api/dhcp/modem/enable','POST',{iface:iface,lan_ip:'',modem_ip:modemIp});
  if(d.success){ showToast(d.message||'已生效','success'); }
  else{ showToast(d.message||d.detail||'生效失败','error'); }
  b.disabled=false; b.textContent='生效';
  refreshModemStatusIndicator();
}

async function modemDisable(){
  var b=$('modemDisableBtn'); b.disabled=true; b.textContent='恢复中...';
  var d=await api('/api/dhcp/modem/disable','POST');
  showToast(d.message||(d.success?'已恢复':'恢复失败'),d.success?'success':'error');
  b.disabled=false; b.textContent='恢复';
  refreshModemStatusIndicator();
}

async function refreshModemStatusIndicator(){
  var st=await api('/api/dhcp/modem/status');
  var act=(st.data&&st.data.enabled), inj=(st.data&&st.data.injected);
  var dot=$('modemStatusDot'), txt=$('modemStatusText');
  if(!dot) return;
  if(act){ txt.textContent=inj?'生效中':'生效(待注入)'; txt.style.color='#52c41a'; dot.style.borderColor='#52c41a'; dot.style.background='#52c41a'; }
  else{ txt.textContent='未生效'; txt.style.color='#888'; dot.style.borderColor='#bbb'; dot.style.background='#fff'; }
}

// ==================== DHCP 绑定 ====================
async function refreshDhcp(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshDhcp(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    // 网关列表
    var gd=await api('/api/dhcp/gateways');
    var gws=gd.data||[];
    var gwDefaultLabel=gd.default_gw?gd.default_gw:'默认网关';
    gwDefaultLabelG=gwDefaultLabel;  // 全局, 供弹窗复用
    var gh='';
    gws.forEach(function(g){
      // 虚拟展示条目(默认网关)不显示编辑/删除按钮
      var op=g.virtual
        ? '<span style="color:#bbb">—</span>'
        : '<button class="btn btn-sm" onclick="editGw(\''+esc(g.id)+'\')">✏️</button> '+
          '<button class="btn btn-sm btn-danger" onclick="delGw(\''+esc(g.id)+'\')">🗑️</button>';
      gh+='<tr><td class="ta-c">'+esc(g.title||'-')+'</td><td class="ta-c">'+esc(g.id)+'</td><td class="ta-c">'+esc(g.gateway||'-')+'</td>'+
          '<td class="ta-c">'+op+'</td></tr>';
    });
    $('gwBody').innerHTML=gh||'<tr><td colspan="4" class="empty">暂无网关,点上方「添加网关」创建</td></tr>';
    var d=await api('/api/dhcp/binds');
    var data=d.data||[];
    // 网关下拉选项: 默认网关 + 各自定义网关
    var gwOpts='<option value="">'+esc(gwDefaultLabelG)+'</option>';
    gws.forEach(function(g){
      if(g.virtual) return;  // 虚拟展示条目不进下拉选项
      gwOpts+='<option value="'+esc(g.id)+'">'+esc(g.gateway||g.id||g.title)+'</option>';
    });
    var h='';
    data.forEach(function(b){
      h+='<tr><td class="ta-c">'+esc(b.name||'-')+'</td><td>'+esc(String(b.mac||'').toUpperCase())+'</td><td>'+esc(b.ip)+'</td>'+
         '<td class="ta-c"><select class="bind-gw" data-idx="'+b.index+'" onchange="saveBindGw(\''+b.index+'\',this.value)" style="max-width:150px;font-size:12px;padding:2px 4px">'+
           gwOpts.replace('value="'+esc(b.tag)+'"','value="'+esc(b.tag)+'" selected')+'</select></td>'+
         '<td class="ta-c"><button class="btn btn-sm" onclick="editBind(\''+b.index+'\')">✏️</button> '+
         '<button class="btn btn-sm btn-danger" onclick="delBind(\''+b.index+'\')">🗑️</button></td></tr>';
    });
    $('dhcpBody').innerHTML=h||'<tr><td colspan="5" class="empty">暂无绑定</td></tr>';
    loadDhcpService();  // 同步加载 DHCP 服务面板
    btns.forEach(function(b){btnLoading(b,false)});
    if(fromBtn) toastRefreshOK('DHCP');
  }catch(e){showToast('加载失败: '+e.message,'error');btns.forEach(function(b){btnLoading(b,false)})}
}

// ================= 所有在线设备(仅此表) =================
async function refreshDevices(fromBtn){
  var btn=$('btnDevicesRefresh');
  if(btn){ btn.innerHTML='🔄 刷新中…'; btn.disabled=true; }
  try{
    var d=await api('/api/dhcp/devices');
    var data=(d&&d.data)||[];
    // 前端再做一次 IP 升序排序(双保险: 无论后端返回顺序如何, 都按 IP 从小到大显示)
    function ipKey(ip){ try{ return (ip||'').split('.').map(function(x){return parseInt(x,10)||0;}); }catch(e){ return [0,0,0,0]; } }
    data.sort(function(a,b){ var ka=ipKey(a.ip), kb=ipKey(b.ip);
      for(var i=0;i<4;i++){ if(ka[i]!==kb[i]){ return ka[i]-kb[i]; } } return 0; });
    lanPrefixG=(d&&d.lan_prefix)||'';  // 全局, 供添加弹窗预填 IP 前缀
    var h='';
    data.forEach(function(v){
      var nameVal=v.name||'';
      var name='<input type="text" class="dev-name-edit" value="'+esc(nameVal)+'" data-orig="'+esc(nameVal)+'" placeholder="自定义名称" data-mac="'+esc(v.mac)+'" onblur="saveDeviceName(this)" title="点击修改名称，失焦自动保存">';
      var tp='';
      if(v.type==='static'){ tp='<span style="color:#1890ff">静态分配</span>'; }
      else if(v.type==='dhcp'){ tp='<span style="color:#389e0d">DHCP</span>'; }
      else if(v.type==='bind'){ tp='<span style="color:#d46b08">手动 · 有静态绑定</span>'; }
      else { tp='<span style="color:#888">手动配置</span>'; }
      var ipSrc;
      if(v.type==='static'){ ipSrc='静态绑定 <span style="color:#bbb">('+esc(v.bind_ip)+')</span>'; }
      else if(v.type==='dhcp'){ ipSrc='DHCP <span style="color:#bbb">('+esc(v.lease_ip)+')</span>'; }
      else if(v.bind_ip){ ipSrc='手动 <span style="color:#bbb">(绑定 '+esc(v.bind_ip)+')</span>'; }
      else { ipSrc='手动配置'; }
      // 已在静态分配中(type=bind 或绑定IP非空) → 不显示 +; 否则显示可点 +, 悬浮提示
      var addCell;
      if(v.bind_ip){ addCell='<span style="color:#ccc">—</span>'; }
      else { addCell='<button class="btn btn-sm" style="padding:0 6px;line-height:22px;min-width:26px" title="添加到DHCP静态分配" onclick="deviceBindModal(\''+esc(v.mac)+'\',\''+esc(v.name||'')+'\')">+</button>'; }
      var ipCell='<div class="dev-ip-v4">'+esc(v.ip)+'</div>'+
        '<div class="dev-ip-v6'+(v.ip6?'':' dev-ip-empty')+'">'+esc(v.ip6||'—')+'</div>';
      h+='<tr><td class="ta-c">'+addCell+'</td><td class="ta-c">'+name+'</td><td class="ta-c">'+esc(String(v.mac).toUpperCase())+'</td><td class="ta-c dev-ip-cell" title="'+(v.ip6?('IPv4: '+esc(v.ip)+'&#10;IPv6: '+esc(v.ip6)):('IPv4: '+esc(v.ip)))+'">'+ipCell+'</td><td class="ta-c">'+tp+'</td><td class="ta-c">'+ipSrc+'</td></tr>';
    });
    $('devicesBody').innerHTML=h||'<tr><td colspan="6" class="empty">未发现在线设备</td></tr>';
    if(fromBtn) toastRefreshOK('在线设备');
  }catch(e){
    showToast('加载失败: '+e.message,'error');
    $('devicesBody').innerHTML='<tr><td colspan="6" class="empty">加载失败</td></tr>';
  }finally{
    if(btn){ btn.innerHTML='🔄 刷新'; btn.disabled=false; }
  }
}

// 行内编辑设备名: 焦点离开(blur)即保存到本项目配置(不写系统DHCP)
async function saveDeviceName(el){
  if(!el) return;
  var mac=(el.getAttribute('data-mac')||'').trim();
  var val=el.value||'';
  if(!mac) return;
  // 没改就不调接口
  if(el.getAttribute('data-orig')===val) return;
  try{
    var d=await api('/api/dhcp/device-name?mac='+encodeURIComponent(mac)+'&name='+encodeURIComponent(val),'PUT',{});
    if(d&&d.success){
      // 保存后: 若清空则恢复显示系统主机名(display), 否则显示自定义名
      var shown=(d.display!=null&&d.display!=='')?d.display:val;
      el.value=shown;
      el.setAttribute('data-orig',shown);
      showToast('✅ 名称已保存'+(val?'：'+val:''),'success');
    } else {
      el.focus();
      showToast((d&&d.detail)||'保存失败','error');
    }
  }catch(e){
    el.focus();
    showToast('保存失败: '+e.message,'error');
  }
}

// 从「所有在线设备」表点击 + → 预填 MAC/主机名/IP 前缀, 弹「添加到DHCP静态分配」
function deviceBindModal(mac,name){
  $('modalBox').innerHTML=
    '<h4>➕ 添加到 DHCP静态分配</h4>'+
    formRow('名称', inputWithClear('bName', name))+
    formRow('MAC 地址','<input type="text" id="bMac" value="'+esc(String(mac).toUpperCase())+'" onblur="normMacEl(this)">')+
    formRow('IP 地址','<input type="text" id="bIp" value="'+esc(lanPrefixG)+'">')+
    formRow('网关','<select id="bTag" style="width:100%"></select>')+
    '<div style="color:#888;font-size:12px;margin-top:4px">IP 需在 '+esc(lanPrefixG)+'2 ~ '+esc(lanPrefixG)+'254 之间</div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button>'+
    '<button class="btn btn-primary" onclick="doSaveDeviceBind()">保存</button></div>';
  openModal();
  // 光标定位到 IP 输入框末尾, 方便直接补末尾数字
  (function(){
    var ip=$('bIp'); if(ip){ var L=ip.value.length; try{ ip.focus(); ip.setSelectionRange(L,L); }catch(e){} }
  })();
  // 填充网关下拉(默认 + 自定义)
  api('/api/dhcp/gateways').then(function(gd){
    var sel=$('bTag'); if(!sel)return;
    var opts='<option value="">'+esc(gwDefaultLabelG||'默认网关')+'</option>';
    (gd.data||[]).forEach(function(g){
      if(g.virtual) return;
      opts+='<option value="'+esc(g.id)+'">'+esc(g.gateway||g.id||g.title)+'</option>';
    });
    sel.innerHTML=opts;
  });
}async function doSaveDeviceBind(){
  var ip=$('bIp').value.trim();
  var pf=lanPrefixG||'';
  // IP 合法性: 必须是 LAN 前缀 + 2~254 的数字(或完整合法IP且落在池内)
  var suffix='';
  if(pf && ip.indexOf(pf)===0){ suffix=ip.slice(pf.length); }
  else if(/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && pf){ suffix=ip.slice(pf.length); }
  if(!pf){ showToast('无法获取 LAN 网段前缀，请手动填写完整 IP','error'); return; }
  if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)){ showToast('IP 格式非法','error'); return; }
  var n=parseInt(suffix,10);
  if(!(n>=2 && n<=254)){ showToast('IP 末段需在 2~254 之间（当前为 '+ip+'）','error'); return; }
  var body={name:$('bName').value,mac:$('bMac').value,ip:ip};
  var sel=$('bTag'); if(sel) body.tag=sel.value||'';
  var d=await api('/api/dhcp/bind','POST',body);
  showToast(d.message||(d.success?'已添加':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshDhcp();refreshDevices(false);}
}

// ================= DHCP 服务(地址池) =================
async function loadDhcpService(){
  try{
    var d=await api('/api/dhcp/service');
    if(!d.success){return}
    if(!dsNameEdited){ $('dsName').value='DHCP'; }  // 用户改过则不覆盖; 默认值固定为 DHCP
    // 服务接口下拉(可选)
    if(d.ifaces && d.ifaces.length){
      var opts=d.ifaces.map(function(f){return '<option value="'+esc(f)+'"'+(f===d.iface?' selected':'')+'>'+esc(f)+'</option>';}).join('');
      $('dsIface').innerHTML=opts;
    } else {
      $('dsIface').innerHTML='<option value="'+esc(d.iface||'lan')+'">'+esc(d.interface||d.iface||'lan')+'</option>';
    }
    $('dsMask').value=d.netmask||'255.255.255.0';
    $('dsGw').value=d.gateway||'';
    $('dsDns1').value=d.dns1||'223.5.5.5';
    $('dsDns2').value=d.dns2||'223.6.6.6';
    $('dsRemain').value=(d.remaining!=null?d.remaining:'')+' 个';
    dsLimit=parseInt(d.limit||'150',10)||150;
    renderDsAddr(d);  // 分段渲染客户端地址
  }catch(e){ }
}
// 掩码 -> 主机号开放段数(/24=1 /16=2 /8=3)
function maskHostSegments(mask){
  if(!mask) return 1;
  if(mask==='255.0.0.0') return 3;
  if(mask==='255.255.0.0') return 2;
  return 1;  // 255.255.255.0 /24 及其他
}
// 按掩码分段渲染客户端地址: 左侧前缀只读 + 右侧起始/结束各一套主机号框
function renderDsAddr(d){
  var startIp=(d.start_ip||''), endIp=(d.end_ip||'');
  var mask=d.netmask||'255.255.255.0';
  var segments=maskHostSegments(mask);  // 开放的主机号段数
  var sp=startIp.split('.'), ep=endIp.split('.');
  // 网络前缀段数 = 4 - segments
  var prefSegs=4-segments;
  var prefix=sp.slice(0,prefSegs).join('.');
  // 当前保留的偏移(供最后一段参考范围)
  dsStartLast=parseInt(sp[prefSegs]||'0',10)||0;
  dsEndLast=parseInt(ep[prefSegs]||'0',10)||0;
  // 生成一组(无侧标签): 前缀各段也用同尺寸只读框 + 主机号开放框, 视觉统一不跳动
  function group(arr, side){
    var h='';
    var preParts=prefix.split('.');
    for(var i=0;i<prefSegs;i++){
      h+='<input type="text" class="dsHost dsHostPref" value="'+esc(preParts[i]||'')+'" readonly style="width:52px;text-align:center;margin-right:2px;background:#f0f0f0;color:#888">';
      if(i<prefSegs-1) h+='<span style="color:#888">.</span>';
    }
    if(prefSegs>0) h+='<span style="color:#888">.</span>';
    for(var i=prefSegs;i<4;i++){
      var v=arr[i]||'';
      h+='<input id="dsHost_'+side+'_'+i+'" type="number" min="0" max="254" class="dsHost" data-pos="'+i+'" data-side="'+side+'" value="'+esc(v)+'" style="width:52px;text-align:center;margin-right:2px">';
      if(i<3) h+='<span style="color:#888">.</span>';
    }
    return h;
  }
  // 一行横向: [前缀.框..]  -  [前缀.框..]  (nowrap 保持一左一右, 无侧标签)
  $('dsAddrBox').innerHTML=
    '<div style="display:flex;align-items:center;gap:10px;flex-wrap:nowrap">'+
      '<div style="display:flex;align-items:center;gap:3px;white-space:nowrap">'+group(sp,'start')+'</div>'+
      '<span style="color:#888">-</span>'+
      '<div style="display:flex;align-items:center;gap:3px;white-space:nowrap">'+group(ep,'end')+'</div>'+
    '</div>';
  // 隐藏数字框上下箭头 + 输入框加大(用CSS类 dsHost 统一加样式)
  addDsHostCss();
  dsPrefix=prefix; dsPrefSegs=prefSegs; dsSegments=segments;
}
// 隐藏 number input 上下箭头 + 加大输入框
function addDsHostCss(){
  var st=document.getElementById('dsHostCss');
  if(st) return;
  st=document.createElement('style');
  st.id='dsHostCss';
  st.textContent=
    '.dsHost{font-size:13px;padding:3px 2px;border:1px solid #ccc;border-radius:5px;outline:none}'+
    '.dsHost:focus{border-color:#4096ff}'+
    '.dsHost::-webkit-outer-spin-button,.dsHost::-webkit-inner-spin-button{-webkit-appearance:none;margin:0}'+
    '.dsHost{-moz-appearance:textfield;appearance:textfield}';
  document.head.appendChild(st);
}
var dsNameEdited=false;  // 用户是否手动编辑过「名称」(纯前端展示, 不写配置)
var dsLimit=150;
var dsPrefix='192.168.100', dsPrefSegs=3, dsSegments=1, dsStartLast=100, dsEndLast=254;
function dsNameTouch(){ dsNameEdited=true; }
// 从分段框收集完整IP ('起始'/'结束')
function dsCollectIp(side){
  var boxes=document.querySelectorAll('.dsHost[data-side="'+side+'"]');
  var parts=dsPrefix.split('.');
  for(var i=0;i<4;i++){ if(i<dsPrefSegs) continue; parts.push(''); }
  // parts 重新对齐: 前 prefSegs 段=前缀; 后 segments 段=主机号
  var out=dsPrefix.split('.');
  var idx=0;
  for(var i=dsPrefSegs;i<4;i++){
    var b=boxes[idx]; idx++;
    var v=b?b.value.trim():'';
    out.push(v);
  }
  return out.join('.');
}
async function saveDhcpService(){
  var s=dsCollectIp('start');
  var e=dsCollectIp('end');
  var dns1=$('dsDns1').value.trim();
  var dns2=$('dsDns2').value.trim();
  var gw=$('dsGw').value.trim();
  var mask=$('dsMask').value.trim();
  function ip2int(ip){ var p=ip.split('.'); if(p.length!==4) return null; var n=0; for(var i=0;i<4;i++){ if(!/^\d+$/.test(p[i])) return null; var x=parseInt(p[i],10); if(x<0||x>254) return null; n=n*256+x; } return n; }
  var si=ip2int(s), ei=ip2int(e);
  if(si===null||ei===null){ showToast('客户端地址段需为 0~254 数字','error'); return; }
  // 校验主机号各段范围: 前缀已定, 校验最后一段 1~254, 中间段 0~254
  var sp=s.split('.'), ep=e.split('.');
  var lastStart=parseInt(sp[3],10);
  if(lastStart<1){ showToast('起始地址最后一段需 ≥1','error'); return; }
  if(ei<si){ showToast('结束地址需大于起始地址','error'); return; }
  var startOffset=ip2int(s)-ip2int(dsPrefix+'.0.0.0'.substring(0, (4-dsPrefSegs)*2)); // 占位, 下方重算
  // 重算 start 偏移: start_ip 相对网段基址(前缀<<(8*segments))
  var netBase=ip2int((dsPrefix+'.0.0.0').split('.')[0]+'.'+(dsPrefSegs<2?(dsPrefix.split('.')[1]||'0'):'0')+'.'+ (dsPrefSegs<3?(dsPrefix.split('.')[2]||'0'):'0')+'.0');
  // 简化: netBase = 前缀后面补 segments 个 0
  // 重新对齐: netBase = 前缀(网络号段)后面补 segments 个 0, 作为网段基址
  var netBaseArr=dsPrefix.split('.');
  for(var i=netBaseArr.length;i<4;i++) netBaseArr.push('0');
  var nbi=ip2int(netBaseArr.join('.'));
  var startOffset=si-nbi;  // 相对网段基址的偏移
  var limit=ei-si+1;       // 地址数量
  if(limit<1||limit>253){ showToast('地址数量需在 1~253','error'); return; }
  var body={start:String(startOffset),limit:String(limit),dns1:dns1,dns2:dns2,gateway:gw,netmask:mask};
  var d=await api('/api/dhcp/service','POST',body);
  showToast(d.message||(d.success?'已保存':'失败'),d.success?'success':'error');
  if(d.success){ loadDhcpService(); }
}
async function restartDhcpService(){
  var ok=await confirmAction(
    '⚠️ 将强制所有客户端刷新 DHCP 并重新获取 IP。\n\n点击确认后：<b>客户端会短暂断网重连</b>（几秒），已连接设备将立即重新申请新 IP。',
    { title:'⚠️ 重启', okText:'确认重启', cancelText:'取消' }
  );
  if(!ok){ return; }
  showToast('正在重启...','info');
  var d=await api('/api/dhcp/service/restart','POST');
  showToast(d.message||(d.success?'已重启':'重启失败'),d.success?'success':'error');
}
function openAddBind(){bindModal(null)}
function editBind(idx){
  // 简单:重新读取当前行
  bindModal(idx);
}
// ================= DHCP 网关(tag) 增删改查 =================
function openAddGw(){ gwModal(null); }
function editGw(id){ gwModal(id); }
function gwModal(id){
  $('modalBox').innerHTML=
    '<h4>'+(id===null?'➕ 添加标签':'✏️ 修改网关')+'</h4>'+
    '<div style="color:#b45309;background:#fef3c7;border:1px solid #fcd34d;border-radius:8px;padding:8px 12px;font-size:12px;margin-bottom:12px">⚠️ 添加 ID 时,请勿将 odhcpd 或网络接口名(如 lan/wan/wan6)作为 ID,此举将产生冲突。建议在 ID 前面加上前缀 <b>t_</b> 以杜绝此类冲突。</div>'+
    formRow('标题','<input type="text" id="gwTitle" placeholder="请输入...">')+
    formRow('ID','<input type="text" id="gwId" placeholder="请输入...">')+
    formRow('网关','<input type="text" id="gwGateway" placeholder="请输入...">')+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button>'+
    '<button class="btn btn-primary" onclick="doSaveGw(\''+(id===null?'':id)+'\')">确定</button></div>';
  openModal();
  if(id!==null){
    $('gwId').disabled=true; $('gwId').style.opacity='.6';   // 编辑不改ID
    api('/api/dhcp/gateways').then(function(d){
      var g=(d.data||[]).filter(function(x){return x.id===id;})[0];
      if(g){ $('gwTitle').value=g.title||''; $('gwId').value=g.id; $('gwGateway').value=g.gateway||''; }
    });
  }
}
async function doSaveGw(id){
  var body={title:$('gwTitle').value,id:$('gwId').value,gateway:$('gwGateway').value};
  var d;
  if(id===''){ d=await api('/api/dhcp/gateway','POST',body); }
  else { d=await api('/api/dhcp/gateway/'+encodeURIComponent(id),'PUT',body); }
  showToast(d.message||(d.success?'已保存':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshDhcp()}
}
async function delGw(id){
  var ok=await confirmAction('确定要删除网关 <b>['+esc(id)+']</b> 吗?');
  if(!ok) return;
  var d=await api('/api/dhcp/gateway/'+encodeURIComponent(id),'DELETE');
  showToast(d.message||(d.success?'已删除':'失败'),d.success?'success':'error');
  if(d.success) refreshDhcp();
}
function bindModal(idx){
  // 新增时根据网关计算予填 IP 前缀(如 192.168.1.), 实际填入输入框不是占位符
  var ipPref = (idx===null) ? (lanPrefixG||'') : '';
  $('modalBox').innerHTML=
    '<h4>'+(idx===null?'➕ 新增':'✏️ 修改')+' DHCP静态分配</h4>'+
    formRow('名称','<input type="text" id="bName">')+
    formRow('MAC 地址','<input type="text" id="bMac" placeholder="AA:BB:CC:DD:EE:FF" onblur="normMacEl(this)">')+
    formRow('IP 地址','<input type="text" id="bIp" value="'+esc(ipPref)+'">')+
    formRow('网关','<select id="bTag" style="width:100%"></select>')+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button>'+
    '<button class="btn btn-primary" onclick="doSaveBind(\''+(idx===null?'':idx)+'\')">保存</button></div>';
  openModal();
  // 光标定位到 IP 输入框末尾, 方便直接补末尾数字
  if(idx===null){
    (function(){
      var ip=$('bIp'); if(ip && ip.value){ var L=ip.value.length; try{ ip.focus(); ip.setSelectionRange(L,L); }catch(e){} }
    })();
  }
  // 异步加载网关选项(默认 + 自定义)
  var curTag='';
  if(idx!==null){
    api('/api/dhcp/binds').then(function(d){
      var b=(d.data||[])[idx];
      if(b){$('bName').value=b.name||'';$('bMac').value=String(b.mac||'').toUpperCase();$('bIp').value=b.ip;curTag=b.tag||'';fillBindGwSel()}
    });
  }
  function fillBindGwSel(){
    api('/api/dhcp/gateways').then(function(gd){
      var sel=$('bTag'); if(!sel)return;
      var opts='<option value="">'+esc(gwDefaultLabelG||'默认网关')+'</option>';
      (gd.data||[]).forEach(function(g){
        if(g.virtual) return;  // 虚拟展示条目不进下拉选项
        opts+='<option value="'+esc(g.id)+'"'+(curTag===g.id?' selected':'')+'>'+esc(g.gateway||g.id||g.title)+'</option>';
      });
      sel.innerHTML=opts;
    });
  }
  if(idx===null){ fillBindGwSel(); }
}
async function doSaveBind(idx){
  var body={name:$('bName').value,mac:$('bMac').value,ip:$('bIp').value};
  var sel=$('bTag'); if(sel) body.tag=sel.value||'';
  var url=idx===''?'/api/dhcp/bind':'/api/dhcp/bind/'+idx;
  var d=await api(url,idx===''?'POST':'PUT',body);
  showToast(d.message||(d.success?'已保存':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshDhcp()}
}
async function saveBindGw(idx,tag){
  // 表格行内下拉改变: 只更新该绑定的 tag(不重刷整表)
  try{
    var d=await api('/api/dhcp/binds');
    var b=(d.data||[])[idx]; if(!b){return}
    if(b.tag===tag){return}
    var r=await api('/api/dhcp/bind/'+idx,'PUT',{name:b.name,mac:b.mac,ip:b.ip,leasetime:b.leasetime,tag:tag});
    showToast(r.message||(r.success?'已更新':'失败'),r.success?'success':'error');
  }catch(e){showToast('保存网关失败: '+e.message,'error')}
}
async function exportBinds(){
  try{
    var d=await api('/api/dhcp/binds');
    var list=(d.data||[]).map(function(b){return {name:b.name,mac:b.mac,ip:b.ip};});
    if(!list.length){ showToast('当前没有可导出的静态分配','warning'); return; }
    var ts=new Date().toISOString().slice(0,19).replace(/[T:]/g,'-');
    var blob=new Blob([JSON.stringify(list,null,2)],{type:'application/json'});
    var a=document.createElement('a');
    var url=URL.createObjectURL(blob);
    a.href=url;
    a.download='dhcp_静态分配_'+ts+'.json';
    document.body.appendChild(a);a.click();a.remove();
    // 关键: 不能立即 revokeObjectURL(浏览器可能因URL已释放而取消下载).
    // 延迟到下载完成后释放; setTimeout 延迟足够让浏览器开始下载.
    setTimeout(function(){ try{URL.revokeObjectURL(url);}catch(e){} }, 1000);
    showToast('已导出 '+list.length+' 条','success');
  }catch(e){ showToast('导出失败: '+e.message,'error'); }
}
function importBinds(){
  var inp=document.createElement('input');
  inp.type='file'; inp.accept='.json,application/json';
  inp.onchange=function(){
    var f=inp.files&&inp.files[0]; if(!f) return;
    var reader=new FileReader();
    reader.onload=async function(ev){
      try{
        var arr=JSON.parse(ev.target.result);
        if(!Array.isArray(arr)) throw new Error('文件格式不是列表');
        var ok=0, fail=0;
        for(var i=0;i<arr.length;i++){
          var it=arr[i]||{};
          if(!it.mac || !it.ip){ fail++; continue; }
          try{
            var r=await api('/api/dhcp/bind','POST',{name:it.name||'',mac:it.mac,ip:it.ip});
            if(r.success){ ok++; } else { fail++; }
          }catch(e){ fail++; }
        }
        refreshDhcp();
        showToast('导入完成: 成功 '+ok+' 条, 失败 '+fail+' 条', fail? 'warning':'success');
      }catch(e){ showToast('导入失败: '+e.message,'error'); }
    };
    reader.readAsText(f);
  };
  inp.click();
}
async function delBind(idx){
  var ok=await confirmAction('确定要删除这条 DHCP 静态绑定吗?');
  if(!ok) return;
  var d=await api('/api/dhcp/bind/'+idx,'DELETE');
  showToast(d.message||(d.success?'已删除':'失败'),d.success?'success':'error');
  if(d.success)refreshDhcp();
}
async function applyDhcp(){var d=await api('/api/dhcp/apply','POST');showToast(d.message||(d.success?'已应用':'失败'),d.success?'success':'error')}

// ==================== IPv6 ====================
// ==================== IPv6 设置(模式切换) ====================
// 5 档模式: pd/nat/relay/half/off; 每个选项一个容器+右侧「执行」按钮, 点后弹窗确认再生效
var ipv6Modes=[];
var ipv6CurMode='';

async function loadIpv6Modes(){
  try{
    var o=await api('/api/ipv6/options');
    ipv6Modes=(o.data||[]);
    var st=await api('/api/ipv6/status');
    ipv6CurMode=(st.data||{}).mode||'';
    renderIpv6Modes();
  }catch(e){
    showToast('加载失败: '+e.message,'error');
    $('ipv6ModeList').innerHTML='<div style="color:#999;font-size:13px;text-align:center;padding:30px 0">加载失败</div>';
  }
}

function ipv6ModeKey(name_key){
  // 由 key 找展示名
  var m=ipv6Modes.filter(function(x){return x.key===name_key;})[0];
  return m?m.name:name_key;
}

function renderIpv6Modes(){
  var cur=ipv6CurMode;
  $('ipv6CurMode').innerHTML = cur ? (ipv6ModeKey(cur)+' <span style="color:#52c41a;font-size:12px">●</span>') : '未检测到(或为网关模式)';
  if(!ipv6Modes.length){ $('ipv6ModeList').innerHTML='<div style="color:#999;font-size:13px;text-align:center;padding:30px 0">暂无模式选项</div>'; return; }
  var h='';
  ipv6Modes.forEach(function(m){
    var active = (cur===m.key);
    h+='<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 16px;border:1px solid '+(active?'#52c41a':'var(--border)')+';border-radius:10px;background:'+(active?'#f6ffed':'var(--card)')+'">'+
       '<div style="min-width:0">'+
         '<div style="font-size:14px;font-weight:600;color:var(--text)">'+esc(m.name)+(active?' <span style="color:#52c41a;font-size:12px;font-weight:400">(当前)</span>':'')+'</div>'+
         '<div style="font-size:12px;color:#888;margin-top:4px;word-break:break-word">'+esc(m.desc)+'</div>'+
       '</div>'+
       '<button class="btn '+(active?'btn-success':'btn-primary')+'" style="flex-shrink:0;white-space:nowrap" onclick="confirmIpv6Apply(\''+m.key+'\')">▶ 执行</button>'+
       '</div>';
  });
  $('ipv6ModeList').innerHTML=h;
}

function confirmIpv6Apply(key){
  var m=ipv6Modes.filter(function(x){return x.key===key;})[0];
  if(!m) return;
  _noClickClose=true;  // 禁用点击空白关闭(默认弹窗规范)
  $('modalBox').innerHTML=
      '<h4 style="margin:0 0 14px;font-size:16px">⚠️ 确认切换 IPv6 模式</h4>'+
      '<div style="font-size:14px;line-height:1.7;color:#333">将切换到 <b>'+esc(m.name)+'</b><br>'+esc(m.desc)+'</div>'+
      (m.need_kmod?'<div style="margin-top:12px;padding:10px 12px;background:#fffbe6;border:1px solid #ffe58f;border-radius:8px;font-size:12px;color:#ad6800">⚠️ 该模式需要内核模块 kmod-ipt-nat6(安装本项目时已自动安装)</div>':'')+
      '<div style="margin-top:12px;color:#999;font-size:12px">切换后将重载网络/odhcpd/dnsmasq, 可能短暂断网</div>'+
      '<div class="modal-actions">'+
        '<button class="btn" id="ipv6CancelBtn" style="background:#f0f0f0">取消</button>'+
        '<button class="btn btn-primary" id="ipv6OkBtn">确认执行</button>'+
      '</div>';
  openModal();
  $('ipv6CancelBtn').onclick=function(){ closeModal(); };
  $('ipv6OkBtn').onclick=function(){ closeModal(); doApplyIpv6Mode(key); };
}

async function doApplyIpv6Mode(key){
  showToast('正在应用 IPv6 模式...','info');
  try{
    var d=await api('/api/ipv6/mode','POST',{mode:key});
    if(d && d.success){ showToast(d.message||'已应用','success',3500); }
    else{ showToast((d&&d.message)||'应用失败','error',6000); }
  }catch(e){
    showToast('应用失败: '+e.message,'error',6000);
  }
  // 刷新当前模式显示
  try{
    var st=await api('/api/ipv6/status');
    ipv6CurMode=(st.data||{}).mode||'';
    renderIpv6Modes();
  }catch(e){}
}

// ==================== 虚拟 MAC ====================
// ==================== 多 IPv6 地址 ====================
// ===== 列表排序偏好 (DDNS/端口转发 表头点击排序, 存服务器) =====
var uiSortDDNS={key:'domain',dir:'asc'};   // {key:'domain'|'remark', dir:'asc'|'desc'}
var uiSortPM={key:'addr',dir:'asc'};       // {key:'addr'|'remark'|'target', dir:'asc'|'desc'}
var uiSortRP={key:'',dir:'asc'};           // 反向代理: {key:'remark'|'listen'|'target'|'cert', dir:'asc'|'desc'}
var uiSortCERT={key:'',dir:'asc'};         // SSL证书: {key:'name'|'type'|'expire'|'domain', dir:'asc'|'desc'}
var RP_SORT_KEYS=['remark','listen','target','cert'];
var CERT_SORT_KEYS=['name','type','expire','domain'];

// ===== 排序比较器 (符合主人规则: 字母永远在汉字前, 汉字按拼音首字母) =====
// 语言等级: 0=字母/数字(最前), 1=汉字, 2=其他
// 单字符分类: 数字(0) < 字母(1) < 汉字(2) < 其它(3)
function chRank(ch){
  if(/[0-9]/.test(ch)) return 0;
  if(/[a-zA-Z]/.test(ch)) return 1;
  if(/[\u4e00-\u9fff]/.test(ch)) return 2;
  return 3;
}
// 整串语言分类(2026-08-23 主人新增规则):
//   纯数字(0) > 含数字的(1) > 纯英文(2) > 含英文的(3) > 纯汉字(4) > 其它(5)
//   例: "123"(0) > "12号店"(1) > "NAS"(2) > "店WG发卡"(3) > "店网络设置"(4)
function nameRank(s){
  s=String(s||'');
  if(!s) return 5;
  var hasDigit=/[0-9]/.test(s);
  var hasLetter=/[a-zA-Z]/.test(s);
  var hasHan=/[\u4e00-\u9fff]/.test(s);
  if(hasDigit){
    // 纯数字 = 无字母无汉字; 否则算含数字(混合, 如 12号店 / NAS123)
    return (hasLetter||hasHan)?1:0;
  }
  if(hasLetter){
    // 纯英文 = 无汉字; 否则算含英文(如 店WG发卡)
    return hasHan?3:2;
  }
  return 4; // 纯汉字
}
// 多语言比较: 先按整串分类(纯数字>含数字>纯英文>含英文>纯汉字>, 分类固定不受升降序影响);
// 同类内按字符本身(不区分大小写), 受 dir 控制
function cmpGroupKey(a,b,dir){
  a=String(a||''); b=String(b||'');
  var ra=nameRank(a), rb=nameRank(b);
  if(ra!==rb) return ra-rb;   // 整串分类固定, 不受方向影响
  var len=Math.max(a.length,b.length);
  for(var i=0;i<len;i++){
    var ca=a.charAt(i), cb=b.charAt(i);
    if(ca===cb) continue;
    var la=ca.toLowerCase(), lb=cb.toLowerCase();
    if(la!==lb) return (la<lb?-1:1)*(dir==='desc'?-1:1);  // 同类内按字符, 方向生效
  }
  return a.length-b.length;
}
// IPv6 地址展开成 8 段数字(处理 :: 压缩)
function ipv6NumSegs(addr){
  addr=(addr||'').split('%')[0];
  var d=addr.split('::'), head=[], tail=[];
  if(d.length===2){ head=d[0].split(':').filter(Boolean); tail=d[1].split(':').filter(Boolean); }
  else { head=addr.split(':').filter(Boolean); }
  var pad=8-head.length-tail.length;
  if(pad<0) pad=0;
  var all=head.concat(new Array(pad).fill('0'),tail).slice(0,8);
  return all.map(function(h){ return parseInt(h||'0',16)||0; });
}
// IPv6 数值比较(逐段比较, ::2 < ::10, 不受升降序影响)
function cmpIpv6(a,b){
  var aa=ipv6NumSegs(a), bb=ipv6NumSegs(b);
  for(var i=0;i<8;i++){ if(aa[i]!==bb[i]) return aa[i]-bb[i]; }
  return 0;
}
// 监听地址/目标地址列排序: 只按当前列(key), 相等返回0(保持稳定), 不回退其它列(2026-08-23 主人要求)
function cmpDomainPort(ka,kb,pa,pb,dir){
  return cmpGroupKey(ka,kb,dir);
}
// 备注列排序: 只按备注, 相等返回0(保持稳定), 不回退其它列(2026-08-23 主人要求)
function cmpRemarkKey(ka,kb,da,db,dir){
  return cmpGroupKey(ka,kb,dir);
}

// 从服务器加载排序偏好
async function loadUiSort(){
  try{ var d=await api('/api/multiipv6/ui-sort'); if(d&&d.data){
    if(d.data.ddns) uiSortDDNS=d.data.ddns;
    if(d.data.portmap) uiSortPM=d.data.portmap;
    if(d.data.rp){
      var _rk=RP_SORT_KEYS.indexOf(d.data.rp.key)>=0?d.data.rp.key:'';
      uiSortRP={key:_rk,dir:d.data.rp.dir==='desc'?'desc':'asc'};
    }
    if(d.data.cert){
      var _ck=CERT_SORT_KEYS.indexOf(d.data.cert.key)>=0?d.data.cert.key:'';
      uiSortCERT={key:_ck,dir:d.data.cert.dir==='desc'?'desc':'asc'};
    }
    if(d.data.vm && d.data.vm.dir) vmSortDir=d.data.vm.dir;   // 多IPv6名称排序方向
    updateSortArrows();
    // 修复(2026-08-23 主人要求): 读回服务器排序后, 按当前激活分类重新渲染, 避免
    // loadUiSort 异步晚于首屏渲染导致"表头箭头对、列表内容按默认排序"(刷新后排序不生效)的竞态。
    if(typeof currentTab!=='undefined'){
      if(currentTab==='portfwd'){ if(typeof refreshPortMap==='function') refreshPortMap(); }
      else if(currentTab==='ddns'){ if(typeof refreshDdns==='function') refreshDdns(); }
      else if(currentTab==='virtmac'){ if(typeof refreshVirtMac==='function') refreshVirtMac(); }
      else if(currentTab==='rp'){ if(typeof refreshRp==='function') refreshRp(); }
      else if(currentTab==='cert'){ if(typeof refreshCert==='function') refreshCert(); }
    }
  }}catch(e){}
}
// 保存排序偏好到服务器
async function saveUiSort(){
  try{ await api('/api/multiipv6/ui-sort','POST',{ddns_key:uiSortDDNS.key,ddns_dir:uiSortDDNS.dir,portmap_key:uiSortPM.key,portmap_dir:uiSortPM.dir,rp_key:uiSortRP.key,rp_dir:uiSortRP.dir,cert_key:uiSortCERT.key,cert_dir:uiSortCERT.dir}); }catch(e){}
}
// 刷新表头箭头
function updateSortArrows(){
  var a1=document.getElementById('ddnsSortDomain'),a2=document.getElementById('ddnsSortRemark');
  if(a1) a1.textContent=uiSortDDNS.key==='domain'?(uiSortDDNS.dir==='asc'?'▾':'▴'):'▾';
  if(a2) a2.textContent=uiSortDDNS.key==='remark'?(uiSortDDNS.dir==='asc'?'▾':'▴'):'▾';
  var b1=document.getElementById('pmSortAddr'),b2=document.getElementById('pmSortRemark'),b3=document.getElementById('pmSortTarget');
  if(b1) b1.textContent=uiSortPM.key==='addr'?(uiSortPM.dir==='asc'?'▾':'▴'):'▾';
  if(b2) b2.textContent=uiSortPM.key==='remark'?(uiSortPM.dir==='asc'?'▾':'▴'):'▾';
  if(b3) b3.textContent=uiSortPM.key==='target'?(uiSortPM.dir==='asc'?'▾':'▴'):'▾';
  var rpMap={remark:'rpSortRemark',listen:'rpSortListen',target:'rpSortTarget',cert:'rpSortCert'};
  Object.keys(rpMap).forEach(function(k){
    var el=document.getElementById(rpMap[k]);
    if(el) el.textContent=uiSortRP.key===k?(uiSortRP.dir==='asc'?'▾':'▴'):'▾';
  });
  var certMap={name:'certSortName',type:'certSortType',expire:'certSortExpire',domain:'certSortDomain'};
  Object.keys(certMap).forEach(function(k){
    var el=document.getElementById(certMap[k]);
    if(el) el.textContent=uiSortCERT.key===k?(uiSortCERT.dir==='asc'?'▾':'▴'):'▾';
  });
}
// 切换DDNS排序: key=domain|remark
function toggleDdnsSort(key){
  if(uiSortDDNS.key===key){ uiSortDDNS.dir=(uiSortDDNS.dir==='asc')?'desc':'asc'; }  // 两态切换
  else{ uiSortDDNS.key=key; uiSortDDNS.dir='asc'; }
  saveUiSort(); updateSortArrows();
  // 只对已加载数据做前端重排, 不重新请求接口
  if(_ddnsListLoaded) renderDdnsList(); else refreshDdns();
}
// 切换端口转排序: key=addr|remark
function togglePmSort(key){
  if(uiSortPM.key===key){ uiSortPM.dir=(uiSortPM.dir==='asc')?'desc':'asc'; }
  else{ uiSortPM.key=key; uiSortPM.dir='asc'; }
  saveUiSort(); updateSortArrows();
  // 只对已加载数据做前端重排, 不重新请求接口
  if(_pmListLoaded) renderPortMapList(); else refreshPortMap();
}
// 切换反向代理排序: key=remark|listen|target|cert
function toggleRpSort(key){
  if(RP_SORT_KEYS.indexOf(key)<0) return;
  if(uiSortRP.key===key){ uiSortRP.dir=(uiSortRP.dir==='asc')?'desc':'asc'; }
  else{ uiSortRP.key=key; uiSortRP.dir='asc'; }
  saveUiSort(); updateSortArrows();
  // 只对已加载数据做前端重排, 不重新请求接口
  if(_rpListLoaded) renderRpList(); else refreshRp();
}
// 切换SSL证书排序: key=name|type|expire|domain
function toggleCertSort(key){
  if(CERT_SORT_KEYS.indexOf(key)<0) return;
  if(uiSortCERT.key===key){ uiSortCERT.dir=(uiSortCERT.dir==='asc')?'desc':'asc'; }
  else{ uiSortCERT.key=key; uiSortCERT.dir='asc'; }
  saveUiSort(); updateSortArrows();
  // 只对已加载数据做前端重排, 不重新请求接口(避免重新跑 openssl + 拉日志)
  if(_certListLoaded) renderCertList(); else refreshCert();
}

// ===== 多IPv6 名称列排序: 数字最上→英文→汉字(固定类别顺序), 箭头只切类别内方向 =====
var vmSortDir='desc';      // 类别内方向(desc=从大到小 / asc=从小到大), 默认从大到小
var vmSortLoaded=false;    // 是否已从服务器加载持久化方向(只加载一次, 避免覆盖用户刚点的)
function vmCharRank(ch){
  if(/[0-9]/.test(ch)){ return 0; }      // 数字最上
  if(/[a-zA-Z]/.test(ch)){ return 1; }   // 英文中间
  if(/[\u4e00-\u9fff]/.test(ch)){ return 2; } // 汉字
  return 3;                               // 其它(空格/符号等)最下
}
function vmNameCompare(a,b){
  var sa=String(a.name||''), sb=String(b.name||'');
  // 整串分类(2026-08-23 主人新规则): 纯数字>含数字>纯英文>含英文>纯汉字, 固定不受方向影响
  var ra=nameRank(sa), rb=nameRank(sb);
  if(ra!==rb){ return ra-rb; }
  var dir=(vmSortDir==='desc')?-1:1;
  var len=Math.max(sa.length, sb.length);
  // 同类内按字符(不区分大小写), 方向由箭头决定
  for(var i=0;i<len;i++){
    var ca=sa.charAt(i), cb=sb.charAt(i);
    if(ca===cb) continue;
    var la=ca.toLowerCase(), lb=cb.toLowerCase();
    if(la!==lb){ return (la<lb?-1:1)*dir; }
  }
  return sa.length-sb.length;
}
function vmToggleSort(){
  vmSortDir=(vmSortDir==='desc')?'asc':'desc';
  // 拖拽/禁用的指针已停用: 只对已加载数据做前端重排, 不重新请求接口
  if(_vmListLoaded) renderVirtMacList(); else refreshVirtMac();
  // 持久化到服务器(从api/ui-sort读取路径一致), 刷新不恢复默认
  try{
    api('/api/multiipv6/ui-sort','POST',{vm_dir:vmSortDir}).catch(function(){});
  }catch(e){}
}

var _vmListData=[];
var _vmListLoaded=false;
function renderVirtMacList(){
  if(!$('virtmacBody')) return;
  var h='';
  // 名称列排序: 数字最上→英文→汉字(固定类别顺序, 箭头只切类别内方向), 不再按IPv6地址排序
  var vmDir = vmSortDir;   // 类别内方向
  var vmArrow = $('#vmSortArrow');
  if(vmArrow){ vmArrow.textContent = (vmDir==='desc' ? '▾' : '▴'); }
  var vmList=(_vmListData||[]).slice().sort(vmNameCompare);
  var vmFixed=vmList.filter(function(v){return v.id==='453c0321';});
  var vmRest=vmList.filter(function(v){return v.id!=='453c0321';});
  vmFixed.concat(vmRest).forEach(function(v){
    h+='<tr>';
    if(v.id==='453c0321'){
      h+='<td><input type="text" class="name-edit" value="'+esc(v.name)+'" readonly title="iStoreOS 默认条目不可改名" style="background:#f5f5f5;color:#888;cursor:not-allowed"></td>';
    }else{
      h+='<td><input type="text" class="name-edit" value="'+esc(v.name)+'"';
      h+=' onblur="multiIpv6Rename(\''+v.id+'\',this.value)" onkeydown="if(event.key===\'Enter\')this.blur()"></td>';
    }
    h+='<td><code style="font-size:12px">'+esc(v.ipv6||'(待分配)')+'</code></td>';
    // 启停:发光开关(黑色圆圈,开=绿色发光),可点击; iStoreOS 默认条目固定不可停用
    if(v.id==='453c0321'){
      h+='<td style="text-align:center;cursor:not-allowed" title="iStoreOS 默认条目不可停用">';
      h+='<span class="led-switch '+(v.enabled?'on':'off')+'" style="pointer-events:none;opacity:.8"></span></td>';
    }else{
      h+='<td style="text-align:center;cursor:pointer" onclick="multiIpv6Toggle(\''+v.id+'\','+(!v.enabled)+')" title="点击'+(v.enabled?'停用':'启用')+'">';
      h+='<span class="led-switch '+(v.enabled?'on':'off')+'"></span></td>';
    }
    if(v.id==='453c0321'){
      h+='<td style="text-align:center"><button class="btn btn-sm" disabled title="iStoreOS 默认监听条目不可删除">不可删</button></td>';
    }else{
      h+='<td style="text-align:center"><button class="btn btn-sm btn-danger" onclick="multiIpv6Delete(\''+v.id+'\')">删除</button></td>';
    }
    h+='</tr>';
  });
  $('virtmacBody').innerHTML=h||'<tr><td colspan="4" class="empty">暂无条目,在下方输入名称添加</td></tr>';
}

async function refreshVirtMac(){
  try{
    loadUiAccessSel();   // 首页访问控制下拉框(不阻塞主列表)
    var d=await api('/api/virtmac/list');
    // 填充接口下拉(只列真实网卡,默认选中当前生效接口);无条件重建保证总有内容
    var ifaceSel=$('multiIpv6Iface');
    if(ifaceSel){
      try{
        var ifs=await api('/api/sys/interfaces');
        if(ifs.data && ifs.data.length){
          ifaceSel.innerHTML=ifs.data.map(function(x){return '<option value="'+esc(x.name)+'">'+esc(x.name)+'</option>'}).join('');
        }
      }catch(e){/* 忽略设备列表失败 */}
      if(d.iface && ifaceSel.querySelector('option[value="'+d.iface+'"]')){
        ifaceSel.value=d.iface;
      }
    }
    // 排序方向从服务器持久化(ui-sort.vm.dir)加载一次, 刷新不恢复默认
    if(!vmSortLoaded){
      vmSortLoaded=true;
      try{
        var ss=await api('/api/multiipv6/ui-sort');
        if(ss&&ss.data&&ss.data.vm&&(ss.data.vm.dir==='asc'||ss.data.vm.dir==='desc')){
          vmSortDir=ss.data.vm.dir;
        }
      }catch(e){}
    }
    _vmListData=(d&&d.data)||[];
    _vmListLoaded=true;
    renderVirtMacList();
  }catch(e){showToast('加载失败: '+e.message,'error')}
}

// ===== 首页(80) IPv6 访问控制: 多IPv6页右侧下拉框 =====
// 选项顺序: 所有接口地址(默认) / 多IPv6条目 / wan口; 仅公网 IPv6(排除 fe80/fd/fc/::)
// 自定义 dropdown(等宽展开), 选项显示 名称+地址
var uaItems=[];          // {value,name,ip,label}
var uaSelected='all';    // 当前选中 value
var curUaBeforePick='';  // 本次点击前选中值(取消时回退)
async function loadUiAccessSel(){
  // 已固定为 iStoreOS 条目，只展示提示，不再提供选择
  var valEl=$('uiAccessVal');
  if(valEl){ valEl.textContent='iStoreOS'; }
}
function uaRender(){
  var menu=$('uiAccessMenu'), valEl=$('uiAccessVal'); if(!menu) return;
  if(!uaItems.length){
    menu.innerHTML='<div class="ua-opt">等待 IPv6 地址下发…</div>';
    valEl.textContent='等待地址下发';
    return;
  }
  var h='';
  // 默认项(无分组)
  uaItems.forEach(function(it){
    if(it.label){ return; }
    h+='<button class="ua-opt'+(it.value===uaSelected?' sel':'')+'" onclick="uaPick(\''+esc(it.value)+'\')"><span class="ua-opt-name">'+esc(it.name)+'</span></button>';
  });
  // 有分组项: 多IPv6条目 + wan
  var grpOrder=['多IPv6条目','wan口'];
  grpOrder.forEach(function(g){
    var grp=uaItems.filter(function(it){return it.label===g;});
    if(!grp.length) return;
    if(grp.length===1 && g==='wan口') h+='<div class="ua-grp">WAN 口地址</div>';
    else h+='<div class="ua-grp">'+esc(g)+'</div>';
    grp.forEach(function(it){
      h+='<button class="ua-opt'+(it.value===uaSelected?' sel':'')+'" onclick="uaPick(\''+esc(it.value)+'\')"><span class="ua-opt-name">'+esc(it.name)+'</span>'+
         (it.ip?'<span class="ua-opt-ip">'+esc(it.ip)+'</span>':'')+'</button>';
    });
  });
  menu.innerHTML=h||'<div class="ua-opt">无可用公网地址</div>';
  // 触发框文字
  var cur=uaItems.filter(function(it){return it.value===uaSelected;})[0];
  valEl.textContent=cur?cur.name:'等待地址下发';
}
function uaDropToggle(){
  var drop=$('uiAccessDrop'); if(!drop) return;
  var open=drop.classList.toggle('open');
  if(!open) return;
  // 点击外部关闭
  if(!uaDropToggle._bound){ uaDropToggle._bound=true;
    document.addEventListener('click',function(ev){
      var d=$('uiAccessDrop'); if(!d) return;
      if(!d.contains(ev.target)){ d.classList.remove('open'); }
    });
  }
}
function uaPick(val){
  $('uiAccessDrop').classList.remove('open');
  if(val===uaSelected) return;
  curUaBeforePick=uaSelected;
  uaSelected=val;
  uaRender();
  uiAccessApply(val);
}


async function uiAccessApply(val){
  val=val||uaSelected||'';
  var body=null;
  if(val.indexOf('item:')===0){ body={mode:'item',item_id:val.slice(5)}; }
  else if(val==='wan'){ body={mode:'wan'}; }
  if(!body){ showToast('请选择 iStoreOS 条目','error'); return; }
  // 弹自定义确认框(避免误操作, 且要提示会改 80/22/443 端口监听)
  var hint='将只允许选中的那条 IPv6 访问 iStoreOS 首页(80)、SSH(22) 和 HTTPS(443), 其他 IPv6 的 80、22、443 将空出(可做端口转发)。IPv4 不受影响。';
  var ok=await confirmAction(hint, {title:'⚠️ 确认修改 80/22/443 端口监听范围', okText:'确认', cancelText:'取消'});
  if(!ok){ uaSelected=curUaBeforePick||''; uaRender(); return; }
  var d=await api('/api/multiipv6/ui-access','POST',body);
  showToast(d.message||(d.success?'已应用':'失败'),d.success?'success':'error');
}

async function multiIpv6SetIface(){
  var iface=$('multiIpv6Iface').value||'';
  try{
    var d=await api('/api/virtmac/iface','PUT',{iface:iface});
    showToast(d.message||(d.success?'已保存':'保存失败'),d.success?'success':'error');
    if(d.success)refreshVirtMac();
  }catch(e){showToast('保存失败: '+e.message,'error')}
}
async function multiIpv6Create(){
  var name=($('newVirtMacName').value||'').trim();
  if(!name){showToast('请输入名称','error');return}
  var d=await api('/api/virtmac/create','POST',{name:name});
  showToast(d.message||(d.success?'已创建':'失败'),d.success?'success':'error');
  if(d.success){$('newVirtMacName').value='';refreshVirtMac()}
}
async function multiIpv6Rename(id,val){
  var name=(val||'').trim();
  if(!name){refreshVirtMac();return}
  var d=await api('/api/virtmac/update/'+id,'PUT',{name:name});
  if(!d.success)showToast(d.message||'保存失败','error');
  refreshVirtMac();
}
async function multiIpv6Toggle(id,enabled){
  var d=await api('/api/virtmac/update/'+id,'PUT',{enabled:enabled});
  showToast(d.message||'...',d.success?'success':'error');
  if(d.success)refreshVirtMac();
}
async function multiIpv6Delete(id){
  if(id==='453c0321'){ showToast('iStoreOS 是默认监听条目，不可删除','error'); return; }
  // 联动: 探测该条目是否被 DDNS 记录绑定
  var linked=[];
  try{
    var probe=await api('/api/virtmac/ddns-check/'+id);
    linked=(probe&&probe.data&&probe.data.domains)||[];
  }catch(e){}
  if(linked&&linked.length){
    // 有DDNS绑定: 提示同步删除
    var act=await confirmAction(
      '<b>该条目被 DDNS 记录绑定：</b><br>'+esc(linked.join('、'))+'<br><span style="color:#888;font-size:13px">同步删除会连同这些 DDNS 记录一起删掉，仅删条目则保留 DDNS（将失效）。</span>',
      {title:'⚠️ 删除多IPv6条目', okText:'取消', actions:[
        {label:'仅删条目', value:'only', style:'background:#f0f0f0;color:#333'},
        {label:'同步删除(条目+DDNS)', value:'sync', style:'background:#ff4d4f;color:#fff'}
      ]}
    );
    if(act===false) return;
    var sync=act==='sync';
    var d;
    if(sync){ d=await api('/api/virtmac/delete/'+id+'?sync_ddns=true','DELETE'); }
    else{ d=await api('/api/virtmac/delete/'+id,'DELETE'); }
    showToast(d.message||'...',d.success?'success':'error');
    if(d.success){ refreshVirtMac(); try{refreshDdns&&refreshDdns();}catch(e){} }
  }else{
    var ok=await confirmAction('确定要删除这条虚拟MAC IPv6 条目吗?');
    if(!ok) return;
    var d=await api('/api/virtmac/delete/'+id,'DELETE');
    showToast(d.message||'...',d.success?'success':'error');
    if(d.success)refreshVirtMac();
  }
}

// ==================== DDNS ====================
// 多IPv6条目映射: id -> {name, iface} (DDNS列表IPv6来源列用,每次刷新重新加载保持最新)
async function loadDdnsItemMap(){
  try{
    var d=await api('/api/virtmac/list');
    var m={};
    (d.data||[]).forEach(function(x){ m[x.id]={name:x.name,iface:x.iface||''}; });
    return m;
  }catch(e){ return {}; }
}

var _ddnsListData=[];
var _ddnsItemMap={};
var _ddnsListLoaded=false;
function renderDdnsList(){
  if(!$('ddnsBody')) return;
  var h='';
  var itemMap=_ddnsItemMap||{};
  (_ddnsListData||[]).slice().sort(function(a,b){
    if(uiSortDDNS.key==='remark'){
      return cmpRemarkKey(a.remark||'',b.remark||'',a.domain||'',b.domain||'',uiSortDDNS.dir);
    }
    return cmpDomainPort(a.domain||'',b.domain||'',a.id||0,b.id||0,uiSortDDNS.dir);
  }).forEach(function(r,i){
    var st=r.status||'pending';
    var stc=st==='ok'?'green':(st==='fail'?'red':'gray');
    // IPv4 来源: 运营商下发 WAN IPv4 / 手动 / 禁用
    var src4='禁用';
    if(r.ipv4_source==='wan'){ src4='WAN IPv4（运营商下发）'; }
    else if(r.ipv4_source==='manual'){ src4='手动IPv4'; }
    // IPv6 来源: 物理网卡/WAN动态/多IPv6条目/手动IP/禁用
    var src6='禁用';
    if(r.ipv6_source==='wan'){ src6='WAN 动态'; }
    else if(r.ipv6_source==='iface'){
      src6='接口 '+esc(r.ipv6_iface||'?')+' 第'+(Number(r.ipv6_index)>=0?Number(r.ipv6_index)+1:'?')+'条';
    }
    else if(r.ipv6_item_id){
      var it=itemMap[r.ipv6_item_id];
      if(it){ src6=(it.name?it.name+' · ':'')+(it.iface?'多IPv6('+it.iface+')':'多IPv6'); }
      else{ src6='多IPv6(条目已删除)'; }
    } else if(r.ipv6 || r.ipv6_source==='manual'){
      src6='手动IP';
    }
    var lastIp='';
    if(r.last_ipv4){ lastIp+='v4: '+esc(r.last_ipv4); }
    if(r.last_ipv6){ lastIp+=(lastIp?'<br>':'')+'v6: '+esc(r.last_ipv6); }
    h+='<tr><td>'+esc(r.remark||'')+'</td><td>'+esc(r.domain)+'</td><td>'+esc(r.provider)+'</td>'+
       '<td>'+esc(src4)+'</td><td>'+esc(src6)+'</td><td>'+(lastIp||'-')+'</td>'+
       '<td><span class="badge badge-'+stc+'" title="'+esc(r.last_msg||'')+'">'+esc(st)+'</span></td>'+
       '<td><button class="btn btn-sm" onclick="editDdns(\''+esc((r.id!=null?r.id:i)+'')+'\')">✏️</button> '+
       '<button class="btn btn-sm btn-danger" onclick="delDdns(\''+esc((r.id!=null?r.id:i)+'')+'\')">🗑️</button></td></tr>';
  });
  $('ddnsBody').innerHTML=h||'<tr><td colspan="8" class="empty">暂无DDNS记录</td></tr>';
}
async function refreshDdns(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshDdns(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/ddns/records');
    var itemMap=await loadDdnsItemMap();
    _ddnsListData=(d&&d.data)||[];
    _ddnsItemMap=itemMap||{};
    _ddnsListLoaded=true;
    renderDdnsList();
    loadDdnsSettings();
    ddnsRefreshLogs();
    btns.forEach(function(b){btnLoading(b,false)});
    if(fromBtn) toastRefreshOK('DDNS');
  }catch(e){showToast('加载失败: '+e.message,'error');btns.forEach(function(b){btnLoading(b,false)})}
}

// ===== DDNS 轮询设置(全局) =====
async function loadDdnsSettings(){
  try{
    var d=await api('/api/ddns/settings');
    var s=d.data||{};
    var u=s.interval_unit||'sec';
    var val=s.interval||180;
    if(u==='min'){val=Math.round(val/60);}
    var el=$('ddnsInterval'); if(el) el.value=val;
    var tut=$('ddnsIntervalUnit'); if(tut) tut.value=u;
  }catch(e){}
}
async function saveDdnsInterval(){
  var el=$('ddnsInterval'), tut=$('ddnsIntervalUnit');
  if(!el) return;
  var val=parseInt(el.value,10); if(isNaN(val)||val<1){val=1;el.value=1;}
  var unit=tut?tut.value:'sec';
  var d=await api('/api/ddns/settings','PUT',{interval:val,interval_unit:unit});
  showToast(d.message||'已保存',d.success?'success':'error');
}

// ===== DDNS 运行日志(黑色打印区) =====
async function clearDdnsLogs(){
  var ok=await confirmAction('确定要清空全部 DDNS 日志吗?', {title:'⚠️ 清空日志', okText:'确认清空'});
  if(!ok) return;
  try{
    var d=await api('/api/ddns/logs','DELETE');
    showToast(d.message||'已清空',d.success?'success':'error');
    ddnsRefreshLogs();
  }catch(e){showToast('清空失败: '+e.message,'error')}
}
async function ddnsRefreshLogs(fromBtn){
  var btns=fromBtn?findRefreshBtns('ddnsRefreshLogs(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/ddns/logs');
    var el=$('ddnsLog'); if(!el){btns.forEach(function(b){btnLoading(b,false)});if(fromBtn)toastRefreshOK('DDNS日志');return;}
    var atBottom=(el.scrollHeight-el.scrollTop-el.clientHeight)<24; // 是否已在底部
    el.textContent=(d.data||[]).join('\n')||'[暂无日志]';
    if(atBottom){el.scrollTop=el.scrollHeight;} // 若本来在底部,自动跟随新日志
    btns.forEach(function(b){btnLoading(b,false)});
    if(fromBtn) toastRefreshOK('DDNS日志');
  }catch(e){btns.forEach(function(b){btnLoading(b,false)});if(fromBtn)showToast('日志加载失败','error')}
}
async function openAddDdns(idx){
  var rec=null;
  if(idx!==undefined&&idx!==null&&idx!==''){
    var d=await api('/api/ddns/records');
    var arr=d.data||[];
    if(typeof idx==='string'&&!/^\d+$/.test(idx)){
      // 新版: 按稳定 id 查找(排序不影响)
      for(var _i=0;_i<arr.length;_i++){ if(String(arr[_i].id)===String(idx)){ rec=arr[_i]; break; } }
    }else{
      // 旧版: 数字下标兼容
      rec=arr[Number(idx)];
    }
  }
  var p=await api('/api/ddns/providers');
  // IPv4 候选(运营商下发 WAN IPv4)
  var c4=await api('/api/ddns/ipv4-candidates');
  var v4Opts='';
  (c4.data||[]).forEach(function(x){
    v4Opts+='<option value="'+esc(x.source||'wan')+'">'+esc(x.ipv4||x.label||'WAN IPv4')+'</option>';
  });
  v4Opts+='<option value="">禁用</option>';
  // IPv6 候选(WAN公网地址 + 多IPv6条目),禁用项固定放最下面
  var c=await api('/api/virtmac/candidates');
  var cOpts='';
  var mipGrp='', ifGrp='';
  // 多IPv6条目已占用的地址集合:"所有接口地址"里排除这些,避免重复
  var mipIps={};
  (c.data||[]).forEach(function(x){ if(x.source!=='iface' && x.source!=='wan' && x.ipv6){ mipIps[x.ipv6]=1; } });
  // 收集 iface 后按公网优先排序(公网→ULA→link-local), 多IPv6条目独立分组
  var ifItems=[];
  (c.data||[]).forEach(function(x){
    var lbl=(x.source==='wan')?esc(x.ipv6):'('+esc(x.remark||x.label||'')+') '+esc(x.ipv6);
    if(x.source==='iface'){
      if(mipIps[x.ipv6]) return;   // 已由多IPv6条目占用, 不再在"所有接口地址"重复列出
      ifItems.push({v:'iface:'+esc(x.iface)+':'+x.index, t:'('+esc(x.iface)+') '+esc(x.ipv6), ip:x.ipv6||''});
    }else if(x.source==='wan'){
      // WAN 已由 iface 全列覆盖, 不再单列
    }else{
      mipGrp+='<option value="item:'+esc(x.id)+'">'+lbl+'</option>';
    }
  });
  // 公网(非同ULA/link-local)→ULA(fd/fc)→link-local(fe80); 同级内保持原序
  function ipRank(ip){
    if(ip.indexOf('fe80')===0) return 2;   // link-local 最后
    if(ip.indexOf('fd')===0||ip.indexOf('fc')===0) return 1; // ULA 中间
    if(ip.indexOf('::')===0||ip.length===0) return 3;        // 异常/空 最后
    return 0;                                                 // 公网全局 最前
  }
  ifItems.sort(function(a,b){ return ipRank(a.ip)-ipRank(b.ip); });
  ifItems.forEach(function(it){ ifGrp+='<option value="'+it.v+'">'+it.t+'</option>'; });
  if(mipGrp){cOpts+='<optgroup label="多IPv6条目">'+mipGrp+'</optgroup>';}
  if(ifGrp){cOpts+='<optgroup label="所有接口地址">'+ifGrp+'</optgroup>';}
  cOpts+='<option value="">禁用</option>';
  var provSel='';
  for(var k=0;k<(p.data||[]).length;k++){var v=p.data[k];var sel=(rec&&rec.provider===v.key)?' selected':'';provSel+='<option value="'+v.key+'" data-fields="'+esc(JSON.stringify(v.fields))+'">'+esc(v.name)+'</option>'};
  var acc=rec?(rec.account||{}):{};
  $('modalBox').innerHTML=
    '<h4>'+(rec?'✏️ 编辑DDNS记录':'➕ 新增DDNS记录')+'</h4>'+
    formRow('服务商','<select id="ddProvider" onchange="ddnRenderFields()">'+provSel+'</select>')+
    formRow('完整域名','<input type="text" id="ddDomain" value="'+esc(rec?rec.domain:'')+'" placeholder="www.example.com">')+
    formRow('IPv4 地址','<select id="ddSource4">'+v4Opts+'</select>')+
    formRow('IPv6 来源','<select id="ddSource6">'+cOpts+'</select>')+
    '<div id="ddnCred"></div>'+
    formRow('备注','<input type="text" id="ddRemark" value="'+esc(rec?rec.remark:'')+'">')+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doAddDdns('+(rec?"'"+esc(idx)+"'":'')+')">'+(rec?'保存':'添加')+'</button></div>';
  // 显式回填服务商选择(编辑时按记录原服务商显示, 避免浏览器保留上一次选择/默认第一项)
  var ddProvSel=$('ddProvider');
  if(ddProvSel && rec && rec.provider){
    ddProvSel.value=rec.provider;
    if(ddProvSel.value!==rec.provider){ ddProvSel.selectedIndex=0; }
  }
  // 默认选择: 新增时优先沿用 IPv6(第一个可用来源); 若只有 IPv4 可用则选 IPv4; 禁用项始终在对应下拉框最下面
  if(!rec){
    var newSo4=$('ddSource4'), newSo6=$('ddSource6');
    var hasV4=newSo4&&newSo4.options.length>1;
    var hasV6=newSo6&&newSo6.options.length>1;
    if(hasV6 && newSo4){ newSo4.value=''; }
    if(!hasV6 && hasV4 && newSo6){ newSo6.value=''; }
  }
  // 回填双栈来源选择(编辑时): IPv4 wan/禁用; IPv6 iface/多IPv6条目/手动IP/禁用
  if(rec){
    var so4=$('ddSource4');
    if(so4){
      if(rec.ipv4_source==='wan'){ so4.value='wan'; }
      else if(rec.ipv4_source==='manual'){ so4.value='manual'; }
      else { so4.value=''; } // 旧记录没有 IPv4 来源 → 禁用
    }
    var so6=$('ddSource6');
    if(rec.ipv6_source==='iface'){
      var wantI='iface:'+(rec.ipv6_iface||'')+':'+rec.ipv6_index;
      var hasI=false;
      for(var oi2=0;oi2<so6.options.length;oi2++){ if(so6.options[oi2].value===wantI){so6.selectedIndex=oi2;hasI=true;break;} }
      if(!hasI){ so6.value=''; } // 接口地址列表变了(条数/顺序),无法匹配则回到禁用
    }
    else if(rec.ipv6_item_id){ so6.value='item:'+rec.ipv6_item_id; }
    else if(rec.ipv6){ so6.value='ip:'+rec.ipv6; }
    else if(rec.ipv6_source==='wan'){ so6.value=''; }
    else if(!rec.ipv6_source){ so6.value=''; }
  }
  window._ddnAcc=acc;
  ddnRenderFields();
  openModal();
}
function ddnRenderFields(){
  var sel=$('ddProvider');
  var opt=sel.options[sel.selectedIndex];
  var fields=[];
  try{fields=JSON.parse(opt.getAttribute('data-fields')||'[]');}catch(e){}
  var acc=window._ddnAcc||{};
  var h='';
  fields.forEach(function(f){
    var val=acc[f.k]||'';
    var ph=('配置示例')+'\n'+(f.label||f.k);
    var it;
    if(f.type==='password'){
      it='<div class="pw-wrap">'+
         '<input type="password" id="ddn_'+f.k+'" value="'+esc(val)+'" placeholder="'+esc(f.label)+'" style="flex:1;padding-right:38px">'+
         '<button type="button" onclick="toggleDdnPass(\''+f.k+'\')" class="pw-eye-btn" title="显示密码" aria-label="显示密码"><span id="ddnEye_'+f.k+'">'+pwEyeSvg(false)+'</span></button>'+
         '</div>';
    }else{
      it='<input type="text" id="ddn_'+f.k+'" value="'+esc(val)+'" placeholder="'+esc(f.label)+'">';
    }
    h+=formRow(f.label,it);
  });
  $('ddnCred').innerHTML=h;
}
// DDNS 密码字段 显示/隐藏(简易小眼睛)
function toggleDdnPass(k){
  var inp=document.getElementById('ddn_'+k);
  if(!inp) return;
  var show=inp.type==='password';
  inp.type=show?'text':'password';
  pwEyeSet('ddnEye_'+k, show);
}
async function doAddDdns(idx){
  var fieldsSel=$('ddProvider');
  var opt=fieldsSel.options[fieldsSel.selectedIndex];
  var fields=[];
  try{fields=JSON.parse(opt.getAttribute('data-fields')||'[]');}catch(e){}
  var account={};
  fields.forEach(function(f){var el=document.getElementById('ddn_'+f.k);account[f.k]=el?el.value:''});
  // IPv4 来源(运营商下发 WAN IPv4 / 禁用)
  var srcVal4=$('ddSource4')?$('ddSource4').value:'';
  var ipv4Src='', ipv4='';
  if(srcVal4==='wan'){ ipv4Src='wan'; }
  else if(srcVal4==='manual'){ ipv4Src='manual'; }
  // 解析 IPv6 来源: wan:xxx -> wan动态; ip:xxx -> 手动指定; item:xxx -> 多IPv6条目id; 空 -> 禁用
  var srcVal=$('ddSource6').value, ip6='', itemId='', src='', iface='', ifIdx=-1;
  if(srcVal.indexOf('wan:')===0){src='wan';ip6='';itemId='';}
  else if(srcVal.indexOf('ip:')===0){src='manual';ip6=srcVal.slice(3);itemId='';}
  else if(srcVal.indexOf('item:')===0){src='item';itemId=srcVal.slice(5);ip6='';}
  else if(srcVal.indexOf('iface:')===0){src='iface';ip6='';itemId='';var iparts=srcVal.slice(6).split(':');iface=iparts[0]||'';ifIdx=parseInt(iparts[1]||'-1',10);}
  if(!ipv4Src && !src){
    showToast('IPv4 和 IPv6 至少启用一项进行 DDNS','error');
    return;
  }
  var body={provider:$('ddProvider').value,domain:$('ddDomain').value,
            ipv4_source:ipv4Src,ipv4:ipv4,
            ipv6_item_id:itemId,ipv6:ip6,ipv6_source:src,
            ipv6_iface:iface,ipv6_index:ifIdx,
            account:account,remark:$('ddRemark').value};
  var d;
  if(idx!==undefined&&idx!==null&&idx!==''){d=await api('/api/ddns/record/'+idx,'PUT',body);}
  else{d=await api('/api/ddns/record','POST',body);}
  showToast(d.message||(d.success?'已保存':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshDdns();}
}
function editDdns(i){openAddDdns(i)}
async function delDdns(i){var ok=await confirmAction('确定要删除该 DDNS 记录吗？');if(!ok)return;var d=await api('/api/ddns/record/'+i,'DELETE');showToast(d.message||'...',d.success?'success':'error');if(d.success)refreshDdns()}
async function ddnsUpdateNow(){var d=await api('/api/ddns/update-now','POST');showToast(d.message||'...',d.success?'success':'error');refreshDdns()}

// ==================== 端口转发 ====================
var _pmListData=[];
var _pmListLoaded=false;
function renderPortMapList(){
  if(!$('portMapBody')) return;
  var h='';
  (_pmListData||[]).slice().sort(function(a,b){
    if(uiSortPM.key==='remark'){
      return cmpRemarkKey(a.remark||'',b.remark||'',a.listen_addr||'*',b.listen_addr||'*',uiSortPM.dir);
    }
    if(uiSortPM.key==='target'){
      return cmpDomainPort(a.target_addr||'*',b.target_addr||'*',a.target_port||0,b.target_port||0,uiSortPM.dir);
    }
    return cmpDomainPort(a.listen_addr||'*',b.listen_addr||'*',a.listen_port||0,b.listen_port||0,uiSortPM.dir);
  }).forEach(function(m,i){
    var addrDisp=(m.listen_current||m.listen_addr||'*');
    h+='<tr><td>'+esc(m.remark||'-')+'</td>'+
       '<td>'+esc(addrDisp)+':'+esc(m.listen_port)+'</td>'+
       '<td>'+esc(m.target_addr)+':'+esc(m.target_port)+'</td>'+
       '<td style="text-align:center;cursor:pointer" onclick="portMapToggle('+(m.id!=null?"'"+esc(m.id)+"'":m.index)+')" title="点击'+(m.enabled?'停用':'启用')+'">'+
         '<span class="led-switch '+(m.enabled?'on':'off')+'"></span></td>'+
       '<td style="text-align:center;white-space:nowrap">'+
         '<button class="btn btn-sm" onclick="editPortMap('+(m.id!=null?"'"+esc(m.id)+"'":m.index)+')" title="编辑">✏️</button> '+
         '<button class="btn btn-sm btn-danger" onclick="delPortMap('+(m.id!=null?"'"+esc(m.id)+"'":m.index)+')" title="删除">🗑️</button></td></tr>';
  });
  $('portMapBody').innerHTML=h||'<tr><td colspan="5" class="empty">暂无端口转发规则</td></tr>';
}
async function refreshPortMap(){
  try{
    var d=await api('/api/portfwd/maps');
    _pmListData=(d&&d.data)||[];
    _pmListLoaded=true;
    renderPortMapList();
  }catch(e){showToast('加载失败: '+e.message,'error')}
}
async function portMapToggle(i){
  var d=await api('/api/portfwd/map/'+i+'/toggle','POST');
  showToast(d.message||(d.success?'已切换':'失败'),d.success?'success':'error');
  if(d.success)refreshPortMap();
}
var _pmEditIndex=null;
function pmBuildIpOptions(cands, selectedVal){
  var mipGrp='', ifGrp='';
  var foundSel=false;
  var mipIps={};
  (cands||[]).forEach(function(x){ if(x.source!=='iface' && x.source!=='wan' && x.ipv6){ mipIps[x.ipv6]=1; } });
  // 多IPv6条目已占用的地址集合:"所有接口地址"里排除这些,避免重复
  var ifItems=[];
  (cands||[]).forEach(function(x){
    var lbl=(x.source==='wan')?esc(x.ipv6):'('+esc(x.remark||x.label||'')+') '+esc(x.ipv6);
    if(x.source==='iface'){
      if(mipIps[x.ipv6]) return;
      ifItems.push({v:'iface:'+esc(x.iface)+':'+x.index, t:'('+esc(x.iface)+') '+esc(x.ipv6), ip:x.ipv6||''});
    }else if(x.source==='wan'){
      // WAN 已由 iface 全列覆盖, 不再单列
    }else{
      var val='item:'+esc(x.id);
      if(selectedVal===val) foundSel=true;
      mipGrp+='<option value="'+val+'"'+(selectedVal===val?' selected':'')+'>'+lbl+'</option>';
    }
  });
  function ipRank(ip){
    if(ip.indexOf('fe80')===0) return 2;
    if(ip.indexOf('fd')===0||ip.indexOf('fc')===0) return 1;
    if(ip.indexOf('::')===0||ip.length===0) return 3;
    return 0;
  }
  ifItems.sort(function(a,b){ return ipRank(a.ip)-ipRank(b.ip); });
  ifItems.forEach(function(it){
    if(selectedVal===it.v) foundSel=true;
    ifGrp+='<option value="'+it.v+'"'+(selectedVal===it.v?' selected':'')+'>'+it.t+'</option>';
  });
  var out='';
  if(selectedVal && selectedVal.indexOf('ip:')===0){
    foundSel=true;
    out+='<option value="'+esc(selectedVal)+'" selected>手动: '+esc(selectedVal.slice(3))+'</option>';
  }
  if(selectedVal && !foundSel){
    // 已保存的来源当前不在候选列表(条目/接口变化), 保留原选项避免编辑时被悄悄替换
    var lblSaved='已保存来源: '+selectedVal;
    out+='<option value="'+esc(selectedVal)+'" selected>'+esc(lblSaved)+'</option>';
  }
  if(mipGrp) out+='<optgroup label="多IPv6条目">'+mipGrp+'</optgroup>';
  if(ifGrp) out+='<optgroup label="所有接口地址">'+ifGrp+'</optgroup>';
  if(!out) out='<option value="">暂无可选 IP 地址</option>';
  return out;
}
function pmListenTypeToggle(){
  var t=$('pmListenType');
  var mode=t?t.value:'domain';
  var d=$('pmDomainRow'), p=$('pmIpRow');
  if(d) d.style.display=(mode==='domain')?'block':'none';
  if(p) p.style.display=(mode==='ip')?'block':'none';
}
async function openAddPortMap(){
  _pmEditIndex=null;
  var cands=[];
  try{ var c=await api('/api/virtmac/candidates'); cands=(c&&c.data)||[]; }catch(e){}
  // 确保 lanPrefixG 有值(直接进端口转发页时未加载过 DHCP 设备列表)
  if(!lanPrefixG){
    try{ var d=await api('/api/dhcp/devices'); if(d&&d.lan_prefix){ lanPrefixG=d.lan_prefix; } }catch(e){}
  }
  renderPortMapModal(null, cands);
}
async function editPortMap(i){
  _pmEditIndex=i;
  try{
    var d=await api('/api/portfwd/maps');
    var cands=[]; try{ var c=await api('/api/virtmac/candidates'); cands=(c&&c.data)||[]; }catch(e){}
    var maps=d.data||[]; var m=null;
    (maps||[]).forEach(function(x){var match=(typeof i==='string'&&!/^\d+$/.test(i))?String(x.id)===String(i):x.index==i;if(match)m=x});
    renderPortMapModal(m, cands);
  }catch(e){showToast('加载失败: '+e.message,'error')}
}
function renderPortMapModal(m, cands){
  m=m||{listen_addr:'',listen_mode:'domain',listen_port:'',target_addr:'',target_port:'',remark:''};
  var listenMode=(m.listen_mode==='ip')?'ip':'domain';
  var ipSelVal='';
  if(listenMode==='ip'){
    if(m.listen_source==='item' && m.listen_item_id){ ipSelVal='item:'+m.listen_item_id; }
    else if(m.listen_source==='iface' && m.listen_iface){ ipSelVal='iface:'+m.listen_iface+':'+m.listen_index; }
    else { ipSelVal='ip:'+((m.listen_ip||m.listen_addr)||''); }
  }
  var ipOpts=pmBuildIpOptions(cands||[], ipSelVal);
  // 添加模式: 目标地址预填内网网段前缀(如 192.168.1.), 只空最后一段让用户填; 编辑模式保持原值
  var prefillTA=(m&&_pmEditIndex!=null) ? (m.target_addr||'') : (lanPrefixG||'');
  $('modalBox').innerHTML=
    '<h4 style="display:flex;align-items:center;gap:8px"><span style="color:#8b5cf6">➕</span> '+(m&&_pmEditIndex!=null?'编辑端口转发':'添加端口转发')+'</h4>'+
    '<div style="display:flex;gap:12px">'+
      '<div style="flex:3;margin-bottom:12px">'+
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">'+
          '<span style="font-size:13px;color:#555">监听地址</span>'+
          '<select id="pmListenType" onchange="pmListenTypeToggle()" style="width:auto;min-width:70px;height:26px;padding:0 6px;font-size:12px;border:1px solid #d2d2d7;border-radius:6px;background:#fff;color:#222">'+
            '<option value="domain"'+(listenMode==='domain'?' selected':'')+'>域名</option>'+
            '<option value="ip"'+(listenMode==='ip'?' selected':'')+'>IP</option>'+
          '</select>'+
        '</div>'+
        '<div id="pmDomainRow" style="display:'+(listenMode==='domain'?'block':'none')+'"><input type="text" id="pmA" placeholder="www.baidu.com 或 公网IP地址" value="'+esc(m.listen_addr||'')+'"></div>'+
        '<div id="pmIpRow" style="display:'+(listenMode==='ip'?'block':'none')+'"><select id="pmIpSource">'+ipOpts+'</select></div>'+
      '</div>'+
      '<div style="flex:1">'+formRow('监听端口','<input type="number" id="pmP" min="1" max="65535" oninput="portOnly(this)" placeholder="1-65535" value="'+esc(m.listen_port||'')+'">')+'</div>'+
    '</div>'+
    '<div style="display:flex;gap:12px">'+
      '<div style="flex:3">'+formRow('目标地址','<input type="text" id="pmTA" placeholder="例如 192.168.1.10" value="'+esc(prefillTA)+'">')+'</div>'+
      '<div style="flex:1">'+formRow('目标端口','<input type="number" id="pmTP" min="1" max="65535" oninput="portOnly(this)" placeholder="1-65535" value="'+esc(m.target_port||'')+'">')+'</div>'+
    '</div>'+
    formRow('备注','<input type="text" id="pmR" placeholder="可选，填写用途说明" value="'+esc(m.remark||'')+'">')+
    '<div style="display:flex;align-items:center;gap:16px;margin-top:2px;flex-wrap:nowrap;white-space:nowrap">'+
      '<span style="font-size:13px;color:#666;line-height:14px">转发协议</span>'+
      '<label class="proto-lbl"><input type="checkbox" class="proto-chk" id="pmV4" onchange="pmProtoGuard()"><span class="proto-txt">IPv4</span></label>'+
      '<label class="proto-lbl"><input type="checkbox" class="proto-chk" id="pmV6" checked onchange="pmProtoGuard()"><span class="proto-txt">IPv6</span></label>'+
    '</div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doSavePortMap()">'+(_pmEditIndex!=null?'确认':'添加')+'</button></div>';
  openModal();
  pmListenTypeToggle();
  // 2026-08-23 回显协议: 编辑模式和新增(带m.protocol)按协议勾选V4/V6; 默认仅V6
  var curProto=(m&&m.protocol)||'v6';
  var cbV4=document.getElementById('pmV4'), cbV6=document.getElementById('pmV6');
  if(cbV4&&cbV6){ cbV4.checked=(curProto==='v4'||curProto==='v4v6'); cbV6.checked=(curProto==='v6'||curProto==='v4v6'); }
}
function portOnly(el){
  el.value=el.value.replace(/[^0-9]/g,"");
  if(el.value!==""){
    var v=parseInt(el.value,10);
    if(v>65535)el.value=65535;
  }
}
// 转发协议勾选守卫: 至少勾选一个(都不勾时提示并回勾V6)
function pmProtoGuard(){
  var cbV4=document.getElementById('pmV4'), cbV6=document.getElementById('pmV6');
  if(!cbV4||!cbV6) return;
  if(!cbV4.checked && !cbV6.checked){
    cbV6.checked=true;
    showToast('请至少勾选一个转发协议(IPv6/IPv4)','warning');
  }
}

async function doSavePortMap(){
  // 协议: 至少一个
  var pmV4=document.getElementById('pmV4'), pmV6=document.getElementById('pmV6');
  var v4=pmV4?pmV4.checked:false, v6=pmV6?pmV6.checked:true;
  if(!v4 && !v6){ showToast('请至少勾选一个转发协议','error'); return; }
  var protocol=(v4&&v6)?'v4v6':(v4?'v4':'v6');
  var listenMode=$('pmListenType')?$('pmListenType').value:'domain';
  var body={
    listen_mode:listenMode,
    listen_addr:'',
    listen_source:'',
    listen_item_id:'',
    listen_iface:'',
    listen_index:-1,
    listen_ip:'',
    listen_port:parseInt($('pmP').value),
    target_addr:$('pmTA').value.trim(),
    target_port:parseInt($('pmTP').value),
    remark:$('pmR').value.trim(),
    protocol:protocol,
    enabled:true
  };
  if(listenMode==='ip'){
    var selVal=($('pmIpSource')&&$('pmIpSource').value)||'';
    if(!selVal){
      showToast('请选择要监听的 IP 地址','error');return;
    }
    if(selVal.indexOf('item:')===0){
      body.listen_source='item';
      body.listen_item_id=selVal.slice(5);
    }else if(selVal.indexOf('iface:')===0){
      var rest=selVal.slice(6);
      var li=rest.lastIndexOf(':');
      body.listen_source='iface';
      body.listen_iface=li>=0?rest.slice(0,li):'';
      body.listen_index=li>=0?parseInt(rest.slice(li+1),10):-1;
    }else if(selVal.indexOf('ip:')===0){
      body.listen_source='manual';
      body.listen_ip=selVal.slice(3);
    }else{
      showToast('监听 IP 选择无效','error');return;
    }
  }else{
    body.listen_addr=($('pmA')&&$('pmA').value||'').trim();
  }
  if((listenMode==='domain' && !body.listen_addr)||!body.listen_port||!body.target_addr||!body.target_port){
    showToast('请填写完整监听与目标地址和端口','error');return
  }
  var url='/api/portfwd/map',method='POST';
  if(_pmEditIndex!=null){url='/api/portfwd/map/'+_pmEditIndex;method='PUT'}
  var d=await api(url,method,body);
  showToast(d.message||d.detail||(d.success?'已保存':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshPortMap()}
}
async function delPortMap(i){var ok=await confirmAction('确定要删除该端口转发规则吗？');if(!ok)return;var d=await api('/api/portfwd/map/'+i,'DELETE');showToast(d.message||'...',d.success?'success':'error');if(d.success)refreshPortMap()}

// ==================== 共享目录 ====================
// SMB
// 共享目录整体刷新: 立即触发一次SMB轮询(重新探测连通性) + SMB挂载/分享列表一起刷
async function refreshSharePanel(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshSharePanel(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  // 先立即触发一次后端SMB轮询(重新探测可达性/挂载/清理残留), 让状态立即刷新不等30秒
  try{await api('/api/share/smb/poll','POST');}catch(e){}
  await Promise.all([refreshSmb(),refreshTokens()]);
  btns.forEach(function(b){btnLoading(b,false)});
  if(fromBtn) toastRefreshOK('共享目录');
}

// ===== 系统 SMB(samba4) 互斥开关 =====
// 状态按钮: 显示当前状态; 只有系统 samba4 不占 445 且无开机自启时才显示「启用」
async function loadSmbCtrl(){
  try{
    var d=await api('/api/smbctrl/status');
    renderSmbCtrl(d);
  }catch(e){}
}
function renderSmbCtrl(d){
  var detail=$('smbCtrlDetail'), btn=$('btnSmbCtrl');
  if(!detail||!btn) return;
  detail.textContent=d.detail||'';
  if(d.enabled){
    btn.textContent='🔴 禁用系统SMB';
    btn.classList.add('btn-danger');
    btn.classList.remove('btn-success');
    btn.dataset.action='disable';
  }else{
    btn.textContent='🟢 启用系统SMB';
    btn.classList.add('btn-success');
    btn.classList.remove('btn-danger');
    btn.dataset.action='enable';
  }
}
async function toggleSmbCtrl(){
  var btn=$('btnSmbCtrl');
  var action=btn&&btn.dataset.action;
  if(!action) return;
  var tip=action==='disable'
    ? '确定要彻底禁用系统 SMB 服务吗? 将释放 445 端口, 且不再开机自启; 恢复后需重新启用。'
    : '确定要启用系统 SMB 服务吗? 将占用 445 端口并恢复开机自启。';
  var ok=await confirmAction(tip,{title:'系统 SMB 开关',okText:'确认'});
  if(!ok) return;
  var d=await api('/api/smbctrl/toggle','POST',{action:action});
  if(d.success){
    showToast(d.message,'success');
    renderSmbCtrl(d);
  }else{
    showToast(d.message||'操作失败','error');
  }
}

async function refreshSmb(){  try{
    var d=await api('/api/share/smb');
    var h='';
    (d.data||[]).forEach(function(s,i){
      var label=s.remark||s.name||'';
      var dotCls='st-dot';
      var tip=s.mount_reason||'检测中...';
      // 状态点(实心发光): 关闭服务=灰, 可达且已挂载=绿, 其余(不可达/未挂载)=黄
      if(s.enabled===false){dotCls='st-dot off'}
      else if(s.mounted===true && s.reachable!==false){dotCls='st-dot ok'}
      else{dotCls='st-dot warn'}
      h+='<tr>'+'<td style="max-width:110px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+
           (label?esc(label):'<span style="color:#999">(未命名)</span>')+'</td>'+
         '<td style="max-width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(s.server)+'</td>'+
         '<td style="text-align:center">'+
           '<label class="switch" title="'+(s.enabled?'停用':'启用')+'该SMB服务">'+
           '<input type="checkbox" '+(s.enabled?'checked':'')+' onchange="smbToggle('+i+',this.checked?1:0)">'+
           '<span class="slider"></span></label></td>'+
         '<td style="text-align:center"><span class="'+dotCls+'" title="'+esc(tip)+'"></span></td>'+
         '<td style="text-align:center;white-space:nowrap">'+
         '<button class="btn btn-sm" onclick="fileManage(\''+esc(s.mount_point||'')+'\', '+ (s.mounted===true ? 'true' : 'false') +', '+ (s.enabled!==false ? 'true' : 'false') +', '+ (s.reachable===false ? 'false' : 'true') +')" title="文件管理">📁</button> '+
         '<button class="btn btn-sm" onclick="editSmb(\''+i+'\')" title="编辑">✏️</button> '+
         '<button class="btn btn-sm btn-danger" onclick="delSmb(\''+i+'\')" title="删除">🗑️</button></td></tr>';
    });
    $('smbBody').innerHTML=h||'<tr><td colspan="5" class="empty">暂无SMB挂载</td></tr>';
  }catch(e){showToast('加载失败: '+e.message,'error')}
}
function fileManage(mp, isMounted, isEnabled, isReachable){
  if(!mp){showToast('该挂载点无路径','error');return}
  if(isMounted===true){
    window.open('/static/file.html?dir='+encodeURIComponent(mp),'_blank');
    return;
  }
  // 未挂载: 根据状态精准提示
  if(isEnabled===false){
    // 手动关闭了该服务
    showToast('该SMB服务已关闭，请先启用后再打开文件管理','warning', 5000);
    return;
  }
  if(isReachable===false){
    // 服务开启但服务器不可达
    showToast('当前挂载不可达，对方电脑可能已关机或网络断开','warning', 5000);
    return;
  }
  showToast('挂载检测中，请稍后再试','warning', 5000);
}
function documentMounted(mp){return false}
var _editSmbIndex=-1;
var _noClickClose=false;  // 防止点空白关闭(默认弹窗规范), 需在 strict 模式下手动声明
async function openAddSmb(){
  _editSmbIndex=-1;
  _noClickClose=true;
  $('modalBox').innerHTML=
    '<h4>➕ 新增SMB挂载</h4>'+
    formRow('备注','<input type="text" id="smbRemark" placeholder="例如 书房电脑">')+
    formRow('挂载名','<input type="text" id="smbName" placeholder="如 nas-data">')+
    formRow('服务器','<input type="text" id="smbServer" placeholder="//192.168.1.100">')+
    formRow('共享名','<input type="text" id="smbShare" placeholder="Windows里设置的共享名">')+
    formRow('用户名','<input type="text" id="smbUser">')+
    '<div style="margin-bottom:10px"><label>密码</label><div class="pw-wrap">'+
      '<input type="password" id="smbPass" style="flex:1;padding-right:38px">'+
      '<button type="button" onclick="toggleSmbPass()" class="pw-eye-btn" title="显示密码" aria-label="显示密码"><span id="smbEye">'+pwEyeSvg(false)+'</span></button>'+
    '</div></div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doSaveSmb()">添加</button></div>';
  openModal();
}
async function editSmb(i){
  _editSmbIndex=i;
  _noClickClose=true;
  var d=await api('/api/share/smb');
  var s=(d.data||[])[i];
  if(!s){showToast('未找到该挂载','error');return}
  $('modalBox').innerHTML=
    '<h4>✏️ 编辑SMB挂载</h4>'+
    formRow('备注','<input type="text" id="smbRemark" value="'+esc(s.remark||'')+'" placeholder="例如 书房电脑">')+
    formRow('挂载名','<input type="text" id="smbName" value="'+esc(s.name)+'">')+
    formRow('服务器','<input type="text" id="smbServer" value="'+esc(s.server)+'">')+
    formRow('共享名','<input type="text" id="smbShare" value="'+esc(s.share)+'" placeholder="Windows里设置的共享名">')+
    formRow('用户名','<input type="text" id="smbUser" value="'+esc(s.username||'')+'">')+
    '<div style="margin-bottom:10px"><label>密码</label><div class="pw-wrap">'+
      '<input type="password" id="smbPass" value="'+esc(s.password||'')+'" style="flex:1;padding-right:38px">'+
      '<button type="button" onclick="toggleSmbPass()" class="pw-eye-btn" title="显示密码" aria-label="显示密码"><span id="smbEye">'+pwEyeSvg(false)+'</span></button>'+
    '</div></div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doSaveSmb()">保存</button></div>';
  openModal();
}
function toggleSmbPass(){
  var inp=$('smbPass');
  if(!inp) return;
  var show=inp.type==='password';
  inp.type=show?'text':'password';
  pwEyeSet('smbEye', show);
}
async function doSaveSmb(){
  var body={name:$('smbName').value,remark:$('smbRemark').value,server:$('smbServer').value,share:$('smbShare').value,
            username:$('smbUser').value,password:$('smbPass').value,enabled:true,options:''};
  var url,msg;
  if(_editSmbIndex>=0){url='/api/share/smb/'+_editSmbIndex;msg='已更新'}
  else{url='/api/share/smb';msg='已添加'}
  var d=await api(url,_editSmbIndex>=0?'PUT':'POST',body);
  var ok=d.success!==false&&(!d.detail);
  if(ok){
    showToast(d.message||msg,'success');
    closeModal();refreshSmb();
  }else{
    // 失败: 弹窗提示原因,停留更久; 手动新增失败不加入列表
    var reason=(d.detail||d.message||(msg==='已添加'?'挂载失败,未添加':'保存失败'));
    showToast(reason,'error',6000);
  }
}
async function delSmb(i){var ok=await confirmAction('确定要删除该 SMB 挂载吗？');if(!ok)return;var d=await api('/api/share/smb/'+i,'DELETE');showToast(d.message||'...',d.success?'success':'error');if(d.success)refreshSmb()}
async function smbToggle(i,target){var d=await api('/api/share/smb/'+i+'/toggle','POST',{enabled: target===1});showToast(d.message||(d.success?'已切换':'失败'),d.success?'success':'error');if(d.success){refreshSmb();setTimeout(function(){refreshSmb()},1200)}}
// SMB 状态每30秒后台自动刷新(实时跟随电脑开/关机: 开机变可达,关机变不可达). 仅当当前在共享目录分类时执行.
setInterval(function(){ if(currentTab==='share'){ refreshSmb(); } }, 30000);
async function applySmb(){var d=await api('/api/share/smb/apply','POST');showToast(d.message||'...',d.success?'success':'error')}

// 文件管理
var currentFilePath='';
async function refreshFiles(){
  try{
    var d=await api('/api/share/list?path='+encodeURIComponent(currentFilePath));
    var data=d.data||{};
    $('currentPath').textContent='路径: /'+currentFilePath;
    var items=data.items||[];
    var h='';
    items.forEach(function(f){
      var icon=f.is_dir?'📁':'📄';
      var fpath=f.path;
      h+='<div class="file-item"><div class="fname" onclick="'+(f.is_dir?'openFolder(\''+esc(fpath)+'\')':'')+'">'+
          '<span class="'+(f.is_dir?'icon-folder':'icon-file')+'">'+icon+'</span> '+esc(f.name)+
          (f.is_dir?'':' <small>('+fmtSize(f.size)+')</small>')+'</div>'+
          '<div class="fops">'+
          '<button class="btn btn-sm" onclick="shareFile(\''+esc(fpath)+'\',\''+esc(f.name)+'\')">🔗</button> '+
          (f.is_dir?'':'<button class="btn btn-sm" onclick="downloadFile(\''+esc(fpath)+'\')">⬇</button> ')+
          '<button class="btn btn-sm" onclick="delFile(\''+esc(fpath)+'\')">🗑️</button>'+
          '</div></div>';
    });
    $('fileList').innerHTML=h||'<div class="empty">(空目录)</div>';
  }catch(e){showToast('加载失败: '+e.message,'error')}
}
function fmtSize(s){s=s||0;if(s>1048576)return (s/1048576).toFixed(1)+'MB';if(s>1024)return (s/1024).toFixed(1)+'KB';return s+'B'}
function openFolder(p){currentFilePath=p;refreshFiles()}
function goParent(){
  var idx=currentFilePath.lastIndexOf('/');
  currentFilePath=idx>0?currentFilePath.slice(0,idx):'';
  refreshFiles();
}
function downloadFile(p){window.location='/api/share/download?path='+encodeURIComponent(p)}
async function delFile(p){
  var ok=await confirmAction('确定要删除文件 <b>'+esc(p)+'</b> 吗？');
  if(!ok) return;
  var d=await api('/api/share/delete?path='+encodeURIComponent(p),'DELETE');
  showToast(d.message||'...',d.success?'success':'error');
  if(d.success)refreshFiles();
}
async function createFolder(){
  // 用 modal 输入(默认弹窗规范: 不用原生 prompt)
  _noClickClose=true;
  $('modalBox').innerHTML=
    '<h4>➕ 新建文件夹</h4>'+
    formRow('文件夹名','<input type="text" id="newFolderName" placeholder="输入文件夹名称" onkeydown="if(event.key===\'Enter\')doCreateFolderModal()">')+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button>'+
    '<button class="btn btn-primary" onclick="doCreateFolderModal()">创建</button></div>';
  openModal();
  setTimeout(function(){var i=$('newFolderName');if(i)i.focus()},60);
}
async function doCreateFolderModal(){
  var name=($('newFolderName').value||'').trim();
  if(!name){showToast('请输入文件夹名','error');return}
  var p=currentFilePath+(currentFilePath?'/':'')+name;
  var d=await api('/api/share/mkdir','POST',{path:p});
  showToast(d.message||(d.success?'已创建':'失败'),d.success?'success':'error');
  if(d.success){closeModal();refreshFiles();}
}
var _shareBaseCache='', _shareBaseLoading=null;
async function shareBasePrefix(){
  if(_shareBaseCache) return _shareBaseCache;
  if(!_shareBaseLoading){
    _shareBaseLoading=(async function(){
      try{
        var d=await api('/api/share/base');
        if(d&&d.success&&d.data&&d.data.base){ _shareBaseCache=String(d.data.base).replace(/\/+$/,''); }
      }catch(e){}
      _shareBaseLoading=null;
      return _shareBaseCache;
    })();
  }
  await _shareBaseLoading;
  return _shareBaseCache||location.origin;
}
async function shareFile(p,name){
  // 点击后立刻在右上角提示，不等后端返回
  var waitToast=showToast('正在创建分享链接…','info',120000);
  var d=null;
  try{
    d=await api('/api/share/share','POST',{path:p,name:name});
  }catch(e){
    hideToast(waitToast);
    showToast('分享失败: '+((e&&e.message)||e),'error',6000);
    return;
  }
  hideToast(waitToast);
  if(d&&d.success&&d.data&&d.data.token){
    showToast('分享链接创建完成','success');
    refreshTokens();
    // 对外地址查询与复制放到后台完成，不阻塞“创建完成”提示
    shareBasePrefix().then(function(base){
      copyToClipboard(base+'/dl/'+d.data.token,'分享链接已复制到剪贴板');
    }).catch(function(){
      copyToClipboard(location.origin+'/dl/'+d.data.token,'分享链接已复制到剪贴板');
    });
  }else{
    // 含去重/失败提示(detail 是 FastAPI 错误信息), 停留更久说明原因
    var msg=(d&&(d.message||d.detail))||'创建分享失败';
    showToast('分享失败: '+msg,'error',6000);
  }
}
function copyToClipboard(text,okMsg){
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(function(){
      showToast(okMsg||'已复制到剪贴板','success');
    }).catch(function(){fallbackCopy(text)});
  }else{fallbackCopy(text)}
}
function fallbackCopy(text){
  var ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.opacity='0';
  document.body.appendChild(ta);ta.select();
  try{document.execCommand('copy');showToast('已复制到剪贴板','success')}
  catch(e){showToast('复制失败,请手动复制: '+text,'error')}
  document.body.removeChild(ta);
}
function copyRpUrl(url){
  if(!url) return;
  copyToClipboard(url,'反向代理访问地址已复制到剪贴板');
}

// token 管理
async function refreshTokens(){
  try{
    var d=await api('/api/share/tokens');
    window._lastTokens=d.data||[];
    var h='';
    (d.data||[]).forEach(function(t){
      var exp;
      if(t.expiry=='forever')exp='长期';
      else if(t.expiry=='once')exp='一次性';
      else if(t.expiry=='timed')exp='剩余 '+((t.remaining_days!=null&&t.remaining_days!=undefined)?t.remaining_days:(t.expire_days||0))+' 天';
      else exp='';
      var rl=t.rate_limit>0?(t.rate_limit+'MB/s'):'';
      h+='<tr><td style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+esc(t.name)+'</td>'+
         '<td style="text-align:center">'+exp+'</td>'+
         '<td style="text-align:center;white-space:nowrap">'+
         '<button class="btn btn-sm" onclick="editShare(\''+esc(t.token)+'\')" title="编辑分享">✏️</button>'+
         '<button class="btn btn-sm btn-primary" onclick="copyShareLink(\''+esc(t.token)+'\')" title="复制链接">📋</button>'+
         '<button class="btn btn-sm btn-danger" onclick="revokeShare(\''+esc(t.token)+'\')" title="撤销分享">🗑️</button></td></tr>';
    });
    $('tokenBody').innerHTML=h||'<tr><td colspan="3" class="empty">暂无分享</td></tr>';
  }catch(e){}
}
var _editShareToken=null;
function editShare(token){
  var d=null;
  var toks=(window._lastTokens||[]);
  for(var i=0;i<toks.length;i++)if(toks[i].token===token)d=toks[i];
  if(!d){showToast('未找到分享','error');return}
  _editShareToken=token;
  var sel=(d.expiry=='forever'?'长期':(d.expiry=='once'?'一次性':'定时'));
  $('modalBox').innerHTML=
    '<h4>编辑分享</h4>'+
    '<div style="margin-bottom:12px">名称: <b>'+esc(d.name)+'</b></div>'+
    '<div style="margin-bottom:8px">有效期(到期自动删除)</div>'+
    '<select id="shExpiry" onchange="shExpiryChange()" style="width:100%;margin-bottom:8px">'+
      '<option value="forever"'+(sel=='长期'?' selected':'')+'>长期</option>'+
      '<option value="timed"'+(sel=='定时'?' selected':'')+'>定时</option>'+
      '<option value="once"'+(sel=='一次性'?' selected':'')+'>一次性</option></select>'+
    '<div id="shDaysWrap" style="'+(sel=='定时'?'':'display:none')+';margin-bottom:8px">'+
      '剩余天数: <input type="number" id="shDays" min="1" value="'+((d.remaining_days!=null&&d.remaining_days!=undefined)?d.remaining_days:(d.expire_days||7))+'" style="width:120px"><div style="color:#999;font-size:12px;margin-top:2px">改此值=延长/缩短剩余寿命</div></div>'+
    '<div style="margin-bottom:8px">限速</div>'+
    '<select id="shRlWrap" onchange="shRlChange()" style="width:100%;margin-bottom:8px">'+
      '<option value="0"'+(d.rate_limit>0?'':' selected')+'>不限速</option>'+
      '<option value="1"'+(d.rate_limit>0?' selected':'')+'>限速</option></select>'+
    '<div id="shRlValue" style="'+(d.rate_limit>0?'':'display:none')+';margin-bottom:8px">'+
      '限速值(MB/s): <input type="number" id="shRlMbps" min="0.1" step="0.1" value="'+(d.rate_limit||1)+'" style="width:120px"></div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button>'+
    '<button class="btn btn-primary" onclick="saveEditShare()">保存</button></div>';
  $('modal').classList.add('active');
}
function shExpiryChange(){
  var v=$('shExpiry').value;
  $('shDaysWrap').style.display=(v=='timed')?'':'none';
}
function shRlChange(){
  var v=$('shRlWrap').value;
  $('shRlValue').style.display=(v=='1')?'':'none';
}
async function saveEditShare(){
  var expiry=$('shExpiry').value;
  var rate_limit=$('shRlWrap').value=='1'?parseFloat($('shRlMbps').value||0):0;
  if(rate_limit<0.1&&$('shRlWrap').value=='1'){showToast('限速值必须大于0','error');return}
  var body={expiry:expiry,rate_limit:rate_limit};
  if(expiry=='timed')body.expire_days=parseInt($('shDays').value||1);
  var d=await api('/api/share/share/'+_editShareToken,'PUT',body);
  if(d.success){closeModal();refreshTokens();showToast('已更新','success')}
  else{showToast((d.detail||d.message||'更新失败'),'error',6000)}
}
async function copyShareLink(t){
  var base=await shareBasePrefix();
  copyToClipboard(base+'/dl/'+t,'分享链接已复制到剪贴板');
}
async function revokeShare(t){
  var ok=await confirmAction('确定要撤销该分享链接吗？');
  if(!ok) return;
  var d=await api('/api/share/share/'+t,'DELETE');
  showToast(d.message||'...',d.success?'success':'error');
  if(d.success)refreshTokens();
}

// ==================== OpenClash 设置 ====================
// 临时规则状态(保存前的编辑态): [{type,value,rule}]
var ocRules=[];
var ocRuleEnabled=true;   // 直连规则总开关(缓存页面, 通过顶部统一保存并重启生效)
var ocIfaceList=[];
var ocFakeDomains=[];   // Fake-IP 放行域名列表
var ocDnsMapItems=[];   // 域名→DNS 定向列表 [{domain,dns}]
var ocFakePrereq=null;  // OpenClash 插件两个勾选框当前状态快照 {ipv6_dns, enable_custom_clash_rules}

const OC_TYPE_LABEL={ 'domain-suffix':'整域', 'domain':'子域', 'ipv4':'IPv4', 'ipv6':'IPv6' };

// 自动识别输入类型(与后端一致): 返回 {type,rule} 或抛错
// 主域后缀表(从后端加载, 主人可增删): 用于识别"裸主域"
var ocTlds=['com','net','org','cn','edu','gov','mil','int','info','biz','name','mobi','pro','tel','asia','top','xyz','club','online','site','tech','store','app','dev','io','ai','me','cc','tv','vc','co','uk','jp','us','de','fr','ru','au','ca','br','in','it','es','nl','se','pl','kr','hk','tw','mo','com.cn','net.cn','org.cn','gov.cn','edu.cn','ac.cn','bj.cn','sh.cn','gd.cn','cn.com','com.hk','co.uk','com.au','com.br','com.mx','com.sg','com.my','org.uk','net.uk','me.uk','ltd.uk','plc.uk','co.jp','ne.jp','or.jp','ac.jp'];
var ocTldSearchTerm='';
var ocTldCollapsed=true;
function ocClassify(val){
  var v=String(val||'').trim().toLowerCase();
  if(!v) throw '内容不能为空';
  // 自动提取纯净 IP/域名(与后端一致): 含 URL/路径特征(:// 或 / ? #)时去掉协议/端口/路径/参数/尾部斜杠/方括号
  // 例: http://144.34.183.119/ -> 144.34.183.119 ; https://nas.example.com:8080/path?a=1 -> nas.example.com
  if(v.indexOf('://')>=0 || v.indexOf('/')>=0 || v.indexOf('?')>=0 || v.indexOf('#')>=0){
    var host='';
    try{ host=(new URL(v.indexOf('://')>=0? v : 'http://'+v)).hostname; }
    catch(e){}
    if(!host){ // URL 解析失败: 手动去协议头/端口/路径/参数
      host=v.replace(/^[a-z]+:\/\//i,'').split('/')[0].split('?')[0].split('#')[0];
      var ci=host.lastIndexOf(':');
      if(ci>0 && host.indexOf(']')<0){ host=host.slice(0,ci); } // 去端口(排除IPv6的冒号)
    }
    if(host){ v=host.replace(/^\[|\]$/g,'').trim().replace(/\.+$/,'').toLowerCase(); }
  }
  // IPv4
  if(/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return {type:'ipv4',value:v,rule:'IP-CIDR,'+v+',DIRECT,no-resolve'};
  // IPv6
  if(v.indexOf(':')>=0 && /^[0-9a-fA-F:.]+$/.test(v.replace(/::/g,''))) return {type:'ipv6',value:v,rule:'IP-CIDR6,'+v+',DIRECT,no-resolve'};
  // 域名
  if(!/^[a-zA-Z0-9]([a-zA-Z0-9\-]*\.)*[a-zA-Z0-9\-]+$/.test(v)) throw '无法识别(需为域名或IP)';
  var labels=v.split('.');
  // 去首标签后剩余命中主域后缀表 -> 无前缀 -> 整域; 否则首标签是子域前缀 -> 子域
  var rest=labels.slice(1).join('.');
  if(ocTlds.indexOf(rest)>=0) return {type:'domain-suffix',value:v,rule:'DOMAIN-SUFFIX,'+v+',DIRECT'};
  return {type:'domain',value:v,rule:'DOMAIN,'+v+',DIRECT'};
}

// 从域名算主域(用于自动加入 Fake-IP 放行):
// 取主域后缀表里最长的匹配后缀, 再加前面一个标签。
// 例: v1iptv.com / www.v1iptv.com / a.b.v1iptv.com -> v1iptv.com ; v1iptv.com.cn -> v1iptv.com.cn
function ocMainDomain(val){
  var d=String(val||'').trim().toLowerCase().replace(/^[+*]+\.?/,'').replace(/^\.+|\.+$/g,'');
  if(!d || d.indexOf('.')<0) return d;
  var parts=d.split('.');
  var best='';
  for(var i=0;i<ocTlds.length;i++){
    var t=ocTlds[i];
    if(d===t || d.slice(-(t.length+1))==='.'+t){
      if(t.length>best.length) best=t;
    }
  }
  if(best){
    var tparts=best.split('.');
    var idx=parts.length-tparts.length-1;
    if(idx>=0) return parts.slice(idx).join('.');
    return d;
  }
  return parts.slice(-2).join('.');
}

// 把现有直连规则里的整域主域补到 Fake-IP 放行(去重), 返回新增数量。
// 只处理整域规则(DOMAIN-SUFFIX)：精确子域规则(如 api.cloudflare.com)不再把其主域(cloudflare.com)塞进放行列表。
function ocSyncMainDomainsToFake(){
  var added=0;
  (ocRules||[]).forEach(function(r){
    if(!r || r.type!=='domain-suffix') return;
    var main=ocMainDomain(r.value||'');
    if(main && ocFakeDomains.indexOf(main)<0){ ocFakeDomains.push(main); added++; }
  });
  if(added){ try{ ocFakeRender(); }catch(e){} }
  return added;
}

// 加载 OpenClash 配置 + 接口列表
async function refreshOpenclash(){
  // 0. 检测宿主机是否装了 OpenClash: 未装 -> 遮罩罩住本分类, 不再加载后续
  var shade=$('ocShade');
  try{
    var inst=await api('/api/openclash/installed');
    var installed=!!(inst&&inst.success&&inst.data&&inst.data.installed);
    if(!installed){
      if(shade){ shade.classList.add('show'); }
      return;
    }
  }catch(e){ /* 接口异常时不加遮罩, 走正常加载 */ }
  if(shade){ shade.classList.remove('show'); }

  // 接口列表(下拉框)
  var iv=await api('/api/openclash/interfaces');
  ocIfaceList=(iv.data||[]);
  if(iv.success){ renderOcIface(); }
  // 当前配置
  var d=await api('/api/openclash/config');
  var ocPrereq=null;   // OpenClash 插件两个勾选框状态 {ipv6_dns, enable_custom_clash_rules}
  if(d.success&&d.data){
    ocPrereq=d.data.prereq||null;
    ocRules=(d.data.rules||[]).map(function(r){ return {type:r.type,value:r.value,rule:r.rule}; });
    // 直连规则总开关: 读后端 enable_custom_clash_rules, 同步到页面开关(缓存)
    ocRuleEnabled=!!d.data.rule_enabled;
    var rsw=$('ocRuleSwitch');
    if(rsw){ rsw.checked=ocRuleEnabled; }
    var sw=$('ocIfaceSwitch'), box=$('ocIfaceBox'), sel=$('ocIfaceSelect');
    var en=!!d.data.outbound_enabled, iface=d.data.outbound_iface||'';
    if(sw){ sw.checked=en; }
    if(box){ box.style.display=en?'block':'none'; }
    if(sel){ sel.value=iface; if(!iface&&en&&ocIfaceList.length) sel.value=ocIfaceList[0].name; }
  } else {
    ocRules=[];
  }
  renderOcRules();
  // Fake-IP 放行
  var ff=await api('/api/openclash/fakefilter');
  if(ff.success&&ff.data){
    ocFakeDomains=(ff.data.domains||[]).map(String);
    // 滑动开关显示状态: 取决于 OpenClash 插件两个勾选框都勾选(ipv6_dns 且 enable_custom_clash_rules)
    // 任一未勾选 -> 显示关闭; 都勾选 -> 显示开启(即使 domains 为空也显示开)
    var prereqOn = !!ocPrereq && !!ocPrereq.ipv6_dns && !!ocPrereq.enable_custom_clash_rules;
    ocFakePrereq = prereqOn ? (ocPrereq||{}) : null;  // 存当前生效状态(供开启时判断)
    var fsw=$('ocFakeSwitch');
    if(fsw){ fsw.checked=prereqOn; }
    ocFakeRender();
  } else {
    ocFakeDomains=[];
  }
  // 域名→DNS 定向列表
  var dm=await api('/api/openclash/dnsmap');
  if(dm.success&&dm.data&&Array.isArray(dm.data.items)){
    ocDnsMapItems=(dm.data.items||[]).map(function(x){ return {domain:String(x.domain||''),dns:String(x.dns||'')}; });
  } else {
    ocDnsMapItems=[];
  }
  ocDnsMapRender();
  // 主域后缀表
  var td=await api('/api/openclash/tlds');
  if(td.success&&Array.isArray(td.data)){ ocTlds=td.data; }
  renderOcTlds();

  // 修复局域网IP地址不可访问: 刷新按钮状态(存在=蓝, 不存在=红)
  refreshOcFixLanState();
  // 修复OpenClash公网访问: 同样刷新按钮状态
  refreshOcFixWanState();

  // 现有直连规则的主域自动补到 Fake-IP 放行(去重); 保存后生效
  try{
    var addedMain=ocSyncMainDomainsToFake();
    if(addedMain){
      showToast('已自动把 '+addedMain+' 个主域加入 Fake-IP 放行，点顶部「统一保存并重启」生效','info',6000);
    }
  }catch(e){}
}

// ===== 域名→DNS 定向 (IPv6绕开OpenClash) =====
function normDnsMapDomain(v){
  v=String(v||'').trim().toLowerCase();
  if(v.indexOf('://')>=0||v.indexOf('/')>=0||v.indexOf('?')>=0||v.indexOf('#')>=0||v.indexOf(':')>=0){
    var host='';
    try{ host=(new URL(v.indexOf('://')>=0? v : (v.indexOf(':')>=0&&v.indexOf('://')<0?'http://'+v:v))).hostname; }
    catch(e){}
    if(host){ v=host; }
  }
  return v.replace(/^[+*]+/,'').replace(/^\.+|\.+$/g,'');
}
function ocDnsMapAdd(){
  var din=$('ocDnsMapDomain'), sin=$('ocDnsMapServer');
  var d=normDnsMapDomain(din.value);
  var s=String(sin.value||'').trim();
  if(!d){ showToast('请输入域名','warning'); return; }
  if(!/^[a-z0-9*]([a-z0-9\-*]*\.)*[a-z0-9\-]+$/.test(d)){ showToast('域名格式不正确','error'); return; }
  if(!s){ showToast('请输入 DNS 地址','warning'); return; }
  if(ocDnsMapItems.some(function(x){return x.domain===d&&x.dns===s;})){ showToast('该域名+DNS 已存在','warning'); return; }
  ocDnsMapItems.push({domain:d,dns:s});
  din.value=''; sin.value='';
  ocDnsMapRender();
  showToast('已添加: '+d+' → '+s,'success');
}
function ocDnsMapDel(i){
  ocDnsMapItems.splice(i,1);
  ocDnsMapRender();
}
function ocDnsMapRender(){
  var box=$('ocDnsMapList');
  if(!box) return;
  if(!ocDnsMapItems.length){ box.innerHTML='<div style="font-size:13px;color:#999">暂无定向域名，在上方输入域名和 DNS 地址后添加</div>'; return; }
  var html='';
  ocDnsMapItems.forEach(function(x,i){
    html+='<div style="display:inline-flex;align-items:center;gap:6px;background:#f0f0f0;border-radius:16px;padding:3px 10px;margin:0 6px 6px 0;font-size:13px">'+
      '<span title="'+esc(x.domain)+'">'+esc(x.domain)+'</span>'+
      '<span style="color:#888">→</span>'+
      '<span style="color:#1890ff" title="'+esc(x.dns)+'">'+esc(x.dns)+'</span>'+
      '<button onclick="ocDnsMapDel('+i+')" style="border:none;background:transparent;cursor:pointer;color:#999;font-size:14px;line-height:1">×</button>'+
      '</div>';
  });
  box.innerHTML=html;
}

// ===== 批量输入拆分: 逗号/中文逗号/顿号/分号/空格/换行 =====
function ocSplitBatch(v){
  return String(v == null ? '' : v).split(/[\s,，、;；]+/).map(function(x){ return x.trim(); }).filter(Boolean);
}

// ===== Fake-IP 放行域名 =====
var ocFakeUnsaved=false;
var ocFakePerforming=false;   // 保留(防重复标记, 兼容旧引用)
function ocFakeSwitchChanged(){
  // 只改页面显示(缓存开关状态), 不弹框、不写入、不重启; 等顶部“统一保存并重启”按钮一起提交
  var sw=$('ocFakeSwitch');
  if(!sw) return;
  ocFakeRender();
}
function ocFakeAdd(){
  var inp=$('ocFakeInput');
  var list=ocSplitBatch(inp.value);
  if(!list.length){ showToast('请输入域名','warning'); return; }
  var added=0, dup=0, bad=0;
  list.forEach(function(raw){
    var d=String(raw).toLowerCase().replace(/^[+*]+/,'').replace(/^\.+|\.+$/g,'');
    if(!/^[a-z0-9]([a-z0-9\-]*\.)*[a-z0-9\-]+$/.test(d)){ bad++; return; }
    if(ocFakeDomains.indexOf(d)>=0){ dup++; return; }
    ocFakeDomains.push(d); added++;
  });
  inp.value='';
  ocFakeRender();
  if(added){
    var msg='已添加 '+added+' 个域名';
    if(dup) msg+='，跳过重复 '+dup+' 个';
    if(bad) msg+='，忽略非法 '+bad+' 个';
    showToast(msg,'success');
  } else if(dup){ showToast('这些域名都已存在','warning'); }
  else { showToast('域名格式不正确','error'); }
}
function ocFakeDel(i){
  ocFakeDomains.splice(i,1);
  ocFakeRender();
}
function ocFakeRender(){
  var box=$('ocFakeList');
  if(!box) return;
  if(!ocFakeDomains.length){
    box.innerHTML='<div class="oc-fake-grid"><div class="oc-fake-empty">暂无放行域名，在上方输入添加</div></div>';
    return;
  }
  var html='<div class="oc-fake-grid">';
  ocFakeDomains.forEach(function(d,i){
    html+='<div class="oc-fake-chip">'+
      '<span title="'+esc(d)+'">'+esc(d)+'</span>'+
      '<button title="删除" onclick="ocFakeDel('+i+')">×</button>'+
      '</div>';
  });
  html+='</div>';
  box.innerHTML=html;
}
// ===== 修复局域网IP地址不可访问 (放行全部端口防火墙规则) =====
/*
 * 互斥状态按钮: 检测“放行全部端口的 lan 入站规则”是否存在
 *   存在 -> 蓝色(state-ok)   不存在 -> 红色(state-bad)
 * 检测依据是规则本身(内容特征), 不是规则名, 手动改名不影响判定。
 */
async function refreshOcFixLanState(){
  var btn=$('ocFixLanBtn');
  if(!btn) return;
  var d=await api('/api/openclash/lanfix/status');
  var exists=!!(d&&d.success&&d.exists);
  btn.classList.remove('state-ok','state-bad');
  btn.classList.add(exists?'state-ok':'state-bad');
  btn.title=(exists?'✅ 放行全部端口规则已存在':'❌ 放行全部端口规则不存在')+'，点击可'+(exists?'重新添加':'添加');
}

async function ocFixLan(){
  var btn=$('ocFixLanBtn');
  if(btn){ btn.disabled=true; var oldTxt=btn.textContent; btn.textContent='处理中...'; }
  try{
    var d=await api('/api/openclash/lanfix','POST');
    if(!(d&&d.success)){ throw new Error((d&&d.message)||'添加规则失败'); }
    showToast(d.message||'已添加放行全部端口的规则','success');
  }catch(e){
    showToast(e.message||'操作失败','error');
  }finally{
    if(btn){ btn.disabled=false; btn.textContent=oldTxt; }
    refreshOcFixLanState();
  }
}

// 统一保存并重启: 一次性把 Fake-IP + 出站接口 + 直连规则 写入 OpenClash, 再重启一次
// ===== 修复OpenClash公网访问 (持久化放行 9090 的 nftables 规则) =====
/*
 * 互斥状态按钮: 检测 /etc/nftables.d/20-xiaobu-oc-wan.nft 是否存在且含放行规则
 *   存在 -> 蓝色(state-ok)   不存在 -> 红色(state-bad)
 * 规则写入文件, firewall reload / 路由器重启都不会丢。
 */
async function refreshOcFixWanState(){
  var btn=$('ocFixWanBtn');
  if(!btn) return;
  try{
    var d=await api('/api/openclash/ocwan/status');
    var exists=!!(d&&d.success&&d.exists);
    btn.classList.remove('state-ok','state-bad');
    btn.classList.add(exists?'state-ok':'state-bad');
    btn.title=(exists?'✅ 公网放行规则已存在':'❌ 公网放行规则不存在')+'，点击可'+(exists?'重新写入':'写入');
  }catch(e){}
}

async function ocFixWan(){
  var btn=$('ocFixWanBtn');
  if(btn){ btn.disabled=true; var oldTxt=btn.textContent; btn.textContent='处理中...'; }
  try{
    var d=await api('/api/openclash/ocwan','POST');
    if(!(d&&d.success)){ throw new Error((d&&d.message)||'写入放行规则失败'); }
    showToast(d.message||'已写入 OpenClash 公网放行规则','success');
  }catch(e){
    showToast(e.message||'操作失败','error');
  }finally{
    if(btn){ btn.disabled=false; btn.textContent=oldTxt; }
    refreshOcFixWanState();
  }
}

async function ocSaveAll(){
  var btn=$('ocSaveAllBtn')||document.querySelector('#panel-openclash .btn-primary');
  if(btn){ btn.disabled=true; var oldTxt=btn.textContent; btn.textContent='保存并重启中...'; }
  try{
    // 1. Fake-IP 放行(含开关状态 + 域名列表)
    var fakeEnabled=!!($('ocFakeSwitch')&&$('ocFakeSwitch').checked);
    // 开关开/关都要同步 OpenClash 插件两个勾选框(ipv6_dns + enable_custom_clash_rules)
    var fp=await api('/api/openclash/fakefilter/prereq','POST',{enable:fakeEnabled});
    if(!fp.success){ throw new Error(fp.message||'Fake-IP 开关保存失败'); }
    var f1=await api('/api/openclash/fakefilter','PUT',{ enabled:fakeEnabled, domains:ocFakeDomains });
    if(!f1.success){ throw new Error(f1.message||f1.msg||'Fake-IP 保存失败'); }
    // 1.5 域名→DNS 定向(绕开OpenClash)
    var dm=await api('/api/openclash/dnsmap','PUT',{ items:ocDnsMapItems });
    if(!dm.success){ throw new Error(dm.message||dm.detail||'域名定向保存失败'); }
    // 2. 出站接口 + 直连规则(写 overwrite/config) + 直连规则总开关
    var sw=$('ocIfaceSwitch'), sel=$('ocIfaceSelect');
    var enabled=!!(sw&&sw.checked);
    var iface=enabled?(sel&&sel.value||''):'';
    if(enabled&&!iface){ throw new Error('请选择出站接口'); }
    var ruleEnabled=!!($('ocRuleSwitch')&&$('ocRuleSwitch').checked);
    var body={ outbound_enabled:enabled, outbound_iface:iface, rule_enabled:ruleEnabled, rules:ocRules.map(function(r){ return {value:r.value}; }) };
    var d=await api('/api/openclash/config','POST',body);
    if(!d.success){ throw new Error(d.message||d.detail||'配置保存失败'); }
    // 3. 统一重启一次
    showToast('正在重启 OpenClash...','info');
    var r=await api('/api/openclash/restart','POST');
    showToast(r.message||(r.success?'OpenClash 已保存并重启':'重启失败'),r.success?'success':'error');
  }catch(e){
    showToast(e.message||'操作失败','error');
  }finally{
    if(btn){ btn.disabled=false; btn.textContent=oldTxt; }
  }
}

// 开关切换: 显示/隐藏下拉框
function ocIfaceSwitchChanged(){
  var sw=$('ocIfaceSwitch');
  var box=$('ocIfaceBox');
  if(box){ box.style.display=sw&&sw.checked?'block':'none'; }
  // 首次展开且未选时, 默认选第一个接口
  if(sw&&sw.checked&&ocIfaceList.length&&!$('ocIfaceSelect').value){
    $('ocIfaceSelect').value=ocIfaceList[0].name;
  }
  if(sw&&sw.checked){ renderOcIface(); }
}

// 渲染接口下拉框(仅可用出站接口, 标注 IP)
function renderOcIface(){
  var sel=$('ocIfaceSelect');
  if(!sel) return;
  var cur=sel.value;
  var opts=ocIfaceList.map(function(x){
    var label=x.name;
    var ips=[].concat(x.ipv4||[]).concat((x.ipv6||[]).slice(0,2));
    if(ips.length){ label+='  ['+esc(ips.join(', '))+']'; }
    return '<option value="'+esc(x.name)+'">'+label+'</option>';
  });
  sel.innerHTML='<option value="">请选择接口...</option>'+opts.join('');
  if(cur) sel.value=cur;
}

// 直连规则总开关切换: 只缓存页面状态(不发请求、不重启), 等顶部“统一保存并重启”一起生效
function ocRuleSwitchChanged(){
  var sw=$('ocRuleSwitch');
  ocRuleEnabled=!!(sw&&sw.checked);
}

// 添加规则(先本地校验, 加入临时列表)
function ocRuleAdd(){
  var inp=$('ocRuleInput');
  var list=ocSplitBatch(inp.value);
  if(!list.length){ showToast('请输入域名或 IP','warning'); return; }
  var added=0, dup=0, bad=0, fakeAdded=0;
  list.forEach(function(v){
    var cls;
    try{ cls=ocClassify(v); }catch(e){ bad++; return; }
    // 去重(按值, 不区分大小写)
    if(ocRules.some(function(r){ return r.value.toLowerCase()===v.toLowerCase(); })){ dup++; return; }
    ocRules.push({type:cls.type,value:v,rule:cls.rule}); added++;
    // 仅整域规则(裸主域)自动加入 Fake-IP 放行(去重); 精确子域规则不自动把主域加入放行
    if(cls.type==='domain-suffix'){
      var main=ocMainDomain(cls.value || v);
      if(main && ocFakeDomains.indexOf(main)<0){ ocFakeDomains.push(main); fakeAdded++; }
    }
  });
  inp.value='';
  renderOcRules();
  if(fakeAdded) ocFakeRender();
  if(added){
    var msg='已添加 '+added+' 条规则';
    if(fakeAdded) msg+='，自动放行 '+fakeAdded+' 个主域';
    if(dup) msg+='，跳过重复 '+dup+' 条';
    if(bad) msg+='，忽略非法 '+bad+' 条';
    showToast(msg,'success');
  } else if(dup){ showToast('这些规则都已存在','warning'); }
  else { showToast('格式不正确','error'); }
}

// 渲渲染规则列表
function renderOcRules(){
  var box=$('ocRuleList');
  if(!box) return;
  if(!ocRules.length){
    box.innerHTML='<div class="oc-rule-grid"><div class="oc-rule-empty">暂无直连规则，在上方添加域名或 IP</div></div>';
    return;
  }
  var html='<div class="oc-rule-grid">';
  ocRules.forEach(function(r,i){
    html+='<div class="oc-rule-row">'+
      '<span class="oc-rule-type t-'+r.type+'">'+esc(OC_TYPE_LABEL[r.type]||r.type)+'</span>'+
      '<span class="oc-rule-value" title="'+esc(r.value)+'">'+esc(r.value)+'</span>'+
      '<span class="oc-rule-op">'+
        '<button title="编辑" onclick="ocRuleEdit('+i+')">✏️</button>'+
        '<button title="删除" onclick="ocRuleDel('+i+')">🗑️</button>'+
      '</span>'+
    '</div>';
  });
  html+='</div>';
  box.innerHTML=html;
}

// 修改规则(弹窗编辑, 遵循默认弹窗规范: 仅按钮关闭)
let ocEditIdx=-1;
function ocRuleEdit(i){
  ocEditIdx=i;
  var r=ocRules[i];
  openModal();
  var m=$('modalBox');
  m.innerHTML=
    '<h4 style="margin:0 0 16px">编辑直连规则</h4>'+
    '<div style="font-size:13px;margin-bottom:6px">域名或 IP</div>'+
    '<input type="text" id="ocEditInput" value="'+esc(r.value)+'" placeholder="baidu.com / www.example.com / 1.2.3.4" style="width:100%;padding:7px 10px;border:1px solid #d9d9d9;border-radius:6px;font-size:13px;margin-bottom:10px">'+
    '<div class="modal-actions" style="margin-top:18px">'+
      '<button class="btn" style="background:#f0f0f0" onclick="closeModal()">取消</button>'+
      '<button class="btn btn-primary" onclick="ocRuleSaveEdit()">保存</button>'+
    '</div>';
  var inp=$('ocEditInput');
  inp.focus(); inp.setSelectionRange(inp.value.length,inp.value.length);
}

function ocRuleSaveEdit(){
  var inp=$('ocEditInput'); if(!inp) return;
  var v=inp.value.trim();
  if(!v){ showToast('请输入内容','warning'); return; }
  var cls;
  try{ cls=ocClassify(v); }catch(e){ showToast(e,'error'); return; }
  if(ocEditIdx>=0&&ocEditIdx<ocRules.length){
    var nd=ocRules[ocEditIdx].value.toLowerCase();
    var dup=ocRules.some(function(r,i){ return i!==ocEditIdx && r.value.toLowerCase()===v.toLowerCase(); });
    if(dup){ showToast('该规则已存在','warning'); closeModal(); return; }
    ocRules[ocEditIdx]={type:cls.type,value:v,rule:cls.rule};
  }
  ocEditIdx=-1;
  closeModal();
  renderOcRules();
  showToast('已更新','success');
}

// 删除规则(带确认框)
async function ocRuleDel(i){
  if(!(i>=0&&i<ocRules.length)){ return; }
  var val=ocRules[i].value;
  var ok=await confirmAction('确定要删除直连规则 <b>['+esc(val)+']</b> 吗？');
  if(!ok){ return; }
  ocRules.splice(i,1);
  renderOcRules();
  showToast('已删除','success');
}

// 保存配置(写出站接口 + 直连规则)
// 出站接口绑定: 已并入顶部“统一保存并重启”按钮(ocSaveAll), 此函数保留为兼容入口, 直接走统一保存
async function ocIfaceSave(){
  await ocSaveAll();
}

// 直连规则: 已并入顶部“统一保存并重启”按钮(ocSaveAll), 此函数保留为兼容入口, 直接走统一保存
async function ocSaveAndRestart(){
  await ocSaveAll();
}

// ==================== 主域后缀表 ====================
// 添加框实时检查: 输入的后缀是否已存在(完全匹配), 存在则提示
function ocTldInputCheck(){
  var inp=$('ocTldInput'), st=$('ocTldInputStatus');
  if(!st) return;
  var list=ocSplitBatch(inp?inp.value:'').map(function(x){ return x.toLowerCase(); });
  if(!list.length){ st.innerHTML=''; return; }
  var exist=0, bad=0;
  list.forEach(function(v){
    if(!/^[a-z0-9]+(\.[a-z0-9]+)*$/.test(v)){ bad++; }
    else if(ocTlds.indexOf(v)>=0){ exist++; }
  });
  if(bad){ st.innerHTML='<span style="color:#ff4d4f;font-weight:600">⚠ '+bad+' 个格式非法</span>'; }
  else if(exist){ st.innerHTML='<span style="color:#ff4d4f;font-weight:600">⚠ '+exist+' 个已存在</span>'; }
  else { st.innerHTML='<span style="color:#52c41a;font-weight:600">✓ 可添加 '+list.length+' 个</span>'; }
}

function ocTldAdd(){
  var inp=$('ocTldInput');
  var list=ocSplitBatch(inp.value).map(function(x){ return x.toLowerCase(); });
  if(!list.length){ showToast('请输入后缀','warning'); return; }
  var added=0, dup=0, bad=0;
  list.forEach(function(v){
    if(!/^[a-z0-9]+(\.[a-z0-9]+)*$/.test(v)){ bad++; return; }
    if(ocTlds.indexOf(v)>=0){ dup++; return; }
    ocTlds.push(v); added++;
  });
  inp.value='';
  var st=$('ocTldInputStatus'); if(st){ st.innerHTML=''; }
  renderOcTlds();
  if(added){
    var msg='已添加 '+added+' 个后缀';
    if(dup) msg+='，跳过重复 '+dup+' 个';
    if(bad) msg+='，忽略非法 '+bad+' 个';
    showToast(msg,'success');
  } else if(dup){ showToast('这些后缀都已存在','warning'); }
  else { showToast('后缀格式非法(仅字母数字/点)','error'); }
}

// 删除后缀(带确认框)
async function ocTldDel(val){
  var i=ocTlds.indexOf(val);
  if(i<0){ return; }
  var ok=await confirmAction('确定要删除后缀 <b>['+esc(val)+']</b> 吗？');
  if(!ok){ return; }
  ocTlds.splice(i,1);
  renderOcTlds();
  showToast('已删除','success');
}

// 搜索框: 实时过滤列表 + 完全匹配提示(已添加/未添加)
function ocTldSearch(){
  var inp=$('ocTldSearchInput');
  ocTldSearchTerm=(inp?inp.value:'').trim().toLowerCase();
  var st=$('ocTldSearchStatus');
  if(st){
    if(!ocTldSearchTerm){
      st.innerHTML='';
    } else if(ocTlds.indexOf(ocTldSearchTerm)>=0){
      st.innerHTML='<span style="color:#52c41a;font-weight:600">✓ 已添加</span>';
    } else {
      st.innerHTML='<span style="color:#ff4d4f;font-weight:600">✗ 未添加</span>';
    }
  }
  renderOcTlds();
}

// 折叠/展开列表
function ocTldToggle(){
  ocTldCollapsed=!ocTldCollapsed;
  var box=$('ocTldList');
  if(box){ box.style.display=ocTldCollapsed?'none':'block'; }
  var bar=$('ocTldBottomBar');
  if(bar){ bar.style.display=ocTldCollapsed?'none':'block'; }
  var ic=$('ocTldToggleIcon'), tx=$('ocTldToggleText');
  if(ic){ ic.textContent=ocTldCollapsed?'▼':'▲'; }
  if(tx){ tx.textContent=ocTldCollapsed?'展开':'收起'; }
}

function renderOcTlds(){
  var box=$('ocTldList');
  var cnt=$('ocTldCount');
  if(cnt){ cnt.textContent=ocTlds.length; }
  // 折叠/展开状态同步
  if(box){ box.style.display=ocTldCollapsed?'none':'block'; }
  var bar=$('ocTldBottomBar');
  if(bar){ bar.style.display=ocTldCollapsed?'none':'block'; }
  var ic=$('ocTldToggleIcon'), tx=$('ocTldToggleText');
  if(ic){ ic.textContent=ocTldCollapsed?'▼':'▲'; }
  if(tx){ tx.textContent=ocTldCollapsed?'展开':'收起'; }
  if(!box) return;
  // 按搜索词过滤(完全匹配为提示, 列表用子串检索)
  var term=ocTldSearchTerm;
  var list=term?ocTlds.filter(function(t){ return t.indexOf(term)>=0; }):ocTlds;
  if(!list.length){
    box.innerHTML=term
      ?'<div class="oc-rule-empty">无匹配「'+esc(term)+'」的后缀</div>'
      :'<div class="oc-rule-empty">暂无后缀，在上方添加</div>';
    return;
  }
  box.innerHTML=list.map(function(t){
    return '<div class="oc-rule-row">'+
      '<span class="oc-rule-type t-domain-suffix">后缀</span>'+
      '<span class="oc-rule-value">'+esc(t)+'</span>'+
      '<span class="oc-rule-op"><button title="删除" onclick="ocTldDel(\''+esc(t)+'\')">🗑️</button></span>'+
    '</div>';
  }).join('');
}

async function ocTldSave(){
  var btn=$('ocTldSaveBtn');
  if(btn){ btn.disabled=true; btn.textContent='保存中...'; }
  var d=await api('/api/openclash/tlds','PUT',{tlds:ocTlds});
  if(d.success){ showToast(d.message||'后缀表已保存','success'); ocTlds=d.data||ocTlds; renderOcTlds(); }
  else{ showToast(d.message||d.detail||'保存失败','error'); }
  if(btn){ btn.disabled=false; btn.textContent='💾 保存后缀表'; }
}

// 加载头部状态
async function loadHeader(){
  var d=await api('/api/sys/status');
  if(d.success){
    $('headerStatus').innerHTML='端口: '+d.data.port+' | 下载: '+d.data.download_port;
  }
}
loadHeader();
// 加载列表排序偏好(刷新保持)
loadUiSort();
// 默认加载 OpenClash(首个分类)
refreshOpenclash();

// ==================== SSL/TLS 证书 ====================
var _certPollTimer=null;
async function refreshCert(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshCert(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/cert/list');
    var h='';
    (d.data||[]).forEach(function(c){
      var dl=c.days_left;
      var st=c.status||'active';
      var stCell;
      if(st==='pending'){ stCell='<span style="color:#faad14">🟡 申请中...</span>'; }
      else if(st==='error'){ stCell='<span style="color:#ff4d4f" title="'+esc(c.error||'')+'">🔴 失败</span>'; }
      else { stCell='<span style="color:#389e0d">🟢 正常</span>'; }
      var dlTxt=(c.issue_time?_fmtTs(c.issue_time):'-')+' → '+(c.expire_time?_fmtTs(c.expire_time):'-');
      var dlColor='#389e0d';
      if(dl!==null&&dl!==undefined){ if(dl<=15)dlColor='#ff4d4f'; else if(dl<=30)dlColor='#faad14'; }
      var typeLbl=c.provider_name?esc(c.provider_name):'DNS';
      h+='<tr><td>'+esc(c.name||'-')+'</td>'+
         '<td><span style="font-size:12px;padding:2px 8px;border-radius:4px;background:#e6f4ff;color:#0958d9">ACME</span></td>'+
         '<td style="white-space:nowrap">'+stCell+' <span style="color:'+dlColor+'">'+dlTxt+(dl!==null&&dl!==undefined?'（剩'+dl+'天）':'')+'</span></td>'+
         '<td><span style="font-size:12px;padding:2px 8px;border-radius:4px;background:#e6f4ff;color:#0958d9">'+esc(c.domain||'')+'</span> '+
             '<span style="font-size:12px;color:#888">'+esc(c.ca_name||'')+'</span></td>'+
         '<td style="text-align:center;cursor:pointer" onclick="certToggle(\''+esc(c.id)+'\')" title="点击'+(c.enabled?'停用':'启用')+'">'+
           '<span class="led-switch '+(c.enabled?'on':'off')+'"></span></td>'+
         '<td style="text-align:center;white-space:nowrap">'+
           '<button class="btn btn-sm" onclick="certRenew(\''+esc(c.id)+'\')" title="手动续签">♻</button> '+
           '<a class="btn btn-sm" href="/api/cert/download/'+esc(c.id)+'" title="下载证书(zip)">⤓</a> '+
           '<button class="btn btn-sm btn-danger" onclick="certDel(\''+esc(c.id)+'\')" title="删除">🗑️</button></td></tr>';
    });
    $('certBody').innerHTML=h||'<tr><td colspan="6" class="empty">暂无证书</td></tr>';
    var hint=$('certAcmeHint');
    if(hint){ hint.textContent=(d.acme_available?'':'⚠ acme.sh 未安装, 无法申请(设备上执行: curl https://get.acme.sh | sh)'); }
  }catch(e){showToast('加载失败: '+e.message,'error')}
  btns.forEach(function(b){btnLoading(b,false)});
  if(fromBtn) toastRefreshOK('证书');
  refreshCertLogs(false);
  var hasPending=(d&&d.data||[]).some(function(c){return c.status==='pending';});
  if(hasPending){ if(_certPollTimer)clearTimeout(_certPollTimer); _certPollTimer=setTimeout(function(){refreshCert();},3000); }
}
function _fmtTs(ts){
  if(!ts) return '-';
  var d=new Date(ts*1000);
  function p(n){return n<10?'0'+n:''+n}
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
}
async function certToggle(id){
  var d=await api('/api/cert/toggle/'+id,'POST');
  showToast(d.message||(d.success?'已切换':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
async function certRenew(id){
  var ok=await confirmAction('确定要立即续签该证书吗？',{title:'♻ 手动续签',okText:'确认续签'});
  if(!ok)return;
  showToast('正在续签,请稍候...','info');
  var d=await api('/api/cert/renew/'+id,'POST');
  showToast(d.message||d.detail||(d.success?'续签成功':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
async function certDel(id){
  var ok=await confirmAction('确定要删除该证书吗？(不影响已部署的证书文件)');
  if(!ok)return;
  var d=await api('/api/cert/'+id,'DELETE');
  showToast(d.message||(d.success?'已删除':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
// ==================== SSL/TLS 证书 ====================
var _certListData=[];
var _certListLoaded=false;
var _certAcmeAvailable=false;
function _certSortList(list){
  var certList=(list||[]).slice();
  if(uiSortCERT.key){
    certList.sort(function(a,b){
      var dir=uiSortCERT.dir;
      if(uiSortCERT.key==='name'){
        return cmpGroupKey(a.name||'',b.name||'',dir);
      }
      if(uiSortCERT.key==='type'){
        return cmpGroupKey('ACME','ACME',dir);
      }
      if(uiSortCERT.key==='expire'){
        var ea=(a.expire_time!==null&&a.expire_time!==undefined)?Number(a.expire_time):0;
        var eb=(b.expire_time!==null&&b.expire_time!==undefined)?Number(b.expire_time):0;
        if(!ea&&!eb) return 0;
        if(!ea) return 1;
        if(!eb) return -1;
        return (ea-eb)*(dir==='desc'?-1:1);
      }
      if(uiSortCERT.key==='domain'){
        return cmpGroupKey(a.domain||'',b.domain||'',dir);
      }
      return 0;
    });
  }
  return certList;
}
function renderCertList(){
  if(!$('certBody')) return;
  var h='';
  var certList=_certSortList(_certListData);
  certList.forEach(function(c){
    var dl=c.days_left;
    var dlTxt=(c.issue_time?_fmtTs(c.issue_time):'-')+' → '+(c.expire_time?_fmtTs(c.expire_time):'-');
    var dlColor='#389e0d';
    if(dl!==null&&dl!==undefined){ if(dl<=15)dlColor='#ff4d4f'; else if(dl<=30)dlColor='#faad14'; }
    h+='<tr><td>'+esc(c.name||'-')+'</td>'+
       '<td><span style="font-size:12px;padding:2px 8px;border-radius:4px;background:#e6f4ff;color:#0958d9">ACME</span></td>'+
       '<td style="white-space:nowrap"><span style="color:'+dlColor+'">'+dlTxt+(dl!==null&&dl!==undefined?'（剩'+dl+'天）':'')+'</span></td>'+
       '<td><span style="font-size:12px;padding:2px 8px;border-radius:4px;background:#e6f4ff;color:#0958d9">'+esc(c.domain||'')+'</span> '+
           '<span style="font-size:12px;color:#888">'+esc(c.ca_name||'')+'</span></td>'+
       '<td style="text-align:center;cursor:pointer" onclick="certToggle(\''+esc(c.id)+'\')" title="点击'+(c.enabled?'停用':'启用')+'">'+
         '<span class="led-switch '+(c.enabled?'on':'off')+'"></span></td>'+
       '<td style="text-align:center;white-space:nowrap">'+
         '<button class="btn btn-sm" onclick="certRenew(\''+esc(c.id)+'\')" title="手动续签">♻</button> '+
         '<button class="btn btn-sm" onclick="openAddCert(\''+esc(c.id)+'\')" title="编辑">✏️</button> '+
         '<a class="btn btn-sm" href="/api/cert/download/'+esc(c.id)+'" title="下载证书(zip)">⤓</a> '+
         '<button class="btn btn-sm btn-danger" onclick="certDel(\''+esc(c.id)+'\')" title="删除">🗑️</button></td></tr>';
  });
  $('certBody').innerHTML=h||'<tr><td colspan="6" class="empty">暂无证书</td></tr>';
  var hint=$('certAcmeHint');
  if(hint){ hint.textContent=(_certAcmeAvailable?'':'⚠ acme.sh 未安装, 无法申请(设备上执行: curl https://get.acme.sh | sh)'); }
}
async function refreshCert(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshCert(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/cert/list');
    _certListData=(d&&d.data)||[];
    _certAcmeAvailable=!!(d&&d.acme_available);
    _certListLoaded=true;
    renderCertList();
  }catch(e){showToast('加载失败: '+e.message,'error')}
  btns.forEach(function(b){btnLoading(b,false)});
  if(fromBtn) toastRefreshOK('证书');
  refreshCertLogs(false);
}
function _fmtTs(ts){
  if(!ts) return '-';
  var d=new Date(ts*1000);
  function p(n){return n<10?'0'+n:''+n}
  return d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds());
}
async function certToggle(id){
  var d=await api('/api/cert/toggle/'+id,'POST');
  showToast(d.message||(d.success?'已切换':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
async function certRenew(id){
  var ok=await confirmAction('确定要立即续签该证书吗？',{title:'♻ 手动续签',okText:'确认续签'});
  if(!ok)return;
  showToast('正在续签,请稍候...','info');
  var d=await api('/api/cert/renew/'+id,'POST');
  showToast(d.message||d.detail||(d.success?'续签成功':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
async function certDel(id){
  var ok=await confirmAction('确定要删除该证书吗？(不影响已部署的证书文件)');
  if(!ok)return;
  var d=await api('/api/cert/'+id,'DELETE');
  showToast(d.message||(d.success?'已删除':'失败'),d.success?'success':'error');
  if(d.success)refreshCert();
}
async function refreshCertLogs(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshCertLogs(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/cert/logs?n=500');
    var el=$('certLog');
    if(el){
      var lines=(d.data||[]);
      var txt=lines.length?lines.join('\n'):'[暂无日志]';
      // 自动跟随: 仅当用户已在(或接近)底部时才滚到最新, 否则保持用户当前位置
      var atBottom=(el.scrollHeight - el.scrollTop - el.clientHeight) < 40;
      var same=txt===el.textContent;
      if(!same){
        el.textContent=txt;
        if(atBottom) el.scrollTop=el.scrollHeight;
      }
    }
  }catch(e){}
  btns.forEach(function(b){btnLoading(b,false)});
  if(fromBtn) toastRefreshOK('证书日志');
}
async function clearCertLogs(){
  var ok=await confirmAction('确定要清空证书日志吗？');
  if(!ok)return;
  var d=await api('/api/cert/logs/clear','POST');
  showToast(d.message||'已清空',d.success?'success':'error');
  refreshCertLogs(false);
}
// ===== 添加/编辑证书弹窗 =====
var _certProviders=[];
function _renderCertAcctFields(containerId, provider, pre){
  var el=document.getElementById(containerId);
  if(!el) return;
  var meta=(_certProviders||[]).filter(function(x){return x.key===provider})[0];
  if(!meta){ el.innerHTML=''; return; }
  var h='';
  (meta.fields||[]).forEach(function(f){
    var val=(pre&&pre[f.k])||'';
    var it;
    if(f.type==='password'){
      it='<div class="pw-wrap">'+
         '<input type="password" id="ca_'+esc(f.k)+'" value="'+esc(val)+'" placeholder="'+esc(f.label)+'" style="flex:1;padding-right:38px">'+
         '<button type="button" onclick="toggleCertPass(\''+esc(f.k)+'\')" class="pw-eye-btn" title="显示密码" aria-label="显示密码"><span id="caEye_'+esc(f.k)+'">'+pwEyeSvg(false)+'</span></button>'+
         '</div>';
    }else{
      it='<input type="text" id="ca_'+esc(f.k)+'" value="'+esc(val)+'" placeholder="'+esc(f.label)+'">';
    }
    h+=formRow(f.label,it);
  });
  el.innerHTML=h;
}
function _onCertProviderChange(pre){
  var sel=document.getElementById('certProvider');
  if(!sel) return;
  _renderCertAcctFields('certAcctFields', sel.value, pre||null);
}
// 证书凭据密码字段 显示/隐藏(简易小眼睛)
function toggleCertPass(k){
  var inp=document.getElementById('ca_'+k);
  if(!inp) return;
  var show=inp.type==='password';
  inp.type=show?'text':'password';
  pwEyeSet('caEye_'+k, show);
}
function _collectCertAccount(){
  var sel=document.getElementById('certProvider');
  var meta=(_certProviders||[]).filter(function(x){return x.key===(sel&&sel.value)})[0];
  var acc={};
  if(meta){ (meta.fields||[]).forEach(function(f){ var el=document.getElementById('ca_'+f.k); if(el) acc[f.k]=el.value; }); }
  return acc;
}
var _certCaList=[];
function _caOptions(sel){
  var list=(_certCaList&&_certCaList.length)?_certCaList:[{key:"letsencrypt",name:"Let's Encrypt"},{key:"zerossl",name:"ZeroSSL"}];
  var h="";
  list.forEach(function(x){ h+='<option value="'+esc(x.key)+'"'+((sel&&sel===x.key)?' selected':'')+'>'+esc(x.name)+'</option>'; });
  return h;
}
async function openAddCert(idx){
  var d=await api('/api/cert/providers');
  _certProviders=d.data||[];
  if(d.ca_list)_certCaList=d.ca_list;
  var rec=null;
  if(idx!==undefined&&idx!==null&&idx!==''){
    var ld=await api('/api/cert/list');
    (ld.data||[]).forEach(function(x){ if(String(x.id)===String(idx)) rec=x; });
  }
  var isEdit=!!rec;
  var opts='';
  _certProviders.forEach(function(p){
    opts+='<option value="'+esc(p.key)+'"'+(rec&&rec.provider===p.key?' selected':'')+'>'+esc(p.name)+'</option>';
  });
  $('modalBox').innerHTML=
    '<h4 style="display:flex;align-items:center;gap:8px"><span>🔒</span> '+(isEdit?'编辑证书':'添加证书')+'</h4>'+
    formRow('证书名称(备注)','<input type="text" id="certName" placeholder="XXX的证书" value="'+esc(rec?rec.name:'')+'">')+
    formRow('域名(多个用逗号分隔)','<input type="text" id="certDomain" placeholder="www.baidu.com" value="'+esc(rec?rec.domain:'')+'">')+
    formRow('DNS 服务商','<select id="certProvider" onchange="_onCertProviderChange()">'+opts+'</select>')+
    '<div id="certAcctFields"></div>'+
    formRow('颁发机构','<select id="certCa">'+_caOptions(rec?rec.ca:'letsencrypt')+'</select>')+
    '<div style="display:flex;align-items:center;gap:16px;margin-top:2px">'+
      '<label class="proto-lbl"><input type="checkbox" class="proto-chk" id="certAutoRenew" '+(rec&&rec.auto_renew===false?'':'checked')+'><span class="proto-txt">自动续期</span></label>'+
    '</div>'+
    (isEdit?'<div style="font-size:12px;color:#888;margin-top:6px">凭据留空则沿用原值</div>':'')+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doAddCert('+(isEdit?("'"+esc(rec.id)+"'"):'')+')">'+(isEdit?'保存':'申请')+'</button></div>';
  openModal();
  _onCertProviderChange(rec?rec.account:null);
  if(isEdit&&rec.account){
    var _sel=document.getElementById('certProvider');
    _renderCertAcctFields('certAcctFields', _sel?_sel.value:rec.provider, rec.account);
  }
}
async function doAddCert(idx){
  var domain=$('certDomain').value.trim();
  if(!domain){ showToast('请填写域名','error'); return; }
  var isEdit=(idx!==undefined&&idx!==null&&idx!=='');
  var body={
    name:$('certName').value.trim(),
    domain:domain,
    provider:$('certProvider').value,
    ca:$('certCa').value,
    auto_renew:$('certAutoRenew').checked,
    enabled:true,
    account:_collectCertAccount()
  };
  var url='/api/cert/add', method='POST';
  if(isEdit){ url='/api/cert/'+idx; method='PUT'; }
  showToast(isEdit?'正在保存...':'已提交申请','info',4000);
  var d=await api(url,method,body);
  showToast(d.message||d.detail||(d.success?(isEdit?'已保存':'已提交申请'):'失败'),d.success?'success':'error',5000);
  if(d.success){closeModal();refreshCert();}
}

// ==================== 反向代理 ====================
var _rpCerts=[];
var _rpListData=[];
var _rpListLoaded=false;
function _rpSortList(list){
  var rpList=(list||[]).slice();
  if(uiSortRP.key){
    rpList.sort(function(a,b){
      var dir=uiSortRP.dir;
      if(uiSortRP.key==='remark'){
        return cmpGroupKey(a.remark||'',b.remark||'',dir);
      }
      if(uiSortRP.key==='listen'){
        var lc=cmpGroupKey(a.listen_addr||'',b.listen_addr||'',dir);
        if(lc!==0) return lc;
        var lp=(Number(a.listen_port)||0)-(Number(b.listen_port)||0);
        return lp*(dir==='desc'?-1:1);
      }
      if(uiSortRP.key==='target'){
        var tc=cmpGroupKey(a.target_addr||'',b.target_addr||'',dir);
        if(tc!==0) return tc;
        var tp=(Number(a.target_port)||0)-(Number(b.target_port)||0);
        return tp*(dir==='desc'?-1:1);
      }
      if(uiSortRP.key==='cert'){
        var ca=(a.listen_scheme==='https'?(a.cert||''):'');
        var cb=(b.listen_scheme==='https'?(b.cert||''):'');
        return cmpGroupKey(ca,cb,dir);
      }
      return 0;
    });
  }
  return rpList;
}
function renderRpList(){
  if(!$('rpBody')) return;
  var h='';
  var rpList=_rpSortList(_rpListData);
  rpList.forEach(function(r){
    var scheme=(r.listen_scheme==='https'?'https':'http');
    var host=String(r.listen_addr||'').trim();
    var port=r.listen_port;
    var lsText=scheme+'://'+(host||'*')+':'+port;
    var ls=esc(lsText);
    // 与公网穿透一致: 监听地址(域名/IP)点击复制访问地址, 默认端口 80/443 不写入复制内容
    if(host && host!=='*'){
      var hostUrl=host;
      if(host.indexOf(':')>=0 && host.charAt(0)!=='[') hostUrl='['+hostUrl+']';
      var portPart=(String(port)==='80' || String(port)==='443')?'':(':'+port);
      var copyUrl=scheme+'://'+hostUrl+portPart;
      ls='<span data-url="'+esc(copyUrl)+'" onclick="copyRpUrl(this.dataset.url)" title="点击复制" style="color:#1677ff;cursor:pointer">'+esc(lsText)+'</span>';
    }
    var ts=esc(r.target_addr)+':'+esc(r.target_port);
    var www=(r.websocket?'<span title="支持WebSocket" style="color:#389e0d">WS</span>':'');
    h+='<tr><td>'+esc(r.remark||'-')+'</td>'+
       '<td>'+ls+'</td>'+
       '<td>'+ts+' '+www+'</td>'+
       '<td>'+(r.listen_scheme==='https'?('🔒 '+esc(r.cert||'-')):'-')+'</td>'+
       '<td style="text-align:center;cursor:pointer" onclick="rpToggle(\''+esc(r.id)+'\')" title="点击'+(r.enabled?'停用':'启用')+'">'+
         '<span class="led-switch '+(r.enabled?'on':'off')+'"></span></td>'+
       '<td style="text-align:center;white-space:nowrap">'+
         '<button class="btn btn-sm" onclick="openAddRp(\''+esc(r.id)+'\')" title="编辑">✏️</button> '+
         '<button class="btn btn-sm btn-danger" onclick="rpDel(\''+esc(r.id)+'\')" title="删除">🗑️</button></td></tr>';
  });
  $('rpBody').innerHTML=h||'<tr><td colspan="6" class="empty">暂无反向代理规则</td></tr>';
}
async function refreshRp(fromBtn){
  var btns=fromBtn?findRefreshBtns('refreshRp(true)'):[];
  btns.forEach(function(b){btnLoading(b,true)});
  try{
    var d=await api('/api/rp/rules');
    _rpListData=(d&&d.data)||[];
    _rpListLoaded=true;
    renderRpList();
  }catch(e){showToast('加载失败: '+e.message,'error')}
  btns.forEach(function(b){btnLoading(b,false)});
  if(fromBtn) toastRefreshOK('反向代理');
}
async function rpToggle(id){
  var d=await api('/api/rp/rule/'+id+'/toggle','POST');
  showToast(d.message||(d.success?'已切换':'失败'),d.success?'success':'error');
  if(d.success)refreshRp();
}
async function rpDel(id){
  var ok=await confirmAction('确定要删除该反向代理规则吗？');
  if(!ok)return;
  var d=await api('/api/rp/rule/'+id,'DELETE');
  showToast(d.message||d.detail||(d.success?'已删除':'失败'),d.success?'success':'error');
  if(d.success)refreshRp();
}
async function openAddRp(id){
  var cd=await api('/api/rp/certs');
  _rpCerts=cd.data||[];
  var rec=null;
  if(id){
    var rd=await api('/api/rp/rules');
    (rd.data||[]).forEach(function(x){ if(String(x.id)===String(id)) rec=x; });
  }
  var isEdit=!!rec;
  var certOpts='<option value="">-- 请选择证书 --</option>';
  _rpCerts.forEach(function(c){
    certOpts+='<option value="'+esc(c.domain)+'"'+((rec&&rec.cert===c.domain)?' selected':'')+'>'+esc(c.domain)+'</option>';
  });
  $('modalBox').innerHTML=
    '<h4 style="display:flex;align-items:center;gap:8px"><span>🔀</span> '+(isEdit?'编辑反向代理':'添加反向代理')+'</h4>'+
    formRow('备注','<input type="text" id="rpRemark" placeholder="XXX的反代" value="'+esc(rec?rec.remark:'')+'">')+
    formRow('监听地址(域名或IP)','<input type="text" id="rpLAddr" placeholder="example.com 或 127.0.0.1" value="'+esc(rec?rec.listen_addr:'')+'">')+
    '<div style="display:flex;gap:12px">'+
      '<div style="flex:1">'+formRow('监听端口','<input type="number" id="rpLPort" min="1" max="65535" oninput="portOnly(this)" placeholder="1-65535" value="'+esc(rec?rec.listen_port:443)+'">')+'</div>'+
      '<div style="flex:1">'+formRow('监听协议','<select id="rpLScheme" onchange="rpSchemeToggle()"><option value="https"'+(rec&&rec.listen_scheme==='http'?'':' selected')+'>https</option><option value="http"'+(rec&&rec.listen_scheme==='http'?' selected':'')+'>http</option></select>')+'</div>'+
    '</div>'+
    '<div id="rpCertRow">'+formRow('证书(HTTPS 必需)','<select id="rpCert">'+certOpts+'</select>')+'</div>'+
    formRow('目标地址(内网/公网/回环)','<input type="text" id="rpTAddr" placeholder="例如 192.168.1.100" value="'+esc(rec?rec.target_addr:'')+'">')+
    '<div style="display:flex;gap:12px">'+
      '<div style="flex:1">'+formRow('目标端口','<input type="number" id="rpTPort" min="1" max="65535" oninput="portOnly(this)" placeholder="1-65535" value="'+esc(rec?rec.target_port:'')+'">')+'</div>'+
      '<div style="flex:1">'+formRow('目标协议','<select id="rpTScheme"><option value="http"'+(rec&&rec.target_scheme==='https'?'':' selected')+'>http</option><option value="https"'+(rec&&rec.target_scheme==='https'?' selected':'')+'>https</option></select>')+'</div>'+
    '</div>'+
    '<div style="display:flex;align-items:center;gap:16px;margin-top:2px">'+
    '</div>'+
    '<div class="modal-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="doSaveRp('+(isEdit?("'"+esc(rec.id)+"'"):'')+')">'+(isEdit?'保存':'添加')+'</button></div>';
  openModal();
  rpSchemeToggle();
}
function rpSchemeToggle(){
  var s=document.getElementById('rpLScheme');
  var row=document.getElementById('rpCertRow');
  if(row) row.style.display=(s&&s.value==='http')?'none':'';
}
async function doSaveRp(id){
  var body={
    listen_addr:$('rpLAddr').value.trim(),
    listen_port:parseInt($('rpLPort').value||'0'),
    listen_scheme:$('rpLScheme').value,
    cert:$('rpCert')?$('rpCert').value:'',
    target_addr:$('rpTAddr').value.trim(),
    target_port:parseInt($('rpTPort').value||'0'),
    target_scheme:$('rpTScheme').value,
    websocket:true,
    remark:$('rpRemark').value.trim(),
    enabled:true
  };
  if(!body.listen_port||!body.target_addr||!body.target_port){ showToast('请填写完整监听端口与目标地址端口','error'); return; }
  if(body.listen_scheme==='https'&&!body.cert){ showToast('HTTPS 监听必须选择证书','error'); return; }
  var isEdit=(id!==undefined&&id!==null&&id!=='');
  var url='/api/rp/rule', method='POST';
  if(isEdit){ url='/api/rp/rule/'+id; method='PUT'; }
  var d=await api(url,method,body);
  showToast(d.message||d.detail||(d.success?'已保存':'失败'),d.success?'success':'error',6000);
  if(d.success){closeModal();refreshRp();}
}

// ==================== 备份与导入 ====================
var _backupParsed=null;

function backupCountsHtml(c){
  c=c||{};
  var oc=c.openclash||{}, dh=c.dhcp||{}, mi=c.multiipv6||{}, dn=c.ddns||{}, ce=c.cert||{}, wg=c.wireguard||{}, st=c.stun||{}, sh=c.share||{}, v6=c.ipv6||{};
  var v6Names={pd:'PD 模式',nat:'NAT6 模式',relay:'中继模式',half:'半 IPv6',off:'关闭 IPv6'};
  var v6Txt=v6.mode?(v6Names[v6.mode]||v6.mode):'未识别';
  var rows=[
    ['🛡 OpenClash设置','直连规则 '+(oc.rules||0)+' 条 · DNS定向 '+(oc.dns_map||0)+' 条 · Fake-IP '+(oc.fake_domains||0)+' 条 · 主域后缀 '+(oc.tlds||0)+' 项'],
    ['📌 DHCP','服务参数 · 静态绑定 '+(dh.binds||0)+' 条 · 网关 '+(dh.gateways||0)+' 个'],
    ['🎭 多IPv6地址','条目 '+(mi.entries||0)+' 条'],
    ['🔄 DDNS','记录 '+(dn.records||0)+' 条 · 服务商账号 '+(dn.accounts||0)+' 个'],
    ['🔌 端口转发','规则 '+(c.portfwd||0)+' 条'],
    ['🌐 IPv4公网穿透','规则 '+(st.tunnels||0)+' 条 · Cloudflare 接入配置 / 全局设置（含 Token/KV）'],
    ['🔐 WireGuard','客户端配置 '+(wg.peers||0)+' 个 · 全局设置 / 服务端密钥 / 客户端密钥与 PSK（含旧密钥）'],
    ['🔀 反向代理','规则 '+(c.rp||0)+' 条'],
    ['🔒 SSL证书','证书 '+(ce.certs||0)+' 张 · 服务商账号 '+(ce.accounts||0)+' 个（含 crt/key 文件）'],
    ['📁 SMB共享','SMB挂载 '+(sh.mounts||0)+' 条 · 分享链接 '+(sh.tokens||0)+' 条 · 系统SMB '+(sh.system_smb?'已启用':'已禁用')],
    ['🔢 IPV6设置','当前模式：'+v6Txt]
  ];
  return rows.map(function(r){
    return '<div style="display:flex;gap:10px"><span style="min-width:130px">'+r[0]+'</span><span style="color:#888">'+r[1]+'</span></div>';
  }).join('');
}

function backupDeriveCounts(d){
  var s=(d&&d.sections)||d||{};
  var oc=s.openclash||{}, dh=s.dhcp||{}, mi=s.multiipv6||{}, dn=s.ddns||{}, ce=s.cert||{}, wg=s.wireguard||{}, st=s.stun||{}, sh=s.share||{}, v6=s.ipv6||{};
  return {
    openclash:{
      rules:(oc.rules||[]).length,
      dns_map:(oc.dns_map||[]).length,
      fake_domains:((oc.fake_filter||{}).domains||[]).length,
      tlds:(oc.tlds||[]).length
    },
    dhcp:{binds:(dh.binds||[]).length,gateways:(dh.gateways||[]).length},
    multiipv6:{entries:(mi.entries||[]).length},
    ddns:{records:(dn.records||[]).length,accounts:Object.keys(dn.accounts||{}).length},
    portfwd:(s.portfwd||[]).length,
    stun:{tunnels:(st.tunnels||[]).length,cloudflare:!!((st.cloudflare||{}).token)},
    wireguard:{peers:(wg.peers||[]).length,enabled:!!((wg.settings||{}).enabled)},
    rp:(s.rp||[]).length,
    cert:{certs:(ce.certs||[]).length,accounts:Object.keys(ce.accounts||{}).length},
    share:{
      mounts:(sh.mounts||[]).length,
      tokens:(sh.tokens||[]).length,
      system_smb:!!((sh.system_smb||{}).enabled)
    },
    ipv6:{mode:v6.mode||''}
  };
}

async function loadBackupPanel(){
  var box=$('backupSummary');
  if(!box) return;
  box.innerHTML='正在读取当前配置…';
  try{
    var d=await api('/api/backup/summary');
    if(!d.success){ box.innerHTML='<span style="color:#cf1322">读取失败：'+esc(d.message||'未知错误')+'</span>'; return; }
    box.innerHTML=backupCountsHtml((d.data&&d.data.counts)||{});
  }catch(e){
    box.innerHTML='<span style="color:#cf1322">读取失败：'+esc(e.message||e)+'</span>';
  }
}

async function backupExport(){
  var btn=$('backupExportBtn');
  if(btn){ btn.disabled=true; btn.dataset.old=btn.innerHTML; btn.innerHTML='⏳ 正在导出…'; }
  try{
    var d=await api('/api/backup/export');
    if(!d.success||!d.data){ throw new Error(d.message||'导出失败'); }
    var ts=new Date().toISOString().slice(0,19).replace(/[T:]/g,'-');
    var blob=new Blob([JSON.stringify(d.data,null,2)],{type:'application/json'});
    var a=document.createElement('a');
    var url=URL.createObjectURL(blob);
    a.href=url;
    a.download='小布网络设置_备份_'+ts+'.json';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function(){ try{URL.revokeObjectURL(url);}catch(e){} },1000);
    showToast('备份已导出'+(d.data.counts?'，共 '+Object.keys(d.data.sections||{}).length+' 个分类':''),'success');
  }catch(e){
    showToast('导出失败：'+(e.message||e),'error');
  }finally{
    if(btn){ btn.disabled=false; if(btn.dataset.old) btn.innerHTML=btn.dataset.old; delete btn.dataset.old; }
  }
}

function backupPickFile(){
  var inp=$('backupFile');
  if(inp){ inp.value=''; inp.click(); }
}

function backupFileSelected(){
  var inp=$('backupFile');
  var f=inp&&inp.files&&inp.files[0];
  var nameEl=$('backupFileName'), infoEl=$('backupFileInfo'), btn=$('backupImportBtn'), resultEl=$('backupImportResult');
  _backupParsed=null;
  if(btn) btn.disabled=true;
  if(resultEl) resultEl.innerHTML='';
  if(!f){ if(nameEl) nameEl.textContent='未选择文件'; if(infoEl) infoEl.innerHTML=''; return; }
  if(nameEl) nameEl.textContent=f.name;
  var reader=new FileReader();
  reader.onload=function(ev){
    try{
      var d=JSON.parse(ev.target.result);
      if(!d||typeof d!=='object') throw new Error('文件内容不是 JSON 对象');
      if(d.format && d.format!=='xiaobu-net-backup') throw new Error('不是小布网络设置的备份文件');
      var sections=d.sections;
      if(!sections||typeof sections!=='object'||Array.isArray(sections)){
        sections={};
        ['openclash','dhcp','multiipv6','ddns','portfwd','stun','wireguard','rp','cert','share','ipv6'].forEach(function(k){ if(d[k]!==undefined) sections[k]=d[k]; });
        if(Object.keys(sections).length) d.sections=sections;
      }
      if(!sections||!Object.keys(sections).length) throw new Error('备份文件里没有可导入的配置');
      _backupParsed=d;
      var c=d.counts||backupDeriveCounts(d);
      infoEl.innerHTML='<div style="font-weight:600;margin-bottom:4px">📄 文件内容概览'+(d.created_at?'（导出时间 '+esc(d.created_at)+'）':'')+'</div>'+backupCountsHtml(c);
      if(btn) btn.disabled=false;
    }catch(e){
      _backupParsed=null;
      if(infoEl) infoEl.innerHTML='<span style="color:#cf1322">读取失败：'+esc(e.message||e)+'</span>';
      if(btn) btn.disabled=true;
      showToast('备份文件无效：'+(e.message||e),'error');
    }
  };
  reader.onerror=function(){ showToast('读取文件失败','error'); };
  reader.readAsText(f);
}

async function backupDoImport(){
  if(!_backupParsed){ showToast('请先选择备份文件','warning'); return; }
  var ok=await confirmAction(
    '导入会用备份文件<b>覆盖</b>当前所有对应分类的配置，并重启相关服务（OpenClash / dnsmasq / nginx），期间可能短暂断网。<br><br><b>公网穿透（含打洞规则、应用端口映射）会先清空当前全部规则与配置，再按备份内容完整覆盖。</b><br><br>WireGuard 的服务端/客户端公私钥、预共享密钥和隧道地址也会使用备份中的值覆盖本地，以保证备份里的客户端配置可连接。<br><br>确定继续导入吗？',
    {title:'确认导入备份',okText:'确认导入',cancelText:'取消'}
  );
  if(!ok) return;
  var btn=$('backupImportBtn');
  if(btn){ btn.disabled=true; btn.innerHTML='⏳ 导入中…'; }
  try{
    var d=await api('/api/backup/import','POST',_backupParsed);
    backupRenderResult(d);
    showToast(d.message||(d.success?'导入完成':'导入完成（部分失败）'),d.success?'success':'warning',8000);
    loadBackupPanel();
  }catch(e){
    showToast('导入失败：'+(e.message||e),'error');
  }finally{
    if(btn){ btn.disabled=false; btn.innerHTML='✅ 开始导入'; }
  }
}

function backupRenderResult(d){
  var box=$('backupImportResult');
  if(!box) return;
  var labels={openclash:'OpenClash设置',dhcp:'DHCP',multiipv6:'多IPv6地址',ddns:'DDNS',portfwd:'端口转发',stun:'IPv4公网穿透',wireguard:'WireGuard',rp:'反向代理',cert:'SSL证书',share:'SMB共享',ipv6:'IPV6设置'};
  var res=(d&&d.data&&d.data.results)||{};
  var h='<div style="font-weight:600;margin-bottom:4px">'+(d&&d.success?'✅ 导入完成':'⚠️ 导入完成（部分失败）')+'</div>';
  Object.keys(labels).forEach(function(k){
    var r=res[k];
    if(!r) return;
    h+='<div>'+(r.ok?'✅':'❌')+' '+labels[k]+'：'+esc(r.message||'')+'</div>';
  });
  var ws=(d&&d.data&&d.data.warnings)||[];
  if(ws.length){
    h+='<div style="margin-top:6px;color:#b45309;font-weight:600">⚠️ 提示</div>';
    h+=ws.map(function(w){return '<div style="color:#b45309">· '+esc(w)+'</div>';}).join('');
  }
  box.innerHTML=h;
}

// ==================== 认证(与项目1 同一套) ====================
if(!window.fetch){};
const _origFetch=window.fetch;
window.fetch=function(u,o){o=o||{};o.credentials=o.credentials||'include';return _origFetch.call(this,u,o)}

async function checkAuth(){
 try{
  const r=await fetch('/api/auth/check',{credentials:'include'});const d=await r.json();
  if(d.logged_in){window.LOGGED_IN=true;var lo=$('loginOverlay');if(lo)lo.classList.add('hidden');return true}
 }catch(e){}
 window.LOGGED_IN=false;var lo=$('loginOverlay');if(lo)lo.classList.remove('hidden');return false
}
async function doLogin(){
 var u=$('loginUser').value.trim(),p=$('loginPass').value;
 var err=$('loginError'),ld=$('loginLoading');
 if(!u||!p){err.textContent='请输入用户名和密码';err.style.display='block';return}
 err.style.display='none';ld.style.display='block';
 try{
  const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})});
  const d=await r.json();
  if(d.success){window.LOGGED_IN=true;$('loginOverlay').classList.add('hidden');ld.style.display='none';switchTab(currentHashTab()||'openclash')}
  else{err.textContent='用户名或密码错误';err.style.display='block';ld.style.display='none'}
 }catch(e){err.textContent='连接失败';err.style.display='block';ld.style.display='none'}
}
async function doLogout(){
 window.LOGGED_IN=false;
 const r=await fetch('/api/auth/logout',{method:'POST',credentials:'include'});
 if(r.ok){location.reload()}
}
document.addEventListener('DOMContentLoaded', function(){
 checkAuth().then(function(ok){ if(ok){ try{ switchTab(currentHashTab()||'openclash'); }catch(e){} } });
});
