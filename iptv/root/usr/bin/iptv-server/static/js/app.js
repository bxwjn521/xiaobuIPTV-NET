
// ==================== 全局状态 ====================
let channels = [];
let epgSources = [];
let epgExtracts = [];
let settings = {};
let currentM3uFile = null;
let currentM3uEntries = [];
let _m3uOptions = [];
let _m3uIconFiles = [];  // 频道台标列表：[{name, url(相对路径)}]，供频道图标列使用
let currentPage = 1;
let downloading = false;
let _downloadMonitorActive = false;
let _gpPollTimer = null;
let _gpReqSeq = 0;
let _gpHideTimer = null;
let _gpWasRunning = false;
let _publicPrefix = '';
let _publicPrefixLoading = null;

// 对外地址前缀：优先由后端读取项目2 STUN 稳定入口，读取不到/未安装项目2时回退当前站点 origin
async function loadPublicPrefix(){
 if(_publicPrefix) return _publicPrefix
 if(!_publicPrefixLoading){
  _publicPrefixLoading=(async()=>{
   try{
    const r=await fetch('/api/public/prefix')
    if(r.ok){const d=await r.json();if(d&&d.prefix)_publicPrefix=String(d.prefix).replace(/\/+$/,'')}
   }catch(e){}
   _publicPrefixLoading=null
   return _publicPrefix
  })()
 }
 await _publicPrefixLoading
 return _publicPrefix||(location.protocol+'//'+location.host)
}
function publicPrefixIsLan(prefix){
 try{return m3uIsLanHost(new URL(prefix).host)}catch(e){return m3uIsLanHost(String(prefix||'').replace(/^https?:\/\//,''))}
}

// ==================== 工具函数 ====================
function $(id){return document.getElementById(id)}
function qs(s){return document.querySelector(s)}
function qsa(s){return document.querySelectorAll(s)}

function escapeHtml(s){if(!s&&s!==0)return '';return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}

function showToast(msg,type){
 // 统一提示容器：右上角，多个 toast 上下排列、依次消失
 let container = document.getElementById('toast-container');
 if (!container) {
   container = document.createElement('div');
   container.id = 'toast-container';
   container.style.cssText = 'position:fixed;top:20px;right:20px;z-index:9999;display:flex;flex-direction:column;align-items:flex-end;gap:10px;pointer-events:none;max-width:70vw';
   document.body.appendChild(container);
 }
 const d=document.createElement('div');
 d.style.cssText=`padding:12px 24px;border-radius:8px;font-size:14px;box-shadow:0 4px 12px rgba(0,0,0,.15);animation:fadeIn .3s;max-width:100%;
 background:${type==='error'?'#fff2f0':type==='success'?'#f6ffed':'#fff7e6'};
 color:${type==='error'?'#ff4d4f':type==='success'?'#52c41a':'#d46b08'};
 border:1px solid ${type==='error'?'#ffccc7':type==='success'?'#b7eb8f':'#ffe58f'};
 transform-origin:top`;
 d.textContent=msg;
 container.appendChild(d);
 // 依次消失：先让当前这条淡出移除，再触发下一条重排（CSS 天然上移）
 const removeFn = function(){
   d.style.opacity='0';d.style.transition='opacity .3s';
   setTimeout(function(){ if(d.parentNode) d.remove(); },300);
 };
 setTimeout(removeFn, 5000);   // 提示最低停留 5 秒
}

// ==================== 列宽拖拽 ====================
document.addEventListener('DOMContentLoaded',function(){
 const savedPageSize=sessionStorage.getItem('pageSize');if(savedPageSize){var ps=$('pageSize');if(ps){ps.value=savedPageSize}}
 // 列宽拖拽 - 仅当前列和右侧相邻列参与变化
 function applyColWidths(table,idx,cw,nw,sw,nsw){
  const MIN=50
  const total=sw+nsw  // 两列总宽不变
  cw=Math.max(MIN,Math.min(cw,total-MIN))
  nw=total-cw
  table.querySelectorAll('tr').forEach(tr=>{
   const cur=tr.children[idx]
   if(cur){cur.style.width=cw+'px';cur.style.minWidth=cw+'px';cur.style.maxWidth=cw+'px'}
   const nxt=tr.children[idx+1]
   if(nxt){nxt.style.width=nw+'px';nxt.style.minWidth=nw+'px';nxt.style.maxWidth=nw+'px'}
  })
 }
 document.querySelectorAll('th .resize-handle').forEach(handle=>{
  const th=handle.parentElement
  handle.addEventListener('mousedown',function(e){
   e.preventDefault()
   const startX=e.clientX
   const table=th.closest('table')
   if(!table)return
   const idx=Array.from(th.parentElement.children).indexOf(th)
   const nextTh=th.parentElement.children[idx+1]
   if(!nextTh)return
   const startW=th.offsetWidth
   const nextStartW=nextTh.offsetWidth
   th.classList.add('resize-active')
   function onMouseMove(ev){
    const delta=ev.clientX-startX
    const cw=startW+delta
    const nw=nextStartW-delta
    applyColWidths(table,idx,cw,nw,startW,nextStartW)
   }
   function onMouseUp(){
    th.classList.remove('resize-active')
    document.removeEventListener('mousemove',onMouseMove)
    document.removeEventListener('mouseup',onMouseUp)
    saveColumnWidths()
   }
   document.addEventListener('mousemove',onMouseMove)
   document.addEventListener('mouseup',onMouseUp)
  })
 })
})

async function saveColumnWidths(){
 const widths={}
 document.querySelectorAll('table').forEach(tbl=>{
  const tblId=tbl.id||'t'+(Array.from(document.querySelectorAll('table')).indexOf(tbl)+1)
  tbl.querySelectorAll('th').forEach(th=>{
   const w=th.style.width||th.offsetWidth
   const text=tblId+'_'+th.textContent.trim().substring(0,20)
   widths[text]=parseInt(w)
  })
 })
 try{
  await fetch('/api/column-widths',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(widths)})
 }catch(e){}
}

async function loadColumnWidths(){
 try{
  const r=await fetch('/api/column-widths');const d=await r.json()
  if(!d||!Object.keys(d).length)return
  document.querySelectorAll('table').forEach(tbl=>{
   const tblId=tbl.id||'t'+(Array.from(document.querySelectorAll('table')).indexOf(tbl)+1)
   tbl.querySelectorAll('th').forEach(th=>{
    const text=tblId+'_'+th.textContent.trim().substring(0,20)
    const w=d[text]
   if(w>20){
    th.style.width=w+'px'
    th.style.minWidth=w+'px'
    th.style.maxWidth=w+'px'
    const table=th.closest('table')
    if(!table)return
    const idx=Array.from(th.parentElement.children).indexOf(th)
    table.querySelectorAll('tr').forEach(tr=>{
     const cell=tr.children[idx]
     if(cell&&cell!==th){
      cell.style.width=w+'px'
      cell.style.minWidth=w+'px'
      cell.style.maxWidth=w+'px'
     }
    })
   }
  })
  })
 }catch(e){}
}

// ==================== Tab切换 ====================
document.querySelectorAll('.tab').forEach(tab=>{
 tab.addEventListener('click',()=>{
  qsa('.tab').forEach(t=>t.classList.remove('active'))
  tab.classList.add('active')
  qsa('.panel').forEach(p=>p.classList.remove('active'))
  $('panel-'+tab.dataset.tab).classList.add('active')
  localStorage.setItem('iptv_active_tab',tab.dataset.tab)
  if(tab.dataset.tab==='dashboard'){refreshStatus();if(!logRefreshTimer)loadLogs()}
  if(tab.dataset.tab==='channels'){renderChannels();setTimeout(reapplyColWidths,50)}
  if(tab.dataset.tab==='epg'){renderEpgSources();renderEpgExtracts();setTimeout(reapplyColWidths,100)}
  if(tab.dataset.tab==='m3u'){renderM3uFiles();setTimeout(reapplyColWidths,50)}
  if(tab.dataset.tab==='epgchannels'){loadEpgChannels();setTimeout(reapplyColWidths,50)}
  if(tab.dataset.tab==='icons'){refreshIcons()}
  if(tab.dataset.tab==='portforward'){try{loadPortMaps()}catch(e){}}
  if(tab.dataset.tab==='proxy'){}
  if(tab.dataset.tab==='policyroute'){try{loadPolicyConfig()}catch(e){}}
  if(tab.dataset.tab==='ku9apps'){setTimeout(()=>{document.querySelectorAll('#panel-ku9apps .config-block table').forEach(t=>{t.style.tableLayout='fixed';t.style.width='100%'})},50)}
 })
})

// ==================== 状态刷新 ====================
// ==================== 登录状态标记(供轮询/初始化门控) ====================
// LOGGED_IN=false 时(未登录), 顶层轮询与后台初始化全部短路, 避免 401 刷屏
window.LOGGED_IN = false;

async function refreshStatus(){
 if(!window.LOGGED_IN)return
 try{
  const r=await fetch('/api/status');const d=await r.json()
  $('statusInfo').textContent=`运行中 | 定时: ${d.cron_enabled?d.cron_time:'已禁用'}`
  $('clock').textContent=new Date().toLocaleString('zh-CN',{hour12:false})
  if(d.stats){
   $('statChannels').textContent=d.stats.channel_total||'-'
   $('statJsonFiles').textContent=d.stats.json_count||'-'
   $('statIcons').textContent=d.stats.icon_count||'-'
   $('statXmlSize').textContent=d.stats.xml_size||'-'
  }
 }catch(e){$('statusInfo').textContent='无法连接服务器'}

}



// ==================== 计时器 ====================
setInterval(refreshStatus,10000)
setInterval(()=>{$('clock').textContent=new Date().toLocaleString('zh-CN',{hour12:false})},1000)

// ==================== XML直链 ====================
async function loadXmlLink(){
 if(!window.LOGGED_IN)return
 try{
  // 先从设置恢复状态
  const sR=await fetch('/api/settings');const sD=await sR.json()
  if(sD.xml_gz_enabled!==undefined) $('xmlGzToggle').checked=sD.xml_gz_enabled
  const r=await fetch('/api/xml/url');const d=await r.json()
  const base=d.url.replace('/epg.xml','')
  $('xmlLink').value=base+($('xmlGzToggle').checked?'/epg.xml.gz':'/epg.xml')
 }catch(e){$('xmlLink').value='无法获取'}
}

function toggleXmlGz(){
 const checked=$('xmlGzToggle').checked
 // 先存到服务器
 fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({xml_gz_enabled:checked})})
 // 更新链接
 const r=$('xmlLink')
 const base=r.value.replace(/\/epg\.xml(\.gz)?$/,'')
 r.value=base+(checked?'/epg.xml.gz':'/epg.xml')
}

loadXmlLink()

function copyXmlLink(){
 $('xmlLink').select();document.execCommand('copy')
 showToast('XML 直链已复制到剪贴板','success')
}

// ==================== 频道管理 ====================
async function loadChannels(){
 try{
  const r=await fetch('/api/channels');const d=await r.json()
  channels=d.channels||[]
  renderChannels()
 }catch(e){showToast('加载频道列表失败: '+e.message,'error');channels=[];renderChannels()}
}
async function renderChannels(){
 const tbody=$('channelBody');const empty=$('channelEmpty')
 const pageSize=parseInt($('pageSize').value)
 const total=channels.length
 const totalPages=Math.ceil(total/pageSize)||1
 if(currentPage>totalPages)currentPage=totalPages
 const start=(currentPage-1)*pageSize
 const page=channels.slice(start,start+pageSize)

 if(total===0){tbody.innerHTML='';empty.style.display='block';$('channelPagination').innerHTML='';$('channelPaginationTop').innerHTML='';const nr=$('channelNewRow');if(nr)nr.style.display='';return}
 empty.style.display='none'

 tbody.innerHTML=page.map((ch,i)=>{
  const idx=start+i
  const enabled=ch.enabled!==false
  return `<tr>
   <td style="cursor:grab" draggable="true"
    ondragstart="dragChannel(event,${idx})"
    ondrop="dropChannel(event,${idx})"
    ondragover="event.preventDefault()">☰</td>
   <td><input value="${escapeHtml(ch.name)}" style="border:none;background:transparent" onchange="updateChannelField(${idx},'name',this.value)"></td>
   <td><input value="${escapeHtml(ch.tvg_id||'')}" style="width:60px;border:none;background:transparent" onchange="updateChannelField(${idx},'tvg_id',this.value)"></td>
   <td><input value="${escapeHtml(ch.url)}" style="border:none;background:transparent;width:100%" onchange="updateChannelUrl(${idx},this.value)"></td>
   <td style="text-align:center"><span class="badge ${enabled?'badge-success':'badge-danger'}">${enabled?'启用':'禁用'}</span></td>
   <td style="text-align:center">
    <button class="btn btn-sm" onclick="toggleChannel(${idx})">${enabled?'⛔':'✅'}</button>
    <button class="btn btn-sm btn-danger" onclick="deleteChannel(${idx})">✕</button>
   </td>
  </tr>`
 }).join('')

 // 显示新行（仅在最后一页）
 const newRow=$('channelNewRow')
 if(newRow) newRow.style.display=(currentPage>=totalPages)?'':'none'
 // 显示下一个自动递增的 TVG-ID
 const tvgDisplay=$('newChTvgIdDisplay')
 if(tvgDisplay){
  const maxId=channels.reduce((m,ch)=>{const id=parseInt(ch.tvg_id);return id>m?id:m},0)
  tvgDisplay.textContent='→'+String(maxId+1)
 }
 const pag=$('channelPagination')
 const pagTop=$('channelPaginationTop')
 const html=`<button onclick="goPage(1)" ${currentPage<=1?'disabled':''}>«</button>
  <button onclick="goPage(${currentPage-1})" ${currentPage<=1?'disabled':''}>‹</button>
  <span style="padding:0 8px;font-size:12px">${currentPage}/${totalPages} (共${total}条)</span>
  <button onclick="goPage(${currentPage+1})" ${currentPage>=totalPages?'disabled':''}>›</button>
  <button onclick="goPage(${totalPages})" ${currentPage>=totalPages?'disabled':''}>»</button>`
 pag.innerHTML=html
 if(pagTop) pagTop.innerHTML=html
}

function goPage(p){
 currentPage=p
 renderChannels()
}

async function updateChannelField(idx,field,val){
 if(idx>=channels.length)return
 channels[idx][field]=val
 await fetch(`/api/channels/${idx}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({[field]:val})})
 // 同步到EPG管理列表
 if(field==='name'||field==='tvg_id'){
  const lid=channels[idx].logic_id
  if(lid){
   const ei=epgChList.findIndex(ch=>ch.logic_id===lid)
   if(ei>=0&&epgChList[ei].source_type==='channel'){
    epgChList[ei][field]=val
    await fetch('/api/epg-channels/'+ei,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({[field]:val})})
   }
  }
 }
 // 刷新 M3U 选项
 if(typeof _m3uOptions!=='undefined'){
  try{
   const r=await fetch('/api/m3u/channel-options?_='+Date.now());const d=await r.json()
   if(d.options) _m3uOptions=d.options
  }catch(e){}
  if($('m3uEditor')&&$('m3uEditor').style.display==='block') renderM3uTable(currentM3uEntries,_m3uOptions)
 }
}

async function updateChannelUrl(idx,val){
 const cleaned=val.replace(/_\d{8}\.json/g,'_{date}.json')
 if(cleaned!==val) showToast('已自动替换日期为 {date} 占位符','success')
 channels[idx].url=cleaned
 await fetch(`/api/channels/${idx}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:cleaned})})
 renderChannels()
}

async function toggleChannel(idx){
 if(idx>=channels.length)return
 const ch=channels[idx]
 ch.enabled=ch.enabled===false?true:false
 await fetch(`/api/channels/${idx}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:ch.enabled})})
 renderChannels()
}

async function deleteChannel(idx){
 showConfirm('确定删除该频道？', async ()=>{
  await fetch(`/api/channels/${idx}`,{method:'DELETE'})
  channels.splice(idx,1)
  renderChannels()
  await syncAllAfterChange()
 })
}

async function clearAllChannels(){
 showConfirm('确定清空所有频道？此操作不可撤销！', async ()=>{
  await fetch('/api/channels/clear',{method:'POST'})
  channels=[]
  renderChannels()
  await syncAllAfterChange()
 })
}

let dragIdx=null
function dragChannel(e,i){dragIdx=i}
async function dropChannel(e,i){
 if(dragIdx===null||dragIdx===i)return
 const arr=channels
 const [moved]=arr.splice(dragIdx,1)
 arr.splice(i,0,moved)
 channels=arr
 const indices=channels.map((_,i)=>i)
 await fetch('/api/channels/reorder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indices})})
 renderChannels()
 dragIdx=null
}

function autoDatePlaceholder(input){
 // 输入下载链接时，实时把链接里的八位日期(_20260807)替换成 {date} 占位符，与保存逻辑一致
 if(!input||!input.value)return
 const cleaned=input.value.replace(/_\d{8}\.json/g,'_{date}.json')
 if(cleaned!==input.value) input.value=cleaned
}

// 频道新增行：在行内各输入框之间切换焦点时不提交，焦点离开整行后再新增
function channelNewRowBlur(e){
 const rel=e&&e.relatedTarget
 const row=$('channelNewRow')
 if(rel&&row&&row.contains(rel))return
 autoAddChannel()
}

async function autoAddChannel(){
 const name=$('newChName').value.trim()
 const url=$('newChUrl').value.trim()
 if(!name||!url)return
 const cleaned=url.replace(/_\d{8}\.json/g,'_{date}.json')
 $('newChUrl').value=cleaned
 const r=await fetch('/api/channels',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,url:cleaned})})
 const d=await r.json()
 if(d.success){
  showToast('已添加: '+name,'success')
  $('newChName').value=''
  $('newChUrl').value=''
 
  const ps=parseInt($('pageSize').value)
  currentPage=Math.ceil((channels.length+1)/ps)
  loadChannels()
  await syncAllAfterChange()
 }
}

function showReplaceUrl(){
 $('modalTitle').textContent='🔄 一键替换链接'
 $('modalBody').innerHTML=`
  <p style="font-size:12px;color:var(--text-secondary);margin-bottom:12px">将频道链接中的旧地址替换为新地址</p>
  <div class="form-group"><label>旧内容</label><input id="replaceOld" placeholder="例如: http://172.25.130.62"></div>
  <div class="form-group"><label>新内容</label><input id="replaceNew" placeholder="例如: http://新地址"></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-warning" onclick="confirmReplaceUrl()">🔄 替换</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmReplaceUrl(){
 const old=$('replaceOld').value.trim()
 const newVal=$('replaceNew').value.trim()
 if(!old){showToast('请填写需要替换的内容','error');return}
 const r=await fetch('/api/channels/replace-url',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old:old,new:newVal})})
 const d=await r.json()
 showToast(`替换完成，共修改 ${d.count||0} 条记录`,'success')
 closeModal()
 loadChannels()
}

// ===== M3U 批量替换（M3U 编辑器工具栏「批量替换」按钮）=====
function m3uBatchReplace(){
 if(!currentM3uFile||!currentM3uEntries.length){showToast('请先打开一个 M3U 文件','error');return}
 $('modalTitle').textContent='🔁 批量替换 URL'
 $('modalBody').innerHTML=`
  <p style="font-size:12px;color:var(--text-secondary);margin-bottom:12px">将当前列表所有频道的 URL 中匹配的字段批量替换（如 rtp:// → http://192.168.1.1:1233/rtp/）</p>
  <div class="form-group"><label>查找</label><input id="m3uRepOld" placeholder="例如: rtp://"></div>
  <div class="form-group" style="margin-top:10px"><label>替换为</label><input id="m3uRepNew" placeholder="例如: http://192.168.1.1:1233/rtp/"></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-warning" onclick="confirmM3uBatchReplace()">✅ 确认替换</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
 setTimeout(()=>$('m3uRepOld').focus(),50)
}

function confirmM3uBatchReplace(){
 const old=$('m3uRepOld').value
 const newVal=$('m3uRepNew').value
 if(!old){showToast('请填写需要查找的内容','error');return}
 let count=0, chan=0
 ;(currentM3uEntries||[]).forEach(e=>{
  let urls=e._urls&&e._urls.length?e._urls:[e.url].filter(Boolean)
  if(!urls.length) return
  let hit=false
  urls=urls.map(u=>{
   if(u&&u.indexOf(old)>-1){ u=u.split(old).join(newVal); hit=true; count++ }
   return u
  })
  if(hit){ e._urls=urls; if(!(e._urls&&e._urls.length)) delete e._urls; e.url=urls[0]||''; chan++ }
 })
 if(!count){showToast('没有找到可替换的内容','error');return}
 closeModal()
 renderM3uTable(currentM3uEntries,_m3uOptions)
 m3uSyncColumnVisibility()
 autoSaveM3u()
 showToast('已替换 '+count+' 处 URL（涉及 '+chan+' 个频道），正在保存','success')
}

async function exportChannels(){
 try{
  const r=await fetch('/api/channels/export',{method:'POST'});const blob=await r.blob()
  const a=document.createElement('a');a.href=URL.createObjectURL(blob)
  a.download='channels_'+(new Date().toISOString().slice(0,10))+'.json'
  document.body.appendChild(a);a.click();document.body.removeChild(a)
  URL.revokeObjectURL(a.href)
  showToast('频道列表已下载','success')
 }catch(e){showToast('导出失败: '+e.message,'error')}
}

async function importChannels(event){
 const file=event.target.files[0]
 if(!file)return
 const text=await file.text()
 const r=await fetch('/api/channels/import',{method:'POST',headers:{'Content-Type':'application/json'},body:text})
 const d=await r.json()
 if(d.success){
  showToast(`导入成功，共 ${d.count||0} 条`,'success')
  loadChannels()
  await syncAllAfterChange()
 }else showToast('导入失败','error')
}

// ==================== 下载操作 ====================
async function startDownload(){
 if(downloading){showToast('已有任务在运行','error');return}
 const r=await fetch('/api/download/start',{method:'POST'})
 const d=await r.json()
 if(d.success){
  downloading=true
  showToast('下载任务已启动','success')
  startDownloadMonitor()
 }else showToast(d.error||'启动失败','error')
 refreshStatus()
}

async function downloadHistory(){
 if(downloading){showToast('已有任务在运行','error');return}
 const r=await fetch('/api/download/history',{method:'POST'})
 const d=await r.json()
 if(d.success){
  downloading=true
  showToast('历史下载任务已启动','success')
  startDownloadMonitor()
 }else showToast(d.error||'启动失败','error')
 refreshStatus()
}

async function extractEpgToJson(){
 if(downloading){showToast('已有任务在运行','error');return}
 showToast('正在下载EPG并提取...','success')
 const r=await fetch('/api/epg/extract-to-json',{method:'POST'})
 const d=await r.json()
 if(d.success){downloading=true;startDownloadMonitor();showToast('外部EPG提取已启动','success')}else{showToast(d.error||'启动失败','error')}
 refreshStatus()
}

function startDownloadMonitor(){
 _downloadMonitorActive = true
 pollGlobalProgress()
}

// ==================== 全局进度监控 ====================
function _renderGlobalProgress(d){
 const el=$('globalProgress')
 if(!el) return false
 const cur=d.current||{}
 const task=d.task||'后台任务'
 const running=!!d.running
 const paused=!!d.paused
 const status=d.status||'idle'
 const fill=$('gpFill'), pctEl=$('gpPct'), titleEl=$('gpTitle'), detailEl=$('gpDetail')
 if(_gpHideTimer){clearTimeout(_gpHideTimer);_gpHideTimer=null}
 el.classList.remove('is-done','is-error','is-paused','is-indeterminate','is-running')
 const cleanMsg=function(s){return String(s||'').replace(/^\[[^\]]+\]\s*/,'').replace(/\s+/g,' ').substring(0,120)}
 if(running){
  el.classList.add('gp-visible','is-running')
  titleEl.textContent=paused ? (task+'（已暂停）') : task
  const total=Number(cur.total)||0
  const current=Number(cur.current)||0
  const indeterminate=!!d.indeterminate||total<=0
  if(paused) el.classList.add('is-paused')
  if(indeterminate){
   el.classList.add('is-indeterminate')
   fill.style.width=''
   pctEl.textContent=paused ? '已暂停' : '处理中'
   detailEl.textContent=cleanMsg(cur.message)
  }else{
   const pct=Math.min(100,Math.max(0,Math.round(current/total*100)))
   fill.style.width=pct+'%'
   pctEl.textContent=pct+'%'
   let detail=current+' / '+total
   const msg=cleanMsg(cur.message)
   if(msg) detail+=' · '+msg
   detailEl.textContent=detail
  }
  return true
 }
 const finishedAt=(Number(d.finished_at)||0)*1000
 const age=finishedAt ? (Date.now()-finishedAt) : -1
 const recent=finishedAt>0 && age>=0 && age<4000
 if((status==='done'||status==='error') && recent){
  el.classList.add('gp-visible', status==='done' ? 'is-done' : 'is-error')
  titleEl.textContent=task
  if(status==='done'){
   fill.style.width='100%'
   pctEl.textContent='100%'
   detailEl.textContent='已完成'
  }else{
   const total=Number(cur.total)||0
   const current=Number(cur.current)||0
   const pct=total>0 ? Math.min(100,Math.max(0,Math.round(current/total*100))) : 100
   fill.style.width=pct+'%'
   pctEl.textContent='失败'
   detailEl.textContent=cleanMsg(d.error)||'任务执行出错'
  }
  const remain=Math.max(800,4000-age)
  _gpHideTimer=setTimeout(function(){
   const e2=$('globalProgress')
   if(e2 && !e2.classList.contains('is-running')) e2.classList.remove('gp-visible')
  },remain)
  return true
 }
 el.classList.remove('gp-visible')
 fill.style.width='0%'
 pctEl.textContent=''
 titleEl.textContent=''
 detailEl.textContent=''
 return false
}

async function pollGlobalProgress(){
 if(_gpPollTimer){clearTimeout(_gpPollTimer);_gpPollTimer=null}
 if(!window.LOGGED_IN){
  _gpPollTimer=setTimeout(pollGlobalProgress,3000)
  return
 }
 const seq=++_gpReqSeq
 let keepFast=false
 try{
  const r=await fetch('/api/download/progress')
  const d=await r.json()
  if(seq!==_gpReqSeq) return
  const wasRunning=_gpWasRunning
  _gpWasRunning=!!d.running
  keepFast=_renderGlobalProgress(d)
  if(!d.running && _downloadMonitorActive && (wasRunning || d.status==='done' || d.status==='error')){
   _downloadMonitorActive=false
   downloading=false
   if(d.status==='error'){
    showToast('任务失败: '+(d.error||'未知错误'),'error')
   }else{
    showToast((d.task||'任务')+'已完成','success')
   }
   loadChannels()
   refreshGlobalLogs()
  }
 }catch(e){
  if(seq!==_gpReqSeq) return
 }
 _gpPollTimer=setTimeout(pollGlobalProgress,keepFast?1000:3000)
}

// 启动全局进度轮询（自适应：运行中/结束提示期间 1 秒，空闲 3 秒）
pollGlobalProgress()

// ==================== XML构建 ====================
async function buildXml(){
 if(downloading){showToast('已有任务在运行','error');return}
 downloading=true
 const r=await fetch('/api/xml/build',{method:'POST'})
 const d=await r.json()
 downloading=false
 if(d.success){
  showToast(`XML生成成功: ${d.channel_count||0}频道, ${d.programme_count||0}节目`,'success')
  loadXmlLink()
 } else showToast('XML生成失败: '+(d.error||'未知错误'),'error')
 refreshStatus()
}

async function manualCleanup(){
 if(downloading){showToast('已有任务在运行','error');return}
 downloading=true
 const r=await fetch('/api/cleanup',{method:'POST'})
 const d=await r.json()
 downloading=false
 if(d.logs&&d.logs.length){
  showToast(`清理完成，共${d.logs.length}条记录`,'success')
 }else{
  showToast('清理完成，无需清理','success')
 }
 refreshGlobalLogs()
 switchLogCategory('清理')
 refreshStatus()
}

// ==================== 外部EPG源 ====================
async function loadEpgSources(){
 try{
  const r=await fetch('/api/epg/sources');const d=await r.json()
  epgSources=d.sources||[]
  renderEpgSources()
 }catch(e){showToast('加载EPG源失败: '+e.message,'error');epgSources=[];renderEpgSources()}
}

function renderEpgSources(){
 const tbody=$('epgSourceBody')
 const total=epgSources.length
 const totalPages=Math.ceil(total/EPG_SOURCE_PAGE_SIZE)||1
 if(epgSourcePage>totalPages)epgSourcePage=totalPages
 const start=(epgSourcePage-1)*EPG_SOURCE_PAGE_SIZE
 const page=epgSources.slice(start,start+EPG_SOURCE_PAGE_SIZE)
 if(!total){tbody.innerHTML='<tr><td colspan="6" class="empty">暂无EPG源</td></tr>';$('epgSourcePagination').innerHTML='';return}
 tbody.innerHTML=page.map((s,i)=>{
  const realIdx=start+i
  return `<tr draggable="true"
    ondragstart="epgSrcDragStart(event,${realIdx})"
    ondrop="epgSrcDrop(event,${realIdx})"
    ondragover="event.preventDefault()">
   <td style="cursor:grab;text-align:center">☰</td>
   <td style="word-break:break-all;font-size:12px;max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(s.url)}">${escapeHtml(s.url)}</td>
   <td><input value="${escapeHtml(s.remark||'')}" style="border:none;background:transparent;width:100%" onchange="updateEpgSourceRemark(${realIdx},this.value)"></td>
   <td style="text-align:center"><span class="badge badge-success">${s.rule||'auto'}</span></td>
   <td style="text-align:center"><span class="badge ${s.enabled!==false?'badge-success':'badge-danger'}">${s.enabled!==false?'启用':'禁用'}</span></td>
   <td style="text-align:center;white-space:nowrap">
    <button class="btn btn-sm" onclick="editEpgSource(${realIdx})">✏️</button>
    <button class="btn btn-sm btn-danger" onclick="deleteEpgSource(${realIdx})">✕</button>
   </td>
  </tr>`
 }).join('')
 const pag=$('epgSourcePagination')
 pag.innerHTML=`<span style="font-size:11px;color:var(--text-secondary);margin-right:8px">共${total}条</span>
  <button onclick="epgSourcePage=1;renderEpgSources()" ${epgSourcePage<=1?'disabled':''}>«</button>
  <button onclick="epgSourcePage=Math.max(1,epgSourcePage-1);renderEpgSources()" ${epgSourcePage<=1?'disabled':''}>‹</button>
  <span style="padding:0 8px;font-size:12px">${epgSourcePage}/${totalPages}</span>
  <button onclick="epgSourcePage=Math.min(totalPages,epgSourcePage+1);renderEpgSources()" ${epgSourcePage>=totalPages?'disabled':''}>›</button>
  <button onclick="epgSourcePage=totalPages;renderEpgSources()" ${epgSourcePage>=totalPages?'disabled':''}>»</button>`
}

function showAddEpgSource(){
 $('modalTitle').textContent='➕ 添加EPG源'
 $('modalBody').innerHTML=`
  <div class="form-group"><label>URL</label><input id="epgSourceUrl" placeholder="http://...xml"></div>
  <div class="form-group"><label>备注</label><input id="epgSourceRemark" placeholder="例如: 51zmt EPG"></div>
  <div class="form-group"><label>解析规则</label>
   <select id="epgSourceRule">
    <option value="auto">🔄 自动检测</option>
    <option value="112114">112114 规则</option>
    <option value="51zmt">51zmt 规则</option>
   </select></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-primary" onclick="confirmAddEpgSource()">✅ 添加</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmAddEpgSource(){
 const url=$('epgSourceUrl').value.trim()
 const remark=$('epgSourceRemark').value.trim()
 const rule=$('epgSourceRule').value
 if(!url){showToast('请输入URL','error');return}
 const r=await fetch('/api/epg/sources',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,remark,rule})})
 const d=await r.json()
 if(d.success){showToast('添加成功','success');closeModal();loadEpgSources()}
 else showToast(d.error||'添加失败','error')
}

function editEpgSource(i){
 const src=epgSources[i]
 if(!src)return
 $('modalTitle').textContent='✏️ 编辑EPG源'
 $('modalBody').innerHTML=`
  <div class="form-group"><label>URL</label><input id="editEpgUrl" value="${escapeHtml(src.url)}"></div>
  <div class="form-group"><label>备注</label><input id="editEpgRemark" value="${escapeHtml(src.remark||'')}"></div>
  <div class="form-group"><label>规则</label><select id="editEpgRule">
   <option value="auto" ${src.rule==='auto'?'selected':''}>🔄 自动</option>
   <option value="112114" ${src.rule==='112114'?'selected':''}>112114</option>
   <option value="51zmt" ${src.rule==='51zmt'?'selected':''}>51zmt</option>
  </select></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-primary" onclick="confirmEditEpgSource(${i})">💾 保存</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmEditEpgSource(i){
 const url=$('editEpgUrl').value.trim()
 const remark=$('editEpgRemark').value.trim()
 const rule=$('editEpgRule').value
 if(!url){showToast('URL不能为空','error');return}
 const r=await fetch('/api/epg/sources/'+i,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,remark,rule})})
 const d=await r.json()
 if(d.success){
  let msg='保存成功'
  if(d.updated_extracts>0) msg+='，已同步 '+d.updated_extracts+' 条提取记录'
  showToast(msg,'success')
  closeModal();loadEpgSources()
  if(d.updated_extracts>0){await loadEpgExtracts();await syncAllAfterChange()}
 }
 else showToast(d.error||'保存失败','error')
}

async function updateEpgSourceRemark(i,val){
 if(i<epgSources.length){epgSources[i].remark=val}
 await fetch('/api/epg/sources/'+i,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({remark:val})})
}
let epgSrcDragIdx=null
function epgSrcDragStart(e,i){epgSrcDragIdx=i;e.dataTransfer.effectAllowed='move'}
async function epgSrcDrop(e,i){
 e.preventDefault()
 if(epgSrcDragIdx===null||epgSrcDragIdx===i)return
 const item=epgSources.splice(epgSrcDragIdx,1)[0]
 epgSources.splice(epgSrcDragIdx<i?i-1:i,0,item)
 epgSrcDragIdx=null
 renderEpgSources()
}

async function deleteEpgSource(i){
 showConfirm('确定删除该EPG源？', async ()=>{
  await fetch(`/api/epg/sources/${i}`,{method:'DELETE'})
  loadEpgSources()
 })
}

async function downloadEpg(){
 const r=await fetch('/api/epg/download',{method:'POST'})
 const d=await r.json()
 if(d.success){
  showToast('EPG下载已启动','success')
  downloading=true
  startDownloadMonitor()
 }
}

// ==================== EPG提取记录 ====================
async function loadEpgExtracts(){
 try{
  const r=await fetch('/api/epg/extracts');const d=await r.json()
  epgExtracts=d.extracts||[]
  renderEpgExtracts()
 }catch(e){showToast('加载提取记录失败: '+e.message,'error');epgExtracts=[];renderEpgExtracts()}
}

function getEpgSourceRemark(sourceUrl){
 if(!sourceUrl||!epgSources)return ''
 const src=epgSources.find(s=>sourceUrl.includes(s.url.split('/').pop().replace('.gz','')))
 return src?src.remark||src.url.split('/').pop().replace('.gz','').replace('.xml',''):''
}

function renderEpgExtracts(){
 const tbody=$('epgExtractBody')
 if(!epgExtracts.length){tbody.innerHTML='<tr><td colspan="6" class="empty">暂无提取记录</td></tr>';return}
 tbody.innerHTML=epgExtracts.map((e,i)=>`
  <tr>
   <td style="cursor:grab;text-align:center">☰</td>
   <td>${escapeHtml(e.name)}</td>
   <td>${escapeHtml(e.tvg_id||'')}</td>
   <td>${escapeHtml(getEpgSourceRemark(e.source_url)||e.source||'')}</td>
   <td style="text-align:center"><span class="badge badge-success">${e.rule||'auto'}</span></td>
   <td style="text-align:center">
    <button class="btn btn-sm" onclick="editEpgExtract(${i})">✏️</button>
    <button class="btn btn-sm btn-danger" onclick="deleteEpgExtract(${i})">✕</button>
   </td>
  </tr>`).join('')
}

function editEpgExtract(i){
 const ext=epgExtracts[i]
 if(!ext)return
 $('modalTitle').textContent='✏️ 编辑提取记录'
 $('modalBody').innerHTML=`
  <div class="form-group"><label>频道名称</label><input id="editExtName" value="${escapeHtml(ext.name)}"></div>
  <div class="form-group"><label>来源EPG (频道ID/名称)</label><input id="editExtSource" value="${escapeHtml(ext.source)}"></div>
  <div class="form-group"><label>TVG-ID</label><input id="editExtTvgId" value="${escapeHtml(ext.tvg_id||'')}"></div>
  <div class="form-group"><label>规则</label><select id="editExtRule">
   <option value="auto" ${ext.rule==='auto'?'selected':''}>🔄 自动</option>
   <option value="112114" ${ext.rule==='112114'?'selected':''}>112114</option>
   <option value="51zmt" ${ext.rule==='51zmt'?'selected':''}>51zmt</option>
  </select></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-primary" onclick="confirmEditEpgExtract(${i})">💾 保存</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmEditEpgExtract(i){
 const name=$('editExtName').value.trim()
 const source=$('editExtSource').value.trim()
 const tvg_id=$('editExtTvgId').value.trim()
 const rule=$('editExtRule').value
 if(!name||!source){showToast('名称和来源不能为空','error');return}
 const r=await fetch('/api/epg/extracts/'+i,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,source,tvg_id,rule})})
 const d=await r.json()
 if(d.success){showToast('保存成功','success');closeModal();await loadEpgExtracts()}
 else showToast('保存失败','error')
}

async function deleteEpgExtract(i){
 showConfirm('确定删除？', async ()=>{
  await fetch(`/api/epg/extracts/${i}`,{method:'DELETE'})
  await loadEpgExtracts()
  await syncAllAfterChange()
 })
}

async function extractAndMerge(){
 const r=await fetch('/api/epg/extract-and-merge',{method:'POST'})
 const d=await r.json()
 if(d.success){
  showToast('提取合并任务已启动','success')
  downloading=true
  startDownloadMonitor()
 }
}

async function exportEpgExtracts(){
 try{
  const r=await fetch('/api/epg/extracts');const d=await r.json()
  const blob=new Blob([JSON.stringify(d.extracts||[],null,2)],{type:'application/json'})
  const a=document.createElement('a');a.href=URL.createObjectURL(blob)
  a.download='extracts_'+(new Date().toISOString().slice(0,10))+'.json'
  document.body.appendChild(a);a.click();document.body.removeChild(a)
  URL.revokeObjectURL(a.href)
  showToast('导出成功','success')
 }catch(e){showToast('导出失败: '+e.message,'error')}
}

async function importEpgExtracts(ev){
 const file=ev.target.files[0]
 if(!file)return
 const text=await file.text()
 let data
 try{data=JSON.parse(text)}catch(e){showToast('JSON格式错误','error');return}
 const list=Array.isArray(data)?data:(data.extracts||[])
 if(!list.length){showToast('没有有效数据','error');return}
 const r=await fetch('/api/epg/extracts/import',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(list)})
 const d=await r.json()
 if(d.success){showToast('导入完成，新增 '+d.added+' 条','success');await loadEpgExtracts();await syncAllAfterChange()}
 else showToast('导入失败','error')
 ev.target.value=''
}

// 频道管理/提取记录变更后同步EPG管理+M3U选项
async function syncAllAfterChange(){
 await refreshEpgChannels()
 if(typeof _m3uOptions!=='undefined'){
  try{
   const r=await fetch('/api/m3u/channel-options?_='+Date.now());const d=await r.json()
   if(d.options) _m3uOptions=d.options
  }catch(e){}
  if($('m3uEditor')&&$('m3uEditor').style.display==='block') renderM3uTable(currentM3uEntries,_m3uOptions)
 }
}

// ==================== EPG搜索 ====================

function reapplyColWidths(){
 document.querySelectorAll('table').forEach(tbl=>{
  const ths=tbl.querySelectorAll('th')
  ths.forEach((th,i)=>{
   const w=parseInt(th.style.width)
   if(w&&w>20){
    tbl.querySelectorAll('tr').forEach(tr=>{
     const cell=tr.children[i]
     if(cell&&cell!==th){cell.style.width=w+'px';cell.style.minWidth=w+'px';cell.style.maxWidth=w+'px'}
    })
   }
  })
 })
}

function toggleSearchClear(){
 const input=$('epgSearchInput')
 const clearBtn=$('epgSearchClear')
 if(clearBtn) clearBtn.style.display=input.value?'block':'none'
 if(!input.value) clearSearchResults()
}

function clearSearchResults(){
 $('epgSearchInput').value=''
 const clearBtn=$('epgSearchClear')
 if(clearBtn) clearBtn.style.display='none'
 epgSearchResults=[]
 epgSearchPage=1
 renderEpgSearch()
}

async function searchEpgChannels(){
 const keyword=$('epgSearchInput').value.trim()
 toggleSearchClear()
 if(!keyword){clearSearchResults();return}
 const r=await fetch('/api/epg/channels?keyword='+encodeURIComponent(keyword))
 const d=await r.json()
 epgSearchResults=d.channels||[]
 epgSearchPage=1
 renderEpgSearch()
}

async function addFromSearch(name,source,rule,sourceUrl){
 if(epgExtracts.some(e=>e.name===name)){
  showToast('⚠️ 已存在: '+name,'warn')
  return
 }
 const r=await fetch('/api/epg/extracts',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,source,rule,source_url:sourceUrl})})
 const d=await r.json()
 if(d.success){showToast('已添加到提取记录','success');await loadEpgExtracts();await syncAllAfterChange()}
}

// ==================== M3U管理 ====================
let epgChList=[]
async function loadEpgChannels(){
 try{
  const r=await fetch('/api/epg-channels');const d=await r.json()
  epgChList=d.channels||[]
  renderEpgChannels()
 }catch(e){showToast('加载EPG频道列表失败: '+e.message,'error');epgChList=[];renderEpgChannels()}
}
async function refreshEpgChannels(){
 // 按 logic_id 同步 EPG 管理列表
 const [r1,r2,r3] = await Promise.all([
  fetch('/api/channels').then(r=>r.json()),
  fetch('/api/epg/extracts').then(r=>r.json()),
  fetch('/api/epg/sources').then(r=>r.json())
 ])
 epgSources=r3.sources||[]
 const chList = r1.channels||[]
 const extList = r2.extracts||[]
 const logicIds = new Set()
 const sources = []
 for(const ch of chList){
  if(!ch.logic_id) ch.logic_id='sync_chan_'+ch.name
  logicIds.add(ch.logic_id)
  sources.push({logic_id:ch.logic_id, name:ch.name, tvg_id:ch.tvg_id||'', tvg_name:ch.name, source_type:'channel', source_remark:'自建json'})
 }
 for(const ext of extList){
  if(!ext.logic_id) ext.logic_id='sync_ext_'+ext.name
  logicIds.add(ext.logic_id)
  if(!sources.find(s=>s.logic_id===ext.logic_id)){
   const remark=getEpgSourceRemark(ext.source_url)||ext.source||''
   sources.push({logic_id:ext.logic_id, name:ext.name, tvg_id:ext.tvg_id||'', tvg_name:ext.name, source_type:'extract', source_remark:remark, extract_name:ext.name})
  }
 }
 await fetch('/api/epg-channels/sync-all',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({logic_ids:[...logicIds], sources})})
 showToast('同步完成','success')
 const rd=await fetch('/api/epg-channels');const dd=await rd.json()
 epgChList=dd.channels||[]
 renderEpgChannels()
}
function renderEpgChannels(){
 const tbody=$('epgChannelBody')
 if(!epgChList.length){tbody.innerHTML='<tr><td colspan="7" class="empty">暂无EPG频道</td></tr>';return}
 tbody.innerHTML=epgChList.map((ch,i)=>`
  <tr draggable="true"
    ondragstart="epgDragStart(event,${i})"
    ondrop="epgDrop(event,${i})"
    ondragover="event.preventDefault()">
   <td style="cursor:grab;text-align:center">☰</td>
   <td><input value="${escapeHtml(ch.name)}" style="border:none;background:transparent;width:100%" onchange="updateEpgChField(${i},'name',this.value)"></td>
   <td><input value="${escapeHtml(ch.tvg_id||'')}" style="width:60px;border:none;background:transparent" onchange="updateEpgChField(${i},'tvg_id',this.value)"></td>
   <td><input value="${escapeHtml(ch.tvg_name||ch.name||'')}" style="width:100%;border:none;background:transparent" onchange="updateEpgChField(${i},'tvg_name',this.value)"></td>
   <td style="font-size:11px">${(function(){const st=ch.source_type||'';if(st==='extract'){const remark=ch.source_remark||'';const en=ch.extract_name||'';if(en&&en!==ch.name){return remark+' ('+en+')'}return remark}return ch.source_remark||'自建json'})()}</td>
   <td style="text-align:center"><span class="badge ${ch.enabled!==false?'badge-success':'badge-danger'}">${ch.enabled!==false?'启用':'禁用'}</span></td>
   <td><button class="btn btn-sm" onclick="toggleEpgCh(${i})">${ch.enabled!==false?'⛔':'✅'}</button><button class="btn btn-sm btn-danger" onclick="deleteEpgCh(${i})">✕</button></td>
  </tr>`).join('')
}
async function updateEpgChField(i,f,v){
 if(i<epgChList.length) epgChList[i][f]=v
 await fetch('/api/epg-channels/'+i,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({[f]:v})})
 // 同步到频道管理列表（仅来源为频道管理的才同步）
 if((f==='name'||f==='tvg_id')&&epgChList[i].source_type==='channel'){
  const lid=epgChList[i].logic_id
  if(lid){
   const ci=channels.findIndex(ch=>ch.logic_id===lid)
   if(ci>=0){
    channels[ci][f]=v
    await fetch('/api/channels/'+ci,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({[f]:v})})
   }
  }
 }
 // 刷新来源列显示
 if(f==='name'&&i<epgChList.length){
  const ch=epgChList[i]
  if(ch.source_type==='extract'){
   const remark=ch.source_remark||''
   const en=ch.extract_name||''
   const tbody=$('epgChannelBody')
   if(tbody){
    const row=tbody.querySelectorAll('tr')[i]
    if(row){
     const cell=row.querySelectorAll('td')[4] // 来源列是第5列（0-indexed）
     if(cell){
      if(en&&en!==v) cell.textContent=remark+' ('+en+')'
      else cell.textContent=remark
     }
    }
   }
  }
 }
 // 刷新 M3U 选项，使 ⚠️ 实时识别
 if(typeof _m3uOptions!=='undefined'){
  try{
   const r=await fetch('/api/m3u/channel-options?_='+Date.now());const d=await r.json()
   if(d.options) _m3uOptions=d.options
  }catch(e){}
  if($('m3uEditor')&&$('m3uEditor').style.display==='block') renderM3uTable(currentM3uEntries,_m3uOptions)
 }
}
async function toggleEpgCh(i){
 if(i<epgChList.length) epgChList[i].enabled=epgChList[i].enabled===false?true:false
 await fetch('/api/epg-channels/'+i,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled:epgChList[i].enabled})})
 renderEpgChannels()
}
async function deleteEpgCh(i){
 showConfirm('确定删除？', async ()=>{
  await fetch('/api/epg-channels/'+i,{method:'DELETE'});await loadEpgChannels()
  await syncAllAfterChange()
 })
}

let epgDragIdx=null
function epgDragStart(e,i){epgDragIdx=i}
async function epgDrop(e,i){
 e.preventDefault()
 if(epgDragIdx===null||epgDragIdx===i)return
 const item=epgChList.splice(epgDragIdx,1)[0]
 epgChList.splice(epgDragIdx<i?i-1:i,0,item)
 epgDragIdx=null
 const indices=epgChList.map((_,j)=>j)
 await fetch('/api/epg-channels/reorder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indices})})
 renderEpgChannels()
}

async function clearAllEpgChannels(){
 showConfirm('清空所有EPG频道？', async ()=>{
  await fetch('/api/epg-channels/clear',{method:'POST'});loadEpgChannels()
 })
}

async function renderM3uFiles(){
 try{
  const r=await fetch('/api/m3u');const d=await r.json()
  const files=d.files||[]
  const container=$('m3uFileList')
  if(!container)return
  if(!files.length){container.innerHTML='<div class="empty">暂无M3U文件，请上传</div>';return}
  container.innerHTML=`
 <table><thead><tr><th style="width:185px">文件名</th><th style="width:128px">频道数</th><th style="width:135px">大小</th><th style="width:286px">修改时间</th><th style="width:439px">操作</th></tr></thead>
 <tbody>${files.map(f=>`
  <tr>
   <td>${escapeHtml(f.name)}</td>
   <td>${f.channel_count||0}</td>
   <td>${(f.size/1024).toFixed(1)} KB</td>
   <td>${f.mtime}</td>
   <td><button class="btn btn-sm" onclick="editM3uFile('${escapeHtml(f.name)}')">✏️ 匹配</button>
   <button class="btn btn-sm" onclick="copyM3uLink('${escapeHtml(f.name)}')">📋 复制链接</button>
   <button class="btn btn-sm btn-danger" onclick="deleteM3uFile('${escapeHtml(f.name)}')">✕</button></td>
  </tr>`).join('')}</tbody></table>`
 }catch(e){const c=$('m3uFileList');if(c)c.innerHTML='<div class="empty">加载M3U文件列表失败: '+e.message+'</div>';showToast('加载M3U文件列表失败: '+e.message,'error')}
}

function showUploadM3u(){
 $('modalTitle').textContent='📤 上传M3U文件'
 $('modalBody').innerHTML=`
  <div class="dropzone" id="m3uDropzone" onclick="document.getElementById('m3uFileInput').click()"
    ondragover="event.preventDefault();this.classList.add('dragover')"
    ondragleave="this.classList.remove('dragover')"
    ondrop="event.preventDefault();this.classList.remove('dragover');handleM3uDrop(event)">
   <div class="icon">📁</div>
   <div class="text">拖拽文件到此处或点击选择</div>
   <div class="hint">支持 .m3u .m3u8 .txt 格式</div>
  </div>
  <input type="file" id="m3uFileInput" accept=".m3u,.m3u8,.txt" style="display:none" onchange="handleM3uFileSelect(event)" multiple>`
 $('modalActions').innerHTML=`
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

function handleM3uDrop(e){uploadMultipleM3u(e.dataTransfer.files)}
function handleM3uFileSelect(e){uploadMultipleM3u(e.target.files)}
async function uploadMultipleM3u(files){let ok=0;for(let i=0;i<files.length;i++){const f=files[i];try{const t=await f.text();const r=await fetch('/api/m3u/upload',{method:'POST',body:t,headers:{'Content-Type':'text/plain','Content-Disposition':'attachment; filename="'+encodeURIComponent(f.name)+'"'}});if(!r.ok){showToast('上传失败: HTTP '+r.status,'error');continue};const d=await r.json();if(d.success)ok++}catch(e){showToast('上传出错: '+e.message,'error')}}showToast('上传完成 '+ok+'/'+files.length+' 个','success');closeModal();renderM3uFiles()}

function showM3uUrlInput(){
 $('modalTitle').textContent='🔗 直链添加M3U'
 $('modalBody').innerHTML=`
  <div class="form-group"><label>M3U直链</label><input id="m3uUrlInput" placeholder="http://...m3u"></div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-primary" onclick="confirmM3uUrl()">⬇️ 下载</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmM3uUrl(){
 const url=$('m3uUrlInput').value.trim()
 if(!url){showToast('请输入URL','error');return}
 try{
  const resp=await fetch(url)
  const text=await resp.text()
  const filename=url.split('/').pop()||'m3u_remote.m3u'
  const r=await fetch('/api/m3u/upload',{method:'POST',body:text,headers:{'Content-Type':'text/plain','Content-Disposition':`attachment; filename="${filename}"`}})
  const d=await r.json()
  if(d.success){showToast('添加成功','success');closeModal();renderM3uFiles()}
 }catch(e){showToast('下载失败: '+e.message,'error')}
}

async function copyM3uLink(name){
 const url=(await loadPublicPrefix())+'/api/m3u/'+encodeURIComponent(name)+'/download'
 const input=document.createElement('input')
 input.value=url
 document.body.appendChild(input)
 input.select();document.execCommand('copy')
 document.body.removeChild(input)
 showToast('✅ 已复制 M3U 直链到剪贴板','success')
}

async function deleteM3uFile(name){
 showConfirm(`确定删除 ${name}？`, async ()=>{
  await fetch(`/api/m3u/${encodeURIComponent(name)}`,{method:'DELETE'})
  renderM3uFiles()
 })
}

function closeM3uEditor(){
 $('m3uEditor').style.display='none'
 currentM3uFile=null
 currentM3uEntries=[]
 localStorage.removeItem('m3u_editing')
}
async function editM3uFile(name){
 const merge=$('m3uMergeCheck')?$('m3uMergeCheck').checked:true
 const r=await fetch(`/api/m3u/${encodeURIComponent(name)}?merge=${merge}`);const d=await r.json()
 const parsed=d.parsed||{entries:[]}
 currentM3uFile=name
 currentM3uEntries=parsed.entries.map(e=>({...e}))

 // 加载频道选项
 let options=[]
 // 先尝试从专用接口获取
 try{
  const optR=await fetch('/api/m3u/channel-options?_='+Date.now());const optD=await optR.json()
  options=optD.options||[]
  console.log('[M3U] channel-options 返回:', options.length, '条')
 }catch(e){console.log('[M3U] channel-options 失败:',e)}
 
 // 如果为空，直接从 EPG 管理列表 API 获取
 if(!options.length){
  try{
   const eR=await fetch('/api/epg-channels?_='+Date.now());const eD=await eR.json()
   const list=eD.channels||[]
   console.log('[M3U] 从 EPG 管理列表获取:', list.length, '条')
   options=[{tvg_id:'9999',tvg_name:'暂无节目单'}]
   list.forEach(ch=>{
    if(ch.name && ch.name!=='暂无节目单') options.push({tvg_id:ch.tvg_id||'',tvg_name:ch.name})
   })
  }catch(e){console.log('[M3U] EPG管理列表获取失败:',e)}
 }
 
 // 最后兜底用本地 channels
 if(!options.length && typeof channels!=='undefined' && channels.length){
  console.log('[M3U] 兜底用下载频道列表:', channels.length, '条')
  options=[{tvg_id:'9999',tvg_name:'暂无节目单'}]
  channels.forEach(ch=>{
   if(ch.name && ch.name!=='暂无节目单') options.push({tvg_id:ch.tvg_id||'',tvg_name:ch.name})
  })
 }
 _m3uOptions=options

 // 加载台标列表（频道图标列使用）
 try{
  const iconR=await fetch('/api/icons?_='+Date.now());const iconD=await iconR.json()
  _m3uIconFiles=(iconD.files||[]).map(f=>({name:f.name, url:f.url}))
 }catch(e){ _m3uIconFiles=[] }
 m3uSyncColumnVisibility()

 // 加载后用 EPG 选项自动匹配每条条目
 m3uMatchAllEntries()
 autoSaveM3u()

 localStorage.setItem('m3u_editing',name)
 $('m3uEditorTitle').textContent=`📝 匹配编辑: ${name}`
 $('m3uEditor').style.display='block'

 renderM3uTable(currentM3uEntries, _m3uOptions)
}
let m3uDragMouse={active:false,fromIdx:-1,startY:0,rowHeight:40}
function m3uEditField(i,field,val){
 if(i<currentM3uEntries.length) currentM3uEntries[i][field]=val
 autoSaveM3u()
}
function m3uMouseDown(e,idx){
 m3uDragMouse.active=true
 m3uDragMouse.fromIdx=idx
 m3uDragMouse.startY=e.clientY
 const tr=e.target.closest('tr')
 if(tr) m3uDragMouse.rowHeight=tr.offsetHeight||40
 document.addEventListener('mousemove',m3uMouseMove)
 document.addEventListener('mouseup',m3uMouseUp)
 e.preventDefault()
}
function m3uMouseMove(e){
 if(!m3uDragMouse.active)return
 const diff=e.clientY-m3uDragMouse.startY
 const rows=Math.round(diff/m3uDragMouse.rowHeight)
 const from=m3uDragMouse.fromIdx
 const to=Math.max(0,Math.min(currentM3uEntries.length-1,from+rows))
 if(to===from)return
 // 在 DOM 中直接移动行，不重新渲染
 const tbody=$('m3uEditBody')
 if(tbody){
  const rows_el=tbody.querySelectorAll('tr')
  if(rows_el[from]&&rows_el[to]){
   const parent=tbody
   if(from<to){
    parent.insertBefore(rows_el[from],rows_el[to].nextSibling)
   }else{
    parent.insertBefore(rows_el[from],rows_el[to])
   }
  }
 }
 // Swap in-memory
 const arr=currentM3uEntries
 const item=arr.splice(from,1)[0]
 const insertAt=to
 arr.splice(insertAt,0,item)
 m3uDragMouse.fromIdx=insertAt
 m3uDragMouse.startY=e.clientY
}
async function m3uMouseUp(e){
 if(!m3uDragMouse.active)return
 m3uDragMouse.active=false
 document.removeEventListener('mousemove',m3uMouseMove)
 document.removeEventListener('mouseup',m3uMouseUp)
 // 先保存
 if(!currentM3uFile)return
 await fetch('/api/m3u/'+encodeURIComponent(currentM3uFile)+'/save',{
  method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({entries:currentM3uEntries})
 })
 // 重新渲染刷新索引
 if(currentM3uFile) editM3uFile(currentM3uFile)
}

let m3uAutoSaveTimer=null

async function m3uDeleteEntry(idx){
 if(idx<0||idx>=currentM3uEntries.length)return
 showConfirm('确定删除第 '+(idx+1)+' 条？', async ()=>{
  currentM3uEntries.splice(idx,1)
  if(!currentM3uFile)return
  await fetch('/api/m3u/'+encodeURIComponent(currentM3uFile)+'/save',{
   method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({entries:currentM3uEntries})
  })
  if(currentM3uFile) editM3uFile(currentM3uFile)
 })
}

// M3U 新增行：在 URL / tvg-id / tvg-name / 显示名称之间切换焦点时不提交，
// 焦点离开整行新增输入框后再一次性新增并保存
function m3uNewRowBlur(e){
 const rel=e&&e.relatedTarget
 const row=$('m3uNewRow')
 if(rel&&row&&row.contains(rel))return
 m3uAddNew()
}

async function m3uAddNew(){
 const url=$('m3uNewUrl').value.trim()
 const tvg_id=$('m3uNewTvgId').value.trim()
 const tvg_name=$('m3uNewTvgName').value.trim()
 const display_name=$('m3uNewDispName').value.trim()
 if(!url)return
 currentM3uEntries.push({tvg_id,tvg_name,display_name,url,_urls:[url],_dup_count:1})
 // 清空输入框
 $('m3uNewUrl').value=''
 $('m3uNewTvgId').value=''
 $('m3uNewTvgName').value=''
 $('m3uNewDispName').value=''
 // 直接保存，不经过 debounce（避免 editM3uFile 读到旧数据）
 if(!currentM3uFile)return
 await fetch('/api/m3u/'+encodeURIComponent(currentM3uFile)+'/save',{
  method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({entries:currentM3uEntries})
 })
 if(currentM3uFile) editM3uFile(currentM3uFile)
}

async function m3uToggleMerge(){
 if(!currentM3uFile) return
 // 先确保待保存的数据已写入磁盘，再重新加载
 if(m3uAutoSaveTimer){clearTimeout(m3uAutoSaveTimer);m3uAutoSaveTimer=null}
 try{
  await fetch('/api/m3u/'+encodeURIComponent(currentM3uFile)+'/save',{
   method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({entries:currentM3uEntries})
  })
 }catch(e){}
 editM3uFile(currentM3uFile)
}
async function autoSaveM3u(){
 if(!currentM3uFile)return
 if(m3uAutoSaveTimer)clearTimeout(m3uAutoSaveTimer)
 m3uAutoSaveTimer=setTimeout(async()=>{
  await fetch('/api/m3u/'+encodeURIComponent(currentM3uFile)+'/save',{
   method:'POST',headers:{'Content-Type':'application/json'},
   body:JSON.stringify({entries:currentM3uEntries})
  })
 },500)
}

// 用 EPG 选项匹配单条条目
function m3uMatchEntry(entry, options){
 const display=entry.display_name||entry.tvg_name||''
 if(!display) return false
 // 1. 优先按当前 tvg-id 匹配（排除 9999 占位）
 let matched=null
 if(entry.tvg_id&&entry.tvg_id!=='9999'){
  matched=options.find(o=>o.tvg_id===entry.tvg_id&&o.tvg_name!=='暂无节目单')
 }
 // 2. 按显示名称完全匹配
 if(!matched){
  matched=options.find(o=>o.tvg_name===display&&o.tvg_name!=='暂无节目单')
 }
 // 3. 去符号匹配
 if(!matched){
  const clean=display.replace(/[\s\-（）()\[\]]/g,'')
  matched=options.find(o=>o.tvg_name.replace(/[\s\-（）()\[\]]/g,'')===clean&&o.tvg_name!=='暂无节目单')
 }
 if(matched){
  // 匹配到：只更新 tvg-name，保留原 tvg-id
  entry.tvg_name=matched.tvg_name
  return true
 }else{
  // 未匹配到：tvg-name 保持显示名称（不设为"暂无节目单"），不更改 tvg-id
  entry.tvg_name=display
  return false
 }
}

// 一次性匹配所有条目
function m3uMatchAllEntries(){
 if(!_m3uOptions||!currentM3uEntries) return
 currentM3uEntries.forEach(e=>m3uMatchEntry(e,_m3uOptions))
}

async function refreshM3uOptions(){
 if(!currentM3uFile)return
 showToast('正在刷新选项...','success')
 // 重新获取选项
 let newOptions=[]
 try{
  const r=await fetch('/api/m3u/channel-options?_='+Date.now());const d=await r.json()
  newOptions=d.options||[]
 }catch(e){}
 if(!newOptions.length){
  try{
   const r=await fetch('/api/epg-channels?_='+Date.now());const d=await r.json()
   const list=d.channels||[]
   newOptions=[{tvg_id:'9999',tvg_name:'暂无节目单'}]
   list.forEach(ch=>{if(ch.name&&ch.name!=='暂无节目单')newOptions.push({tvg_id:ch.tvg_id||'',tvg_name:ch.name})})
  }catch(e){}
 }
 // 更新选项后重新匹配+渲染
 _m3uOptions=newOptions
 m3uMatchAllEntries()
 renderM3uTable(currentM3uEntries, _m3uOptions)
 autoSaveM3u()
 showToast('选项已刷新 '+newOptions.length+' 项','success')
}



function m3uToggleFold(i){
 if(i<currentM3uEntries.length) currentM3uEntries[i]._expanded=!currentM3uEntries[i]._expanded
 renderM3uTable(currentM3uEntries, _m3uOptions)
}
function m3uEditUrl(i,ui,val){
 if(i>=currentM3uEntries.length)return
 const e=currentM3uEntries[i]
 let urls=e._urls&&e._urls.length?e._urls:[e.url].filter(Boolean)
 if(!urls.length) urls=['']
 const oldVal=urls[ui]
 if(oldVal===val)return
 // 新添加的空URL填入内容 → 保留在当前行的多URL列表内
 if(oldVal===''){
  if(val.trim()){
   urls[ui]=val.trim()
   e._urls=urls
   if(urls.length===1&&urls[0]){e.url=urls[0];delete e._urls}
   // 填完后折叠，使超过2条时显示折叠按钮
   e._expanded=false
  }else{
   urls.splice(ui,1)
   if(urls.length){
    e._urls=urls
    if(urls.length===1&&urls[0]){e.url=urls[0];delete e._urls}
   }else{e.url='';delete e._urls}
  }
  renderM3uTable(currentM3uEntries, _m3uOptions)
  autoSaveM3u()
 }else{
  urls[ui]=val
  if(!e._urls) e._urls=urls
  autoSaveM3u()
 }
}
function m3uAddUrl(i){
 if(i>=currentM3uEntries.length)return
 const e=currentM3uEntries[i]
 if(!e._urls) e._urls=[e.url].filter(Boolean)
 if(!e._urls.length) e._urls=['']
 e._urls.push('')
 e._expanded=true
 renderM3uTable(currentM3uEntries, _m3uOptions)
 setTimeout(()=>{
  const tbody=$('m3uEditBody')
  if(tbody){
   const rows=tbody.querySelectorAll('tr')
   if(rows[i]){
    const inputs=rows[i].querySelectorAll('td:nth-child(2) input')
    if(inputs.length) inputs[inputs.length-1].focus()
   }
  }
 },50)
}
async function m3uSyncChanName(i){
 const entry=currentM3uEntries[i]
 if(!entry) return
 const dn=entry.display_name||entry.tvg_name||''
 if(!dn) return
 // 按 tvg-id 查找匹配的EPG选项
 const matched=_m3uOptions.find(o=>o.tvg_id===entry.tvg_id&&o.tvg_id!=='9999')
 if(!matched) return
 // 1. 更新频道管理的显示名称
 try{
  const r=await fetch('/api/channels?_='+Date.now());const d=await r.json()
  const chs=d.channels||[]
  const ci=chs.findIndex(ch=>ch.tvg_id===matched.tvg_id)
  if(ci>=0){await fetch('/api/channels/'+ci,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:dn})});if(ci<channels.length)channels[ci].name=dn}
 }catch(e){}
 // 2. 更新EPG管理的名称和TVG-NAME
 try{
  const r=await fetch('/api/epg-channels?_='+Date.now());const d=await r.json()
  const ecs=d.channels||[]
  const ei=ecs.findIndex(ch=>ch.tvg_id===matched.tvg_id)
  if(ei>=0) await fetch('/api/epg-channels/'+ei,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:dn,tvg_name:dn})})
 }catch(e){}
 // 3. 同步更新M3U列表的tvg-name
 entry.tvg_name=dn
 // 4. 重新拉取EPG选项，使 ⚠️ 重新检测
 try{
  const r=await fetch('/api/epg-channels?_='+Date.now());const d=await r.json()
  const list=d.channels||[]
  _m3uOptions=[{tvg_id:'9999',tvg_name:'暂无节目单'}]
  list.forEach(ch=>{if(ch.name&&ch.name!=='暂无节目单')_m3uOptions.push({tvg_id:ch.tvg_id||'',tvg_name:ch.name})})
 }catch(e){}
 renderM3uTable(currentM3uEntries, _m3uOptions)
 autoSaveM3u()
 showToast('已同步频道名称: '+dn,'success')
}
function renderM3uTable(entries, opts){
 const tbody=$('m3uEditBody')
 tbody.innerHTML=entries.map((e,i)=>{
  let urls=e._urls&&e._urls.length?e._urls:[e.url].filter(Boolean)
  if(!urls.length) urls=['']
  const mergeOn=$('m3uMergeCheck')?$('m3uMergeCheck').checked:true
  const maxShow=(!mergeOn||e._expanded)?urls.length:Math.min(2,urls.length)
  const shown=urls.slice(0,maxShow)
  const foldCount=urls.length-maxShow
  const showFold=foldCount>0&&!e._expanded
  const showUnfold=(e._expanded||!mergeOn)&&urls.length>2
  return `<tr style="user-select:none">
   <td style="text-align:center;cursor:grab;vertical-align:top;padding-top:8px" onmousedown="m3uMouseDown(event,${i})">☰</td>
   <td id="m3uUrlTd${i}" ondragover="event.preventDefault()" style="padding:4px 8px">
    <div style="display:flex;flex-direction:column;gap:3px">
     ${shown.map((url,ui)=>'<input value="'+escapeHtml(url)+'" title="'+escapeHtml(url)+'" style="font-size:11px;width:100%;border:none;background:transparent;padding:2px 4px;margin:0" onblur="m3uEditUrl('+i+','+ui+',this.value)" placeholder="URL地址">').join('')}
     ${showFold?'<div style="padding:2px 0;cursor:pointer;text-align:center;font-size:12px;color:var(--primary)" onclick="m3uToggleFold('+i+')">+'+foldCount+' 条 <span style="font-size:10px">▼</span></div>':''}
     ${showUnfold?'<div style="padding:2px 0;cursor:pointer;text-align:center;font-size:12px;color:var(--text-secondary)" onclick="m3uToggleFold('+i+')"><span style="font-size:10px">▲</span> 折叠</div>':''}
    </div>
   </td>
   <td id="m3uGrpTd${i}" style="vertical-align:top;padding-top:8px;display:none">${m3uRenderGroupCell(i,e)}</td>
   <td id="m3uIcoTd${i}" style="vertical-align:top;padding-top:8px;display:none">${m3uRenderIconCell(i,e)}</td>
   <td style="vertical-align:top;padding-top:8px"><input class="m3u-tvgid" value="${escapeHtml(e.tvg_id||'')}" style="width:60px;border:none;background:transparent" onblur="m3uEditField(${i},'tvg_id',this.value);renderM3uTable(currentM3uEntries,_m3uOptions)"></td>
   <td style="vertical-align:top;padding-top:8px"><input class="m3u-tvgname" value="${escapeHtml(e.tvg_name||'')}" style="width:100%;min-width:100px;border:none;background:transparent" onblur="m3uEditField(${i},'tvg_name',this.value);renderM3uTable(currentM3uEntries,_m3uOptions)"></td>
   <td style="vertical-align:top;padding-top:8px">
    <div style="display:flex;align-items:center;gap:4px">
     <input value="${escapeHtml(e.display_name||'')}" style="border:none;background:transparent;width:100%" onblur="m3uEditField(${i},'display_name',this.value);renderM3uTable(currentM3uEntries,_m3uOptions)">
     ${(function(idx){const matched=opts.find(o=>o.tvg_id===e.tvg_id&&o.tvg_id!=='9999');if(!matched)return '';const dn=e.display_name||e.tvg_name||'';return dn===matched.tvg_name&&dn===(matched.epg_tvg_name||matched.tvg_name)?'':'<span title="显示名称与EPG频道名称不一致" style="color:#e6a23c;font-size:13px;cursor:pointer" onclick="m3uSyncChanName('+idx+')">⚠️</span>'})(i)}
    </div>
   </td>
   <td style="vertical-align:top;padding-top:8px"><select class="m3u-match" onchange="var sel=this.options[this.selectedIndex];var sid=sel.dataset.id,sname=sel.value;m3uEditField(${i},'tvg_id',sid);if(sid==='9999'){var disp=e.display_name||e.tvg_name||'';m3uEditField(${i},'tvg_name',disp);var tr=this.closest('tr');if(tr){var ni=tr.querySelector('td .m3u-tvgname');if(ni)ni.value=disp}}else{m3uEditField(${i},'tvg_name',sname);var tr=this.closest('tr');if(tr){var ni=tr.querySelector('td .m3u-tvgname');if(ni)ni.value=sname}};var tr=this.closest('tr');if(tr){var ti=tr.querySelector('td .m3u-tvgid');if(ti)ti.value=sid};renderM3uTable(currentM3uEntries,_m3uOptions);this.dataset.currentTvgId=sid" style="width:120px" data-current-tvg-id="${escapeHtml(e.tvg_id||'')}">
    <option value="暂无节目单" data-id="9999">🚫 暂无节目单</option>
    ${opts.filter(o=>o.tvg_name!=='暂无节目单').map(o=>'<option value="'+escapeHtml(o.tvg_name)+'" data-id="'+escapeHtml(o.tvg_id)+'" '+(o.tvg_id===e.tvg_id?'selected':'')+'>'+escapeHtml(o.tvg_name)+'</option>').join('')}
   </select></td>
   <td style="vertical-align:top;text-align:center;white-space:nowrap;padding-top:8px">
    ${document.getElementById('m3uMergeCheck')&&document.getElementById('m3uMergeCheck').checked?'<button class="btn btn-sm" onclick="m3uAddUrl('+i+')" style="padding:2px 6px;font-size:11px;margin-right:2px" title="添加URL">+</button>':''}
    <button class="btn btn-sm btn-danger" onclick="m3uDeleteEntry(${i})" style="padding:2px 6px;font-size:11px">✕</button>
   </td>
  </tr>`
 }).join('')
 m3uSyncColumnVisibility()
}
function renderM3uEditTable(){
 renderM3uTable(currentM3uEntries, _m3uOptions)
}

/* ==================== M3U 频道分组 / 频道图标列 ==================== */

// 当前是否勾选显示频道分组列
function m3uShowGroupFlag(){
 const el=document.getElementById('m3uShowGroup')
 return !!el&&el.checked
}
// 当前是否勾选显示频道图标列
function m3uShowIconFlag(){
 const el=document.getElementById('m3uShowIcon')
 return !!el&&el.checked
}

// 收集当前 M3U 文件所有条目的分组，去重
function m3uGroupList(){
 const set=new Set();
 (currentM3uEntries||[]).forEach(e=>{const g=(e.group_title||'').trim();if(g)set.add(g)})
 return Array.from(set)
}

// 判断某 tvg-logo 是否为“本服务器某图标的直链”
// 匹配规则：URL 路径末尾为 /api/icons/file/{文件名} 且该文件名在台标列表里（前缀可变）
function m3uMatchIconName(logo){
 if(!logo) return ''
 const m=String(logo).match(/\/api\/icons\/file\/([^/?#]+)$/)
 if(!m) return ''
 const name=decodeURIComponent(m[1])
 if(_m3uIconFiles.some(f=>f.name===name)) return name
 return ''
}

// 直链前缀（优先项目2 STUN 稳定入口，回退当前站点 origin + 图标相对路径）
async function m3uIconFullUrl(relUrl){
 return (await loadPublicPrefix())+relUrl
}

// 判断是否是内网 IP（192.168.x / 10.x / 172.16-31.x / 127.x）
function m3uIsLanHost(host){
 const ip=(host||'').split(':')[0]
 if(!ip) return false
 const p=ip.split('.')
 if(p.length!==4) return false
 const a=parseInt(p[0],10),b=parseInt(p[1],10)
 if(a===10) return true
 if(a===127) return true
 if(a===192&&b===168) return true
 if(a===172&&b>=16&&b<=31) return true
 return false
}

// 勾选“频道分组/频道图标”触发
function m3uToggleColumns(){
 m3uSyncColumnVisibility()
 renderM3uTable(currentM3uEntries, _m3uOptions)
}

// 同步表头 / 新增行 / 数据行两列的显示状态，并让 URL 列让出宽度（总列宽不变）
function m3uSyncColumnVisibility(){
 const sg=m3uShowGroupFlag(), si=m3uShowIconFlag()
 const thG=document.getElementById('m3uThGroup'), thI=document.getElementById('m3uThIcon')
 if(thG) thG.style.display=sg?'':'none'
 if(thI) thI.style.display=si?'':'none'
 const ng=document.getElementById('m3uNewGroupTd'), ni=document.getElementById('m3uNewIconTd')
 if(ng) ng.style.display=sg?'':'none'
 if(ni) ni.style.display=si?'':'none'
 ;(currentM3uEntries||[]).forEach((e,i)=>{
  const g=document.getElementById('m3uGrpTd'+i); if(g) g.style.display=sg?'':'none'
  const ic=document.getElementById('m3uIcoTd'+i); if(ic) ic.style.display=si?'':'none'
 })
 // 总列宽固定：勾选分组/图标时，从 URL 列（540px）扣让出的宽度
 const urlW = 540 - (sg?130:0) - (si?130:0)
 const urlTh=document.getElementById('m3uThUrl')
 if(urlTh){ urlTh.style.width=urlW+'px' }
 const newUrlTd=document.getElementById('m3uNewUrlTd')
 if(newUrlTd){ newUrlTd.style.width=urlW+'px' }
 ;(currentM3uEntries||[]).forEach((e,i)=>{
  const urlCell=document.getElementById('m3uUrlTd'+i); if(urlCell){ urlCell.style.width=urlW+'px' }
 })
}

// ==================== 自定义下拉面板（分组/图标列共用） ====================
let _m3uOpen={type:null, idx:-1}
let _m3uPanelEl=null

function m3uCloseDropdown(){
 if(_m3uPanelEl){ _m3uPanelEl.remove(); _m3uPanelEl=null }
 _m3uOpen={type:null, idx:-1}
}

function _m3uDocClick(ev){
 if(_m3uPanelEl && !_m3uPanelEl.contains(ev.target)){
  m3uCloseDropdown(); document.removeEventListener('click',_m3uDocClick)
 }
}

// 展开/收起下拉面板。type: 'group'|'icon'
function m3uToggleDropdown(type, idx, btnEl, ev){
 if(ev && ev.stopPropagation) ev.stopPropagation()
 if(_m3uOpen.type===type && _m3uOpen.idx===idx){ m3uCloseDropdown(); return }
 m3uCloseDropdown()
 _m3uOpen={type:type, idx:idx}

 const e=currentM3uEntries[idx]
 const panel=document.createElement('div')
 panel.style.cssText='position:fixed;z-index:9999;background:#fff;border:1px solid rgba(0,0,0,.15);border-radius:6px;box-shadow:0 6px 20px rgba(0,0,0,.18);max-height:220px;overflow-y:auto;min-width:170px;max-width:280px;font-size:12px;padding:4px 0;color:#222'

 if(type==='group'){
  const groups=(typeof m3uGroupList==='function')?m3uGroupList():[]
  const cur=e?e.group_title||'':''
  const rows=['<div onclick="m3uPickGroup('+idx+',\'\')" style="padding:6px 10px;cursor:pointer;border-bottom:1px solid #eee" '+(cur===''?'style="padding:6px 10px;cursor:pointer;border-bottom:1px solid #eee;background:#f0f7ff;font-weight:600"':'')+'>暂无分类</div>']
  groups.forEach(g=>{
   rows.push('<div style="display:flex;align-items:center;border-bottom:1px solid #eee">'+
    '<div onclick="m3uPickGroup('+idx+',\''+String(g).replace(/\\/g,'\\\\').replace(/'/g,'\\\'')+'\')" style="flex:1;padding:6px 10px;cursor:pointer;overflow:hidden;text-overflow:ellipsis;white-space:nowrap'+(g===cur?';background:#f0f7ff;font-weight:600':'')+'">'+escapeHtml(g)+'</div>'+
    '<span title="删除该分组" onclick="event.stopPropagation();m3uDeleteGroup('+idx+',\''+String(g).replace(/\\/g,'\\\\').replace(/'/g,'\\\'')+'\')" style="flex-shrink:0;padding:6px 8px;cursor:pointer;color:#e5484d;font-size:13px">✕</span>'+
   '</div>')
  })
  if(!groups.length) rows.push('<div style="padding:10px;color:#999">暂无分类可选项</div>')
  panel.innerHTML=rows.join('')
 }else{
  // icon
  const fs=(typeof _m3uIconFiles!=='undefined')?_m3uIconFiles:[]
  const cur=e?e.tvg_logo||'':''
  const matched=(typeof m3uMatchIconName==='function')?m3uMatchIconName(cur):''
  const rows=['<div onclick="m3uPickIcon('+idx+',\'\')" style="padding:6px 10px;cursor:pointer;border-bottom:1px solid #eee'+(matched===''&&!cur?';background:#f0f7ff;font-weight:600':'')+'">无</div>']
  fs.forEach(f=>{
   rows.push('<div onclick="m3uPickIcon('+idx+',\''+String(f.name).replace(/\\/g,'\\\\').replace(/'/g,'\\\'')+'\')" style="display:flex;align-items:center;gap:6px;padding:6px 10px;cursor:pointer;border-bottom:1px solid #eee'+(matched===f.name?';background:#f0f7ff;font-weight:600':'')+'">'+
    '<img src="'+escapeHtml(f.url)+'" style="width:18px;height:18px;object-fit:contain;flex-shrink:0" onerror="this.style.display=\'none\'">'+
    '<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+escapeHtml(f.name)+'</span>'+
   '</div>')
  })
  if(!fs.length) rows.push('<div style="padding:10px;color:#999">暂无台标，可点 ➕ 新建</div>')
  panel.innerHTML=rows.join('')
 }

 document.body.appendChild(panel)
 const r=btnEl.getBoundingClientRect()
 const pw=panel.offsetWidth||170
 const left=Math.max(4, Math.min(r.left, window.innerWidth-pw-8))
 const top=r.bottom+4
 panel.style.left=left+'px'
 panel.style.top=top+'px'
 _m3uPanelEl=panel
 setTimeout(function(){ document.addEventListener('click',_m3uDocClick) },0)
}

// 渲染“频道分组”单元格（自定义下拉面板：每行分组右侧带删除按钮 + 新建按钮）
function m3uRenderGroupCell(i,e){
 const cur=e.group_title||''
 return '<div style="display:flex;align-items:center;gap:4px;position:relative">'+
  '<button onclick="m3uToggleDropdown(\'group\','+i+',this,event)" title="选择分组" style="flex:1;min-width:0;font-size:11px;border:1px solid var(--border);border-radius:4px;padding:3px 6px;background:#fff;cursor:pointer;text-align:left;box-sizing:border-box;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+
   (cur?escapeHtml(cur):'<span style="color:#999">暂无分类</span>')+'<span style="float:right;color:#999">▼</span>'+
  '</button>'+
  '<button class="m3u-cell-btn" onclick="m3uNewGroupPrompt('+i+')" title="新建分组" style="flex-shrink:0;width:22px;height:22px;line-height:1;font-size:13px;padding:0;border:1px solid var(--border);border-radius:4px;background:transparent;cursor:pointer">➕</button>'+
 '</div>'
}

// 面板选择分组
function m3uPickGroup(i,g){
 m3uCloseDropdown()
 if(i<0||i>=currentM3uEntries.length) return
 currentM3uEntries[i].group_title=g
 const cell=document.getElementById('m3uGrpTd'+i)
 if(cell) cell.innerHTML=m3uRenderGroupCell(i,currentM3uEntries[i])
 autoSaveM3u()
}

// 新建分组弹窗（输入新分组名，设给当前频道）
function m3uNewGroupPrompt(i){
 if(i<0||i>=currentM3uEntries.length) return
 showPrompt('新建分组', '输入新分组名称', function(val){
  const g=(val||'').trim()
  if(!g){ showToast('分组名称不能为空','error'); return }
  currentM3uEntries[i].group_title=g
  const cell=document.getElementById('m3uGrpTd'+i)
  if(cell) cell.innerHTML=m3uRenderGroupCell(i,currentM3uEntries[i])
  autoSaveM3u()
 })
}

// 删除分组弹窗（选择要删除的分组，确认后清空所有引用该分组的频道）
function m3uDeleteGroupPrompt(i){
 const groups=m3uGroupList()
 if(!groups.length){ showToast('暂无分组可删除','warning'); return }
 const cur=currentM3uEntries[i]?currentM3uEntries[i].group_title||'':' '
 const msg='现有分组：\n'+groups.join('\n')+'\n\n当前频道分组：'+(cur||'（无）')+'\n\n输入要删除的分组名称（所有引用该分组的频道将清空为“暂无分类”）：'
 showPrompt('删除分组', msg, function(target){
  const g=(target||'').trim()
  if(!g){ showToast('请输入分组名称','error'); return }
  let changed=false
  ;(currentM3uEntries||[]).forEach(e=>{ if((e.group_title||'').trim()===g){ e.group_title=''; changed=true } })
  if(changed) autoSaveM3u()
  renderM3uTable(currentM3uEntries, _m3uOptions)
  m3uSyncColumnVisibility()
 }, '')
}

// 选择分组
function m3uSelectGroup(i,g){
 if(i<0||i>=currentM3uEntries.length) return
 currentM3uEntries[i].group_title=g
 const cell=document.getElementById('m3uGrpTd'+i)
 if(cell) cell.innerHTML=m3uRenderGroupCell(i,currentM3uEntries[i])
 autoSaveM3u()
}

// 新建分组（顶部输入框输入后回车/失焦）
function m3uNewGroup(i,val){
 const g=(val||'').trim()
 if(!g) return
 if(i<0||i>=currentM3uEntries.length) return
 currentM3uEntries[i].group_title=g
 // 若不存在则加入列表（由 m3uGroupList 自动收集，无需手动加）
 const cell=document.getElementById('m3uGrpTd'+i)
 if(cell) cell.innerHTML=m3uRenderGroupCell(i,currentM3uEntries[i])
 autoSaveM3u()
}

// 删除分组（从分类列表移除 + 清空选中它的频道 group_title）
function m3uDeleteGroup(i,g){
 g=(g||'').trim()
 let changed=false
 ;(currentM3uEntries||[]).forEach(e=>{
  if((e.group_title||'').trim()===g){ e.group_title=''; changed=true }
 })
 if(i>=0&&i<currentM3uEntries.length&&currentM3uEntries[i].group_title===g){ currentM3uEntries[i].group_title=''; changed=true }
 if(changed) autoSaveM3u()
 renderM3uTable(currentM3uEntries, _m3uOptions)
 m3uSyncColumnVisibility()
}

// 渲染“频道图标”单元格（自定义下拉面板：每行台标可选 + 新建按钮，无删除）
function m3uRenderIconCell(i,e){
 const cur=e.tvg_logo||''
 const matched=m3uMatchIconName(cur) // 匹配到文件名则显示文件名
 const disp=matched||(cur?'（自定义链接）':'')
 return '<div style="display:flex;align-items:center;gap:4px;position:relative">'+
  '<button onclick="m3uToggleDropdown(\'icon\','+i+',this,event)" title="选择台标" style="flex:1;min-width:0;font-size:11px;border:1px solid var(--border);border-radius:4px;padding:3px 6px;background:#fff;cursor:pointer;text-align:left;box-sizing:border-box;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">'+
   (disp?escapeHtml(disp):'<span style="color:#999">无</span>')+'<span style="float:right;color:#999">▼</span>'+
  '</button>'+
  '<button class="m3u-cell-btn" onclick="m3uNewIconPrompt('+i+')" title="新建/自定义台标 URL" style="flex-shrink:0;width:22px;height:22px;line-height:1;font-size:13px;padding:0;border:1px solid var(--border);border-radius:4px;background:transparent;cursor:pointer">➕</button>'+
 '</div>'
}

// 面板选择台标（name 为空则清除）
async function m3uPickIcon(i,name){
 m3uCloseDropdown()
 if(i<0||i>=currentM3uEntries.length) return
 if(!name){ currentM3uEntries[i].tvg_logo='' }
 else{
  const f=(typeof _m3uIconFiles!=='undefined')?_m3uIconFiles.find(function(x){return x.name===name}):null
  if(!f) return
  const base=await loadPublicPrefix()
  const full=base+f.url
  if(publicPrefixIsLan(base)){
   showConfirm('保存的是局域网链接地址，外网无法访问，请用公网域名重新打开本页面，如只在局域网内使用，请忽略本提示。')
  }
  currentM3uEntries[i].tvg_logo=full
 }
 const cell=document.getElementById('m3uIcoTd'+i)
 if(cell) cell.innerHTML=m3uRenderIconCell(i,currentM3uEntries[i])
 autoSaveM3u()
}

// 新建/自定义台标弹窗（粘贴图片 URL 设给当前频道）
function m3uNewIconPrompt(i){
 if(i<0||i>=currentM3uEntries.length) return
 showPrompt('新建/自定义台标', '粘贴台标图片链接（留空则清除当前台标）', function(val){
  currentM3uEntries[i].tvg_logo=(val||'').trim()
  const cell=document.getElementById('m3uIcoTd'+i)
  if(cell) cell.innerHTML=m3uRenderIconCell(i,currentM3uEntries[i])
  autoSaveM3u()
 }, currentM3uEntries[i].tvg_logo||'')
}

// 选择图标（写入直链）
async function m3uSelectIcon(i,name){
 if(i<0||i>=currentM3uEntries.length) return
 if(!name){
  // 选择“无”：清除台标
  currentM3uEntries[i].tvg_logo=''
  const cell0=document.getElementById('m3uIcoTd'+i)
  if(cell0) cell0.innerHTML=m3uRenderIconCell(i,currentM3uEntries[i])
  autoSaveM3u()
  return
 }
 const f=_m3uIconFiles.find(x=>x.name===name)
 if(!f) return
 const base=await loadPublicPrefix()
 const full=base+f.url
 // 局域网 IP 检测提示
 if(publicPrefixIsLan(base)){
  showConfirm('保存的是局域网链接地址，外网无法访问，请用公网域名重新打开本页面，如只在局域网内使用，请忽略本提示。')
 }
 currentM3uEntries[i].tvg_logo=full
 const cell=document.getElementById('m3uIcoTd'+i)
 if(cell) cell.innerHTML=m3uRenderIconCell(i,currentM3uEntries[i])
 autoSaveM3u()
}

// 手动编辑图标输入框（不保存为条目，仅写 tvg_logo）
function m3uEditIconInput(i,val){
 if(i<0||i>=currentM3uEntries.length) return
 currentM3uEntries[i].tvg_logo=(val||'').trim()
 autoSaveM3u()
}


// ==================== 频道台标 ====================
async function refreshIcons(){
 try{
  const r=await fetch('/api/icons');const d=await r.json()
  const files=d.files||[]
  const grid=$('iconGrid')
  if(!grid)return
  if(!files.length){grid.innerHTML='<div class="empty" style="grid-column:1/-1">暂无台标，点击上传</div>';return}
  grid.innerHTML=files.map(f=>
  `<div style="border:1px solid var(--border);border-radius:8px;padding:12px;text-align:center">
   <img src="${f.url}" style="max-width:80px;max-height:80px;display:block;margin:0 auto 8px;object-fit:contain">
   <div style="font-size:11px;word-break:break-all;margin-bottom:4px">${escapeHtml(f.name)}</div>
   <div style="font-size:10px;color:var(--text-secondary);margin-bottom:6px">${(f.size/1024).toFixed(1)}KB</div>
   <div style="display:flex;gap:4px;justify-content:center">
    <button class="btn btn-sm" onclick="copyIconUrl('${f.url}')">📋 复制</button>
    <button class="btn btn-sm btn-danger" onclick="deleteIcon('${escapeHtml(f.name)}')">🗑️</button>
   </div>
  </div>`
 ).join('')
 }catch(e){const g=$('iconGrid');if(g)g.innerHTML='<div class="empty" style="grid-column:1/-1">加载台标失败: '+e.message+'</div>';showToast('加载台标失败: '+e.message,'error')}
}

async function copyIconUrl(url){
 const input=document.createElement('input')
 input.value=/^https?:\/\//i.test(url)?url:((await loadPublicPrefix())+url)
 document.body.appendChild(input)
 input.select();document.execCommand('copy')
 document.body.removeChild(input)
 showToast('已复制台标链接','success')
}

function showIconUpload(){
 $('modalTitle').textContent='📤 上传频道台标'
 $('modalBody').innerHTML=`
  <div class="dropzone" id="iconDropzone" onclick="document.getElementById('iconFileInput').click()"
    ondragover="event.preventDefault();this.classList.add('dragover')"
    ondragleave="this.classList.remove('dragover')"
    ondrop="event.preventDefault();this.classList.remove('dragover');handleIconDrop(event)">
   <div class="icon">🖼️</div>
   <div class="text">拖拽图片到此处或点击选择</div>
   <div class="hint">支持 PNG/JPG/SVG/GIF/WebP</div>
  </div>
  <input type="file" id="iconFileInput" accept=".png,.jpg,.jpeg,.gif,.svg,.webp,.ico" style="display:none" onchange="handleIconFileSelect(event)" multiple>`
 $('modalActions').innerHTML=`<button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

function handleIconDrop(e){uploadMultipleIcon(e.dataTransfer.files)}
function handleIconFileSelect(e){uploadMultipleIcon(e.target.files)}
async function uploadMultipleIcon(files){let ok=0;for(let i=0;i<files.length;i++){const f=files[i];try{const r=await new Promise(rs=>{const rd=new FileReader();rd.onload=()=>rs(rd.result);rd.readAsDataURL(f)});const r2=await fetch('/api/icons/upload',{method:'POST',body:r.split(',')[1],headers:{'Content-Type':'application/octet-stream','X-Filename':encodeURIComponent(f.name)}});if(!r2.ok){showToast('上传失败: HTTP '+r2.status,'error');continue};const d=await r2.json();if(d.success)ok++}catch(e){showToast('上传出错: '+e.message,'error')}}showToast('上传完成 '+ok+'/'+files.length+' 个','success');closeModal();refreshIcons()}
async function deleteIcon(name){
 showConfirm('确定删除 '+name+'？', async ()=>{
  const r=await fetch('/api/icons/'+encodeURIComponent(name),{method:'DELETE'})
  const d=await r.json()
  if(d.success){showToast('已删除','success');refreshIcons()}
  else showToast('删除失败','error')
 })
}

async function saveCronSettings(){
 const data={
  cron_time:$('cronTime').value,
  cron_enabled:$('cronEnabled').checked,
 }
 const r=await fetch('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)})
 const d=await r.json()
 if(d.success){showToast('已保存，正在重启使定时生效...','success')}
 return false
}

// ==================== 日志 ====================
let logCurrentCategory='全部'
let logCurrentLimit=1000 // 日志每次显示条数对应下拉框(1000/2000/3000/4000/5000/全部)
let _logReqSeq=0 // 防止旧的轮询/切换请求晚到覆盖新结果
let logRefreshTimer=null

let epgSearchResults=[]
let epgSearchPage=1
const EPG_SEARCH_PAGE_SIZE=5
let epgSourcePage=1
const EPG_SOURCE_PAGE_SIZE=5

function epgSearchTotalPages(){return Math.ceil(epgSearchResults.length/EPG_SEARCH_PAGE_SIZE)||1}

function renderEpgSearch(){
 const tbody=$('epgSearchBody')
 const total=epgSearchResults.length
 const totalPages=Math.ceil(total/EPG_SEARCH_PAGE_SIZE)||1
 if(epgSearchPage>totalPages)epgSearchPage=totalPages
 const start=(epgSearchPage-1)*EPG_SEARCH_PAGE_SIZE
 const page=epgSearchResults.slice(start,start+EPG_SEARCH_PAGE_SIZE)
 if(!total){tbody.innerHTML='<tr><td colspan="4" class="empty">未找到频道</td></tr>';$('epgSearchPagination').innerHTML='';return}
 tbody.innerHTML=page.map(c=>{
  const srcUrl=c.source_url||''
  const srcRemark=getEpgSourceRemark(srcUrl)
  return `<tr>
   <td style="font-size:11px;word-break:break-all">${escapeHtml(srcRemark)}</td>
   <td><span title="${escapeHtml(c.name)||escapeHtml(c.id)}">${(escapeHtml(c.name)||escapeHtml(c.id)).substring(0,10)}</span></td>
   <td style="text-align:center"><span class="badge badge-success">${c.rule||'auto'}</span></td>
   <td style="text-align:center"><button class="btn btn-sm btn-primary" onclick="addFromSearch('${escapeHtml(c.name)}','${escapeHtml(c.id)}','${escapeHtml(c.rule||'auto')}','${escapeHtml(srcUrl)}')">➕ 添加</button></td>
  </tr>`
 }).join('')
 const pag=$('epgSearchPagination')
pag.innerHTML=`<span style="font-size:11px;color:var(--text-secondary);margin-right:8px">共${total}条</span>
  <button onclick="epgSearchPage=1;renderEpgSearch()" ${epgSearchPage<=1?'disabled':''}>«</button>
  <button onclick="epgSearchPage=Math.max(1,epgSearchPage-1);renderEpgSearch()" ${epgSearchPage<=1?'disabled':''}>‹</button>
  <span style="padding:0 8px;font-size:12px">${epgSearchPage}/${epgSearchTotalPages()}</span>
  <button onclick="epgSearchPage=Math.min(epgSearchTotalPages(),epgSearchPage+1);renderEpgSearch()" ${epgSearchPage>=epgSearchTotalPages()?'disabled':''}>›</button>
  <button onclick="epgSearchPage=epgSearchTotalPages();renderEpgSearch()" ${epgSearchPage>=epgSearchTotalPages()?'disabled':''}>»</button>`
}

async function loadLogs(){
 // 加载历史日志文件
 const r=await fetch('/api/logs');const d=await r.json()
 const logs=d.logs||[]
 const container=$('dashLogFileList')
 const dashContainer=$('dashLogFileList')
 container.innerHTML=logs.map(l=>`
  <button class="btn btn-sm" onclick="viewLogFile('${l.date}')" style="margin:2px">
   ${l.date} (${(l.size/1024).toFixed(1)}KB)
  </button>
  <button class="btn btn-sm" onclick="window.open('/api/logs/${l.date}/download')" style="margin:2px;font-size:11px">⬇️</button>
 `).join('')
 if(dashContainer)dashContainer.innerHTML=container.innerHTML
 // 加载全局日志
 refreshGlobalLogs()
 // 自动刷新（每5秒）
 if(logRefreshTimer)clearInterval(logRefreshTimer)
 logRefreshTimer=setInterval(refreshGlobalLogs,5000)
}

async function refreshGlobalLogs(){
 const reqSeq=++_logReqSeq
 const limit = logCurrentLimit === 'all' ? 999999 : logCurrentLimit
 const r=await fetch('/api/logs/global?category='+encodeURIComponent(logCurrentCategory)+'&limit='+limit)
 const d=await r.json()
 if(reqSeq!==_logReqSeq) return
 const entries=d.entries||[]
 const cats=d.categories||[]
 // 后端已返回时间正序(最旧在前, 同秒保持原始顺序不乱); 前端不再整体 reverse,
 // 否则会把同一秒内的多条(如 [第2步]开始提取 与 [1/24]~[24/24])顺序反转导致错乱。
 const txt=entries.map(e=>e.line||('['+e.timestamp+'] '+e.message)).join('\n')||'= 暂无日志 ='
 const dash=$('dashLogContent');if(dash){dash.textContent=txt;
  // 首次加载(打开页面/切分类/切数量): 强制滚到最新(底部); 之后刷新时仅当在底部附近才跟随
  if(!window._logScrolledOnce){ dash.scrollTop=dash.scrollHeight; window._logScrolledOnce=true; }
  else{
    const nearBottom=(dash.scrollHeight-dash.scrollTop-dash.clientHeight)<=40;
    if(nearBottom) dash.scrollTop=dash.scrollHeight;
  }}
 const dashInfo=$('dashLogCountInfo');if(dashInfo)dashInfo.textContent='共 '+entries.length+' 条'
}

function changeLogLimit(sel){
 logCurrentLimit = sel.value
 window._logScrolledOnce=false   // 切换数量后重新滚到底部
 refreshGlobalLogs()
}

function switchLogCategory(cat){
 logCurrentCategory=cat
 // 更新按钮高亮
 document.querySelectorAll('[data-dashlogcat]').forEach(b=>{
  b.classList.toggle('btn-primary',b.dataset.dashlogcat===cat)
 })
 document.querySelectorAll('[data-dashlogcat]').forEach(b=>{
  b.classList.toggle('btn-primary',b.dataset.dashlogcat===cat)
 })
 window._logScrolledOnce=false   // 切分类后重新滚到底部(最新日志)
 refreshGlobalLogs()
}

async function viewLogFile(date){
 const r=await fetch('/api/logs/'+date);const d=await r.json()
 const entries=d.entries||[]
 const txt=entries.join('\n')||'= 无日志记录 ='
 const dash=$('dashLogContent');if(dash){dash.textContent=txt;dash.scrollTop=dash.scrollHeight}
}

// 清空所有项目1日志(内存 + 磁盘日志文件)
async function clearAllLogs(){
  showConfirm('确定要清空所有项目1日志吗？此操作不可恢复。', async ()=>{
   try{
    const r=await fetch('/api/logs/clear',{method:'POST'})
    const d=await r.json()
    if(d&&d.success!==false){
     // 清空展示区 + 文件列表, 再刷新
     const dash=$('dashLogContent');if(dash)dash.textContent='= 暂无日志 ='
     const c=$('dashLogCountInfo');if(c)c.textContent='共 0 条'
     if(loadLogs)loadLogs()
     showToast&&showToast('已清空 '+d.cleared+' 个日志文件','success')
    }else{
     showToast&&showToast('清空失败','error')
    }
   }catch(e){
    showToast&&showToast('清空失败: '+e.message,'error')
   }
  })
}

// ==================== 模态框 ====================

// ==================== 认证 ====================
// 默认所有 fetch 带 Cookie
if(!window.fetch){};const _origFetch=window.fetch;window.fetch=function(u,o){o=o||{};o.credentials=o.credentials||'include';return _origFetch.call(this,u,o)}

async function checkAuth(){
 try{
  const r=await fetch('/api/auth/check',{credentials:'include'});const d=await r.json()
  if(d.logged_in){window.LOGGED_IN=true;$('loginOverlay').classList.add('hidden');return true}
 }catch(e){}
 window.LOGGED_IN=false;$('loginOverlay').classList.remove('hidden');return false
}
// 密码显隐: 简易线性小眼睛
var _PW_EYE_OPEN='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6.5 9.5-6.5S21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/></svg>';
var _PW_EYE_OFF='<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18"/><path d="M10.6 6.1A9.7 9.7 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-2.7 3.4M6.2 7.4A17.4 17.4 0 0 0 2.5 12S6 18.5 12 18.5c1.4 0 2.7-.3 3.9-.9"/><path d="M14.1 14.1a2.8 2.8 0 0 1-4.2-4.2"/></svg>';
function toggleLoginPass(){
 var inp=$('loginPass'); if(!inp) return;
 var show=inp.type==='password';
 inp.type=show?'text':'password';
 var eye=$('loginEye'); if(eye) eye.innerHTML=show?_PW_EYE_OFF:_PW_EYE_OPEN;
 var btn=eye&&eye.parentNode; if(btn){ btn.title=show?'隐藏密码':'显示密码'; btn.setAttribute('aria-label',btn.title); }
}
async function doLogin(){
 const u=$('loginUser').value.trim(),p=$('loginPass').value
 if(!u||!p){$('loginError').textContent='请输入用户名和密码';$('loginError').style.display='block';return}
 $('loginError').style.display='none';$('loginLoading').style.display='block'
 try{
  const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:u,password:p})})
  const d=await r.json()
  if(d.success){window.LOGGED_IN=true;$('loginOverlay').classList.add('hidden');$('loginLoading').style.display='none';init()}
  else{$('loginError').textContent='用户名或密码错误';$('loginError').style.display='block';$('loginLoading').style.display='none'}
 }catch(e){$('loginError').textContent='连接失败';$('loginError').style.display='block';$('loginLoading').style.display='none'}
}
async function doLogout(){
 window.LOGGED_IN=false
 const r=await fetch('/api/auth/logout',{method:'POST',credentials:'include'})
 if(r.ok){location.reload()}
}

var _modalDragReset = null
function closeModal(){
 $('modal').classList.remove('active')
 if(_modalDragReset) _modalDragReset()
}

// ==================== 模态框拖动 ====================
(function initModalDrag(){
 function setup(){
  const modal=document.getElementById('modal')
  const box=modal && modal.querySelector('.modal-content')
  const title=document.getElementById('modalTitle')
  if(!modal||!box||!title)return
  let dx=0,dy=0,startX=0,startY=0,baseX=0,baseY=0
  let baseLeft=0,baseTop=0,boxW=0,boxH=0,dragging=false

  function apply(){ box.style.transform='translate('+dx+'px,'+dy+'px)' }
  function applyClamped(nx,ny){
   const vw=window.innerWidth||document.documentElement.clientWidth
   const vh=window.innerHeight||document.documentElement.clientHeight
   let left=baseLeft+nx
   let top=baseTop+ny
   const minL=60-boxW
   const maxL=vw-60
   if(left<minL)left=minL
   if(left>maxL)left=maxL
   const maxT=Math.max(0,vh-48)
   if(top<0)top=0
   if(top>maxT)top=maxT
   dx=left-baseLeft
   dy=top-baseTop
   apply()
  }
  function onDown(e){
   if(e.button!==undefined && e.button!==0)return
   dragging=true
   startX=e.clientX
   startY=e.clientY
   baseX=dx
   baseY=dy
   const r=box.getBoundingClientRect()
   baseLeft=r.left-dx
   baseTop=r.top-dy
   boxW=r.width
   boxH=r.height
   title.style.cursor='grabbing'
   if(title.setPointerCapture && e.pointerId!==undefined){
    try{title.setPointerCapture(e.pointerId)}catch(_){}
   }
   e.preventDefault()
  }
  function onMove(e){
   if(!dragging)return
   applyClamped(baseX+(e.clientX-startX),baseY+(e.clientY-startY))
  }
  function onUp(){
   if(!dragging)return
   dragging=false
   title.style.cursor='move'
  }
  title.addEventListener('pointerdown',onDown)
  title.addEventListener('lostpointercapture',onUp)
  document.addEventListener('pointermove',onMove)
  document.addEventListener('pointerup',onUp)
  document.addEventListener('pointercancel',onUp)
  _modalDragReset=function(){
   dragging=false
   dx=0
   dy=0
   box.style.transform=''
   title.style.cursor='move'
  }
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',setup)
 else setup()
})()

// 通用确认弹窗（替代原生 confirm，符合规范：不用 prompt/alert/confirm）
function showConfirm(message, onOk, onCancel){
 $('modalTitle').textContent='操作确认'
 $('modalBody').innerHTML='<p style="font-size:14px;line-height:1.6;color:#333;margin:4px 0">'+message+'</p>'
 $('modalActions').innerHTML='<button class="btn btn-primary" id="__confirmOk">确定</button><button class="btn" onclick="closeModal()">取消</button>'
 $('modal').classList.add('active')
 $('__confirmOk').onclick=function(){closeModal();if(onOk)onOk()}
}

// 通用输入弹窗（替代原生 prompt）
function showPrompt(title, placeholder, onSubmit, defaultValue){
 $('modalTitle').textContent=title||'输入'
 $('modalBody').innerHTML='<input id="__promptVal" type="text" style="width:100%;box-sizing:border-box'+(window.__tbStyle||'' )+'" placeholder="'+(placeholder||'')+'" value="'+(defaultValue!==undefined?String(defaultValue).replace(/"/g,'&quot;'):'')+'"><div id="__promptMsg" style="font-size:12px;color:#ff4d4f;min-height:16px;margin-top:6px"></div>'
 $('modalActions').innerHTML='<button class="btn btn-primary" id="__promptOk">确定</button><button class="btn" onclick="closeModal()">取消</button>'
 $('modal').classList.add('active')
 const okBtn=$('__promptOk')
 const input=$('__promptVal')
 okBtn.onclick=function(){
   const val=input.value.trim()
   let res
   try{res=onSubmit(val)}catch(e){res={error:e.message}}
   if(res && res.error){ $('__promptMsg').textContent=res.error; return }
   closeModal()
 }
 input.onkeydown=function(e){ if(e.key==='Enter'){okBtn.click()} }
 setTimeout(function(){input.focus()},60)
}

// ==================== 端口转发（port mapping） ====================
let portMaps = [];

async function loadPortMaps() {
  const r = await fetch('/api/port-maps');
  const d = await r.json();
  portMaps = d.maps || [];
  renderPortMaps();
}

function renderPortMaps() {
  const tbody = $('portMapBody');
  if (!portMaps.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">暂无端口转发规则</td></tr>';
    return;
  }
  tbody.innerHTML = portMaps.map((m, idx) => {
    const enabled = m.enabled !== false;
    const running = m.running;
    // 勾选协议栈标识: 新格式 listen_v4/listen_v6, 旧格式 listen_ip
    let v4 = m.listen_v4 === true;
    let v6 = m.listen_v6 === true;
    if (m.listen_v4 === undefined && m.listen_v6 === undefined) {
      const lip = m.listen_ip || '';
      if (lip.indexOf(':') >= 0 && lip.indexOf('.') < 0) { v6 = true; }
      else if (lip && lip !== '0.0.0.0' && lip.indexOf('.') >= 0) { v4 = true; }
      else { v4 = true; v6 = true; }
    }
    const stackBadge = (v4?'<span class="badge badge-info" style="margin-right:4px">IPv4</span>':'') + (v6?'<span class="badge badge-purple">IPv6</span>':'');
    return `<tr>
      <td style="text-align:center">${m.local_port} ${stackBadge}</td>
      <td>${escapeHtml(m.target)}</td>
      <td>${escapeHtml(m.remark || '')}</td>
      <td style="text-align:center"><span class="badge ${running?'badge-success':'badge-danger'}">${running?'运行中':'已停止'}</span></td>
      <td style="text-align:center">
        <button class="btn btn-sm" onclick="editPortMap(${idx})">✏️ 编辑</button>
        ${running
          ? '<button class="btn btn-sm" onclick="stopPortMap(' + idx + ')">停止</button>'
          : '<button class="btn btn-sm" onclick="startPortMap(' + idx + ')">启动</button>'
        }
        <button class="btn btn-sm btn-danger" onclick="deletePortMap(${idx})">删除</button>
      </td>
    </tr>`;
  }).join('');
}

// 校验是否为合法的主机地址（域名 / IPv4 / IPv6）
function isValidHost(s){
 if(!s) return false;
 s=s.trim();
 // 去掉可能的 IPv6 方括号
 if(s.startsWith('[')&&s.endsWith(']')) s=s.slice(1,-1);
 if(s.indexOf(' ')>=0) return false;
 // IPv4
 if(/^(\d{1,3}\.){3}\d{1,3}$/.test(s)){
   return s.split('.').every(n=>{const v=+n;return v>=0&&v<=255});
 }
 // IPv6（含冒号）
 if(s.indexOf(':')>=0){
   // 用 Node/浏览器 self-IP 校验太复杂，这里做基本格式检查：至少含2个冒号或为 ::
   return /^::[0-9a-fA-F:.]*$|^[0-9a-fA-F:]+$/.test(s) && /:/.test(s);
 }
 // 域名
 return /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$/.test(s);
}

// 校验端口 1-65535
function isValidPort(s){
 if(!s || !/^\d+$/.test(s)) return false;
 const v=+s;
 return v>=1 && v<=65535;
}

function showAddPortMap(){
 $('modalTitle').textContent='➕ 添加端口转发'
 $('modalBody').innerHTML=`
  <div style="display:flex;gap:10px">
   <div class="form-group" style="flex:1">
    <label>监听协议</label>
    <div style="display:flex;gap:16px;padding:8px 0">
     <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
      <input type="checkbox" id="portMapV4" style="width:16px;height:16px"> IPv4
     </label>
     <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
      <input type="checkbox" id="portMapV6" style="width:16px;height:16px"> IPv6
     </label>
    </div>
   </div>
   <div class="form-group" style="width:110px;flex:none"><label>监听端口</label><input id="portMapLocalPort" class="config-input" placeholder="65535">
   </div>
  </div>
  <div style="display:flex;gap:10px">
   <div class="form-group" style="flex:1"><label>目标地址</label><input id="portMapTargetHost" class="config-input" placeholder="例如 192.168.1.10">
   </div>
   <div class="form-group" style="width:110px;flex:none"><label>目标端口</label><input id="portMapTargetPort" class="config-input" placeholder="80">
   </div>
  </div>
  <div class="form-group"><label>备注</label><input id="portMapRemark" class="config-input" placeholder="可选，填写用途说明">
  </div>`
 $('modalActions').innerHTML=`
  <button class="btn btn-primary" onclick="confirmAddPortMap()">✅ 添加</button>
  <button class="btn" onclick="closeModal()">取消</button>`
 $('modal').classList.add('active')
}

async function confirmAddPortMap(){
 const listenV4 = $('portMapV4').checked;
 const listenV6 = $('portMapV6').checked;
 const rawPort = $('portMapLocalPort').value.trim();
 const targetHost = $('portMapTargetHost').value.trim();
 const targetPort = $('portMapTargetPort').value.trim();
 const remark = $('portMapRemark').value.trim();

 // —— 校验 ——
 if (!listenV4 && !listenV6) { showToast('请至少勾选 IPv4 或 IPv6 监听协议', 'error'); return; }
 if (!rawPort) { showToast('请填写监听端口', 'error'); return; }
 if (!targetHost) { showToast('请填写目标地址', 'error'); return; }
 if (!targetPort) { showToast('请填写目标端口', 'error'); return; }

 // 目标地址：必须为合法域名 或 IPv4/IPv6
 if (!isValidHost(targetHost)) {
   showToast('目标地址格式不正确（应为域名或IP地址）', 'error'); return;
 }
 // 端口校验
 if (!isValidPort(rawPort)) { showToast('监听端口必须为 1-65535 的数字', 'error'); return; }
 if (!isValidPort(targetPort)) { showToast('目标端口必须为 1-65535 的数字', 'error'); return; }

 const target = targetHost + ':' + targetPort;

 try {
  const r = await fetch('/api/port-maps', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({listen_v4: listenV4, listen_v6: listenV6, local_port: rawPort, target: target, remark: remark})
  });
  const d = await r.json();
  if (d.success) {
    showToast('添加成功', 'success');
    closeModal();
    loadPortMaps();
  } else {
    showToast(d.detail || '添加失败', 'error');
  }
 } catch(e) {
  showToast('添加失败: ' + e.message, 'error');
 }
}

async function startPortMap(index) {
  try {
    const r = await fetch(`/api/port-maps/${index}/start`, {method: 'POST'});
    const d = await r.json();
    if (d.success) {
      showToast('已启动', 'success');
      loadPortMaps();
    } else {
      showToast('启动失败', 'error');
    }
  } catch(e) {
    showToast('启动失败: ' + e.message, 'error');
  }
}

async function stopPortMap(index) {
  try {
    const r = await fetch(`/api/port-maps/${index}/stop`, {method: 'POST'});
    const d = await r.json();
    if (d.success) {
      showToast('已停止', 'success');
      loadPortMaps();
    } else {
      showToast('停止失败', 'error');
    }
  } catch(e) {
    showToast('停止失败: ' + e.message, 'error');
  }
}

async function deletePortMap(index) {
  showConfirm('确定删除该转发规则？', async () => {
    try {
      await fetch(`/api/port-maps/${index}`, {method: 'DELETE'});
      showToast('已删除', 'success');
      loadPortMaps();
    } catch(e) {
      showToast('删除失败: ' + e.message, 'error');
    }
  });
}

function editPortMap(index) {
  const m = portMaps[index];
  if (!m) return;
  // 拆分 target 为 主机:端口
  const parts = (m.target || '').split(':');
  let host = parts[0] || '';
  let port = parts.slice(1).join(':');   // 兼容 IPv6
  // IPv6 地址可能被 [] 包裹
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  // 勾选协议栈回显: 新格式 listen_v4/listen_v6, 旧格式 listen_ip
  let v4 = m.listen_v4 === true;
  let v6 = m.listen_v6 === true;
  if (m.listen_v4 === undefined && m.listen_v6 === undefined) {
    const lip = m.listen_ip || '';
    if (lip.indexOf(':') >= 0 && lip.indexOf('.') < 0) { v4 = false; v6 = true; }
    else if (lip && lip !== '0.0.0.0' && lip.indexOf('.') >= 0) { v4 = true; v6 = false; }
    else { v4 = false; v6 = false; }  // 默认全不勾
  }
  $('modalTitle').textContent = '✏️ 编辑端口转发';
  $('modalBody').innerHTML = `
   <div style="display:flex;gap:10px">
    <div class="form-group" style="flex:1">
     <label>监听协议</label>
     <div style="display:flex;gap:16px;padding:8px 0">
      <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
       <input type="checkbox" id="portMapEditV4" style="width:16px;height:16px" ${v4?'checked':''}> IPv4
      </label>
      <label style="display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer">
       <input type="checkbox" id="portMapEditV6" style="width:16px;height:16px" ${v6?'checked':''}> IPv6
      </label>
     </div>
    </div>
    <div class="form-group" style="width:110px;flex:none"><label>监听端口</label><input id="portMapEditLocalPort" class="config-input" type="number" value="${escapeHtml(m.local_port || '')}"></div>
   </div>
   <div style="display:flex;gap:10px">
    <div class="form-group" style="flex:1"><label>目标地址</label><input id="portMapEditTargetHost" class="config-input" value="${escapeHtml(host)}"></div>
    <div class="form-group" style="width:110px;flex:none"><label>目标端口</label><input id="portMapEditTargetPort" class="config-input" type="number" value="${escapeHtml(port)}"></div>
   </div>
   <div class="form-group"><label>备注</label><input id="portMapEditRemark" class="config-input" value="${escapeHtml(m.remark || '')}"></div>
  `;
  $('modalActions').innerHTML = `
   <button class="btn btn-primary" onclick="confirmEditPortMap(${index})">保存</button>
   <button class="btn" onclick="closeModal()">取消</button>
  `;
  $('modal').classList.add('active');
}

async function confirmEditPortMap(index) {
  const listenV4 = $('portMapEditV4').checked;
  const listenV6 = $('portMapEditV6').checked;
  const rawPort = $('portMapEditLocalPort').value.trim();
  const targetHost = $('portMapEditTargetHost').value.trim();
  const targetPort = $('portMapEditTargetPort').value.trim();
  const remark = $('portMapEditRemark').value.trim();

  // —— 校验（对齐新增时的校验） ——
  if (!listenV4 && !listenV6) { showToast('请至少勾选 IPv4 或 IPv6 监听协议', 'error'); return; }
  if (!rawPort) { showToast('请填写监听端口', 'error'); return; }
  if (!targetHost) { showToast('请填写目标地址', 'error'); return; }
  if (!targetPort) { showToast('请填写目标端口', 'error'); return; }
  if (!isValidHost(targetHost)) { showToast('目标地址格式不正确（应为域名或IP地址）', 'error'); return; }
  if (!isValidPort(rawPort)) { showToast('监听端口必须为 1-65535 的数字', 'error'); return; }
  if (!isValidPort(targetPort)) { showToast('目标端口必须为 1-65535 的数字', 'error'); return; }

  const target = targetHost + ':' + targetPort;

  try {
    const r = await fetch(`/api/port-maps/${index}`, {
      method: 'PUT',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({listen_v4: listenV4, listen_v6: listenV6, local_port: rawPort, target: target, remark: remark})
    });
    const d = await r.json();
    if (d.success) {
      showToast('已保存', 'success');
      closeModal();
      loadPortMaps();
    } else {
      showToast(d.detail || '保存失败', 'error');
    }
  } catch(e) {
    showToast('保存失败: ' + e.message, 'error');
  }
}

document.addEventListener('click', function(e) {
  if (e.target.matches('.tab[data-tab="portforward"]')) {
    setTimeout(loadPortMaps, 100);
  }
});

// ==================== 初始化 ====================
async function init(){
 const authed=await checkAuth();if(!authed)return
 await loadPublicPrefix()
 await refreshStatus()
 await loadChannels()
 await loadEpgSources()
 await loadEpgExtracts()
 try{await loadPortMaps()}catch(e){}

 loadXmlLink()
 renderM3uFiles()
 // 恢复M3U编辑状态
 const m3uFile=localStorage.getItem('m3u_editing')
 if(m3uFile) setTimeout(()=>editM3uFile(m3uFile),500)
 loadLogs()
 pollGlobalProgress()
 // 加载列宽
 loadColumnWidths()
 // 恢复到上次的标签页
 const savedTab=localStorage.getItem('iptv_active_tab')
 if(savedTab&&savedTab!=='dashboard'){
  const tab=document.querySelector('.tab[data-tab="'+savedTab+'"]')
  if(tab){
   document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'))
   tab.classList.add('active')
   document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'))
   const panel=document.getElementById('panel-'+savedTab)
   if(panel) panel.classList.add('active')
   if(savedTab==='channels'){renderChannels();setTimeout(reapplyColWidths,50)}
   if(savedTab==='epg'){renderEpgSources();renderEpgExtracts();setTimeout(reapplyColWidths,100)}
   if(savedTab==='m3u'){renderM3uFiles();setTimeout(reapplyColWidths,50)}
   if(savedTab==='epgchannels'){loadEpgChannels();setTimeout(reapplyColWidths,50)}
   if(savedTab==='icons'){refreshIcons()}
   if(savedTab==='portforward'){try{loadPortMaps()}catch(e){}}
   if(savedTab==='proxy'){}
   if(savedTab==='udpxy'){setTimeout(loadUdpxyLiveStatus,200)}
   if(savedTab==='igmpproxy'){setTimeout(loadIgmpproxyConfig,200)}
  }
 }
 // 监控Cron状态
 const cronR=await fetch('/api/settings');const cronD=await cronR.json()
 $('cronTime').value=cronD.cron_time||'07:30'
 $('cronEnabled').checked=cronD.cron_enabled!==false
}
init()


// ==================== UDPXY ====================
let udpxyConfig = {};

function updateUdpxySwitch() {
  const btn = document.getElementById('udpxy-enabled');
  if (udpxyConfig.enabled) {
    btn.classList.add('on');
    btn.classList.remove('off');
    btn.textContent = '已启用';
  } else {
    btn.classList.remove('on');
    btn.classList.add('off');
    btn.textContent = '已禁用';
  }
  
  const verboseBtn = document.getElementById('udpxy-verbose');
  if (udpxyConfig.verbose) {
    verboseBtn.classList.add('on');
    verboseBtn.textContent = '已开启';
  } else {
    verboseBtn.classList.remove('on');
    verboseBtn.classList.add('off');
    verboseBtn.textContent = '已关闭';
  }
}

function toggleUdpxyEnabled() {
  udpxyConfig.enabled = !udpxyConfig.enabled;
  updateUdpxySwitch();
  saveUdpxyConfig();  // 实时保存, 切标签/刷新不丢
}

function toggleUdpxyVerbose() {
  udpxyConfig.verbose = !udpxyConfig.verbose;
  updateUdpxySwitch();
}

function udpxyConfigChanged() {
  udpxyConfig.port = parseInt(document.getElementById('udpxy-port').value || '4022');
  udpxyConfig.source_ifc = document.getElementById('udpxy-source-ifc').value;
  udpxyConfig.bind_ifc = document.getElementById('udpxy-bind-ifc').value;
  udpxyConfig.max_clients = parseInt(document.getElementById('udpxy-max-clients').value || '3');
  udpxyConfig.buffer_size = 2048; // 固定，前端不可改
  udpxyConfig.subscription_renew = parseInt(document.getElementById('udpxy-subscription-renew').value || '0');
}

async function loadUdpxyConfig() {
  try {
    const res = await fetch('/api/udpxy/config');
    const data = await res.json();
    if (data.success) {
      udpxyConfig = data.data;
      const select = document.getElementById('udpxy-source-ifc');
      select.innerHTML = '';
      data.interfaces.forEach(function(iface) {
        const opt = document.createElement('option');
        opt.value = iface;
        opt.textContent = iface;
        if (iface === udpxyConfig.source_ifc) opt.selected = true;
        select.appendChild(opt);
      });
      // 客户端接口下拉(监听/绑定接口, 所有接口, 对应 -a 参数)
      const bindSelect = document.getElementById('udpxy-bind-ifc');
      bindSelect.innerHTML = '';
      data.interfaces.forEach(function(iface) {
        const opt = document.createElement('option');
        opt.value = iface;
        opt.textContent = iface;
        if (iface === udpxyConfig.bind_ifc) opt.selected = true;
        bindSelect.appendChild(opt);
      });
      document.getElementById('udpxy-port').value = udpxyConfig.port || 4022;
      document.getElementById('udpxy-max-clients').value = udpxyConfig.max_clients || 3;
      document.getElementById('udpxy-buffer-size').value = udpxyConfig.buffer_size || 2048;
      document.getElementById('udpxy-subscription-renew').value = udpxyConfig.subscription_renew || 0;
      updateUdpxySwitch();
      
      const statusRes = await fetch('/api/udpxy/status');
      const statusData = await statusRes.json();
      if (statusData.success) {
        var html = '<strong>服务状态：</strong> ';
        html += statusData.running ? '<span style="color:#52c41a">正在运行</span>' : '<span style="color:#ff4d4f">未运行</span>';
        if (statusData.running) {
          html += ' PID: ' + statusData.pid;
        }
        document.getElementById('udpxyStatus').innerHTML = html;
      }
      // 加载 udpxy 自带 /status/ 页面数据到下方新容器
      await loadUdpxyLiveStatus();
    }
  } catch(e) {
    showToast('加载失败: ' + e.message, 'error');
  }
}

let udpxyLiveTimer = null;  // udpxy 实时状态自动刷新定时器(1秒)

async function loadUdpxyLiveStatus() {
  const box = document.getElementById('udpxyLiveStatusBody');
  if (!box) return;
  // 确保只有一个每秒刷新定时器(防tab反复进出叠加)
  if (udpxyLiveTimer) { clearInterval(udpxyLiveTimer); udpxyLiveTimer = null; }
  // 立即渲染一次
  await doFetchUdpxyLiveStatus();
  // 每秒自动拉取(刷新); interval 常驻, 后台期间不写入(界面不可见)
  udpxyLiveTimer = setInterval(async function() {
    await doFetchUdpxyLiveStatus();
  }, 1000);
}

function formatThroughputMB(raw) {
  // 显示层换算: 把 udpxy 原文吞吐量统一显示为 MB/s(大写), 仅显示层, 后台数据不动
  if (raw === undefined || raw === null || raw === '') return '—';
  var s = String(raw).trim();
  var num = parseFloat(s);
  if (isNaN(num)) return s; // 无法解析(如--), 原样显示
  var mb = 0;
  var low = s.toLowerCase();
  if (low.indexOf('mb/s') !== -1) {
    mb = num;                     // 已是 MB/s
  } else if (low.indexOf('kb/s') !== -1 || low.indexOf('kbit') !== -1) {
    mb = num / 1024;              // KB/s → MB/s
  } else if (low.indexOf('b/s') !== -1 || low.indexOf('bit') !== -1 || low.indexOf('bps') !== -1) {
    mb = num / (1024 * 1024 * 8); // bit/s → MB/s(8bit=1B)
  } else if (low.indexOf('b') !== -1 || low.indexOf('bytes') !== -1) {
    mb = num / (1024 * 1024);     // B/s → MB/s
  } else {
    mb = num / (1024 * 1024);     // 无单位数字按字节/秒保守换算
  }
  return mb.toFixed(2) + ' MB/s';
}

async function doFetchUdpxyLiveStatus() {
  const box = document.getElementById('udpxyLiveStatusBody');
  if (!box) return;
  // 面板不可见时跳过写入(不浪费), 但 interval 保持运行
  const panel = document.getElementById('panel-udpxy');
  const isActive = panel && panel.classList.contains('active');
  if (!isActive) return;
  try {
    const res = await fetch('/api/udpxy/status_page');
    const d = await res.json();
    if (!d.success) {
      box.innerHTML = '<strong>udpxy 实时状态：</strong> <span style="color:#ff4d4f">获取失败: ' + (d.error || '未知错误') + '</span>';
      return;
    }
    var html = '<div style="font-size:13px">';
    // 进程表
    if (d.proc && d.proc.pid) {
      html += '<table style="width:100%;border-collapse:collapse;margin:0 0 10px 0;font-size:12px">';
      html += '<tr><th style="padding:5px 8px;text-align:left">服务进程 ID</th><th style="padding:5px 8px;text-align:left">监听地址</th><th style="padding:5px 8px;text-align:left">组播地址</th><th style="padding:5px 8px;text-align:left">活动客户端</th></tr>';
      html += '<tr><td style="padding:5px 8px">' + d.proc.pid + '</td><td style="padding:5px 8px">' + d.proc.accepting + '</td><td style="padding:5px 8px">' + d.proc.mcast + '</td><td style="padding:5px 8px">' + d.proc.active_clients + '</td></tr>';
      html += '</table>';
    } else {
      html += '<div style="margin:0 0 10px 0;color:#888">（服务未运行或无法获取状态）</div>';
    }
    // Active clients 明细表(固定显示: 不管有无活跃客户端都渲染表格, 无数据时占位行)
    var html2 = '';
    html2 += '<strong>活跃客户端：</strong>';
    html2 += '<table style="width:100%;border-collapse:collapse;margin:8px 0;font-size:12px">';
    html2 += '<tr><th style="padding:5px 8px;text-align:left">进程 ID</th><th style="padding:5px 8px;text-align:left">来源地址</th><th style="padding:5px 8px;text-align:left">目标组播地址</th><th style="padding:5px 8px;text-align:left">吞吐量</th></tr>';
    if (d.clients && d.clients.length) {
      for (var i = 0; i < d.clients.length; i++) {
        var cl = d.clients[i];
        html2 += '<tr><td style="padding:5px 8px">' + cl.pid + '</td><td style="padding:5px 8px">' + cl.source + '</td><td style="padding:5px 8px;font-family:monospace">' + cl.dest + '</td><td style="padding:5px 8px">' + formatThroughputMB(cl.throughput) + '</td></tr>';
      }
    } else {
      html2 += '<tr><td colspan="4" style="padding:8px;color:#888;text-align:center">（当前无活跃客户端）</td></tr>';
    }
    html2 += '</table>';
    html += html2;
    html += '</div>';
    box.innerHTML = html;
  } catch(e) {
    if (document.getElementById('panel-udpxy') && document.getElementById('panel-udpxy').classList.contains('active')) {
      box.innerHTML = '<strong>udpxy 实时状态：</strong> <span style="color:#ff4d4f">加载失败: ' + e.message + '</span>';
    }
  }
}

async function restartUdpxy() {
  /**** 重启 udpxy 服务本身(保存配置并重启) ****/
  if (!udpxyConfig) return;
  const btn = document.querySelector('#udpxyLiveStatus button:first-of-type');
  try {
    if (btn) { btn.textContent = '⏳ 重启中...'; btn.disabled = true; }
    const res = await fetch('/api/udpxy/config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(udpxyConfig)
    });
    const data = await res.json();
    if (data.success) {
      showToast((data.message || '已重启') + (data.restarted ? '' : '（配置未变，未重启）'), 'success');
    } else {
      showToast('重启失败: ' + (data.detail || '未知错误'), 'error');
    }
  } catch(e) {
    showToast('重启失败: ' + e.message, 'error');
  } finally {
    if (btn) { btn.textContent = '🔄 重启'; btn.disabled = false; }
    // 重启后刷新配置 + 实时状态
    loadUdpxyConfig();
  }
}

async function saveUdpxyConfig() {
  try {
    udpxyConfigChanged();
    const res = await fetch('/api/udpxy/config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(udpxyConfig)
    });
    const data = await res.json();
    if (data.success) {
      if (data.restarted === false && data.reason) {
        showToast(data.reason, 'error');
      } else {
        showToast(data.message, 'success');
      }
      loadUdpxyConfig();
    } else {
      showToast('保存失败', 'error');
    }
  } catch(e) {
    showToast('保存失败: ' + e.message, 'error');
  }
}

document.addEventListener('click', function(e) {
  if (e.target.matches('.tab[data-tab="udpxy"]')) {
    setTimeout(loadUdpxyConfig, 100);
    // 确保实时状态容器刷新并启动每秒自动刷新
    setTimeout(loadUdpxyLiveStatus, 200);
  }
  if (e.target.matches('.tab[data-tab="igmpproxy"]')) {
    setTimeout(loadIgmpproxyConfig, 100);
  }
});

// ==================== IGMP 代理 ====================
let igmpproxyConfig = {};
let igmpproxyLiveTimer = null;

function updateIgmpproxySwitch() {
  const btn = document.getElementById('igmpproxy-enabled');
  if (!btn) return;
  if (igmpproxyConfig.enabled) {
    btn.classList.add('on');
    btn.classList.remove('off');
    btn.textContent = '已启用';
  } else {
    btn.classList.remove('on');
    btn.classList.add('off');
    btn.textContent = '已禁用';
  }
}

function toggleIgmpproxyEnabled() {
  igmpproxyConfig.enabled = !igmpproxyConfig.enabled;
  updateIgmpproxySwitch();
  saveIgmpproxyConfig();
}

function igmpproxyConfigChanged() {
  const src = document.getElementById('igmpproxy-source-ifc');
  const bind = document.getElementById('igmpproxy-bind-ifc');
  const alt = document.getElementById('igmpproxy-altnet');
  if (src) igmpproxyConfig.source_ifc = src.value;
  if (bind) igmpproxyConfig.bind_ifc = bind.value;
  igmpproxyConfig.altnet = (alt && alt.value.trim()) ? alt.value.trim() : '0.0.0.0/0';
}

function _fillIgmpproxyIfaceSelect(sel, list, current) {
  if (!sel) return;
  sel.innerHTML = '';
  (list || []).forEach(function(item) {
    const opt = document.createElement('option');
    if (typeof item === 'string') {
      opt.value = item;
      opt.textContent = item;
    } else {
      opt.value = item.device;
      opt.textContent = item.label || item.device;
    }
    if (opt.value === current) opt.selected = true;
    sel.appendChild(opt);
  });
}

async function loadIgmpproxyConfig() {
  try {
    const res = await fetch('/api/igmpproxy/config');
    const data = await res.json();
    if (data.success) {
      igmpproxyConfig = data.data || {};
      _fillIgmpproxyIfaceSelect(document.getElementById('igmpproxy-source-ifc'), data.interfaces, igmpproxyConfig.source_ifc);
      _fillIgmpproxyIfaceSelect(document.getElementById('igmpproxy-bind-ifc'), data.interfaces, igmpproxyConfig.bind_ifc);
      const altEl = document.getElementById('igmpproxy-altnet');
      if (altEl) altEl.value = igmpproxyConfig.altnet || '0.0.0.0/0';
      updateIgmpproxySwitch();
      const statusRes = await fetch('/api/igmpproxy/status');
      const statusData = await statusRes.json();
      if (statusData.success) {
        let html = '<strong>服务状态：</strong> ';
        html += statusData.running ? '<span style="color:#52c41a">正在运行</span>' : '<span style="color:#ff4d4f">未运行</span>';
        if (statusData.running) html += ' PID: ' + escapeHtml(statusData.pid);
        if (!statusData.installed) html += ' <span style="color:#ff4d4f">（igmpproxy 依赖未安装）</span>';
        document.getElementById('igmpproxyStatus').innerHTML = html;
      }
      await loadIgmpproxyLiveStatus();
    } else {
      showToast('加载失败', 'error');
    }
  } catch(e) {
    showToast('加载失败: ' + e.message, 'error');
  }
}

async function loadIgmpproxyLiveStatus() {
  const box = document.getElementById('igmpproxyLiveStatusBody');
  if (!box) return;
  if (igmpproxyLiveTimer) { clearInterval(igmpproxyLiveTimer); igmpproxyLiveTimer = null; }
  await doFetchIgmpproxyLiveStatus();
  igmpproxyLiveTimer = setInterval(async function() {
    await doFetchIgmpproxyLiveStatus();
  }, 2000);
}

function _fmtIgmpBytes(n) {
  n = Number(n) || 0;
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(2) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

async function doFetchIgmpproxyLiveStatus() {
  const box = document.getElementById('igmpproxyLiveStatusBody');
  if (!box) return;
  const panel = document.getElementById('panel-igmpproxy');
  if (!(panel && panel.classList.contains('active'))) return;
  try {
    const res = await fetch('/api/igmpproxy/status');
    const d = await res.json();
    if (!d.success) {
      box.innerHTML = '<strong>实时状态：</strong> <span style="color:#ff4d4f">获取失败</span>';
      return;
    }
    let html = '<div style="font-size:13px">';
    html += '<table style="width:100%;border-collapse:collapse;margin:0 0 10px 0;font-size:12px">';
    html += '<tr><th style="padding:5px 8px;text-align:left">服务进程 ID</th><th style="padding:5px 8px;text-align:left">上游接口</th><th style="padding:5px 8px;text-align:left">下游接口</th><th style="padding:5px 8px;text-align:left">组播源网段</th></tr>';
    if (d.running) {
      html += '<tr><td style="padding:5px 8px">' + escapeHtml(d.pid || '-') + '</td><td style="padding:5px 8px">' + escapeHtml(d.source_ifc || '-') + (d.upstream_net ? ' (' + escapeHtml(d.upstream_net) + ')' : '') + '</td><td style="padding:5px 8px">' + escapeHtml(d.bind_ifc || '-') + (d.downstream_net ? ' (' + escapeHtml(d.downstream_net) + ')' : '') + '</td><td style="padding:5px 8px">' + escapeHtml(d.altnet || '-') + '</td></tr>';
    } else {
      html += '<tr><td colspan="4" style="padding:8px;color:#888;text-align:center">（服务未运行）</td></tr>';
    }
    html += '</table>';
    html += '<strong>当前组播转发表：</strong>';
    html += '<table style="width:100%;border-collapse:collapse;margin:8px 0;font-size:12px">';
    html += '<tr><th style="padding:5px 8px;text-align:left">组播组</th><th style="padding:5px 8px;text-align:left">源地址</th><th style="padding:5px 8px;text-align:left">包数</th><th style="padding:5px 8px;text-align:left">流量</th></tr>';
    if (d.mfc && d.mfc.length) {
      for (let i = 0; i < d.mfc.length; i++) {
        const m = d.mfc[i];
        html += '<tr><td style="padding:5px 8px;font-family:monospace">' + escapeHtml(m.group) + '</td><td style="padding:5px 8px;font-family:monospace">' + escapeHtml(m.origin) + '</td><td style="padding:5px 8px">' + escapeHtml(m.pkts) + '</td><td style="padding:5px 8px">' + _fmtIgmpBytes(m.bytes) + '</td></tr>';
      }
    } else {
      html += '<tr><td colspan="4" style="padding:8px;color:#888;text-align:center">（当前无组播转发项）</td></tr>';
    }
    html += '</table></div>';
    box.innerHTML = html;
  } catch(e) {
    if (document.getElementById('panel-igmpproxy') && document.getElementById('panel-igmpproxy').classList.contains('active')) {
      box.innerHTML = '<strong>实时状态：</strong> <span style="color:#ff4d4f">加载失败: ' + escapeHtml(e.message) + '</span>';
    }
  }
}

async function restartIgmpproxy() {
  if (!igmpproxyConfig) return;
  const btn = document.querySelector('#igmpproxyLiveStatus button:first-of-type');
  try {
    if (btn) { btn.textContent = '⏳ 重启中...'; btn.disabled = true; }
    igmpproxyConfigChanged();
    const res = await fetch('/api/igmpproxy/config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(igmpproxyConfig)
    });
    const data = await res.json();
    if (data.success) {
      if (data.restarted === false && data.reason) showToast(data.reason, 'error');
      else showToast(data.message || '已重启', 'success');
    } else {
      showToast('重启失败: ' + (data.detail || '未知错误'), 'error');
    }
  } catch(e) {
    showToast('重启失败: ' + e.message, 'error');
  } finally {
    if (btn) { btn.textContent = '重启'; btn.disabled = false; }
    loadIgmpproxyConfig();
  }
}

async function saveIgmpproxyConfig() {
  try {
    igmpproxyConfigChanged();
    const res = await fetch('/api/igmpproxy/config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(igmpproxyConfig)
    });
    const data = await res.json();
    if (data.success) {
      if (data.restarted === false && data.reason) showToast(data.reason, 'error');
      else showToast(data.message || '已保存', 'success');
      loadIgmpproxyConfig();
    } else {
      showToast('保存失败: ' + (data.detail || ''), 'error');
    }
  } catch(e) {
    showToast('保存失败: ' + e.message, 'error');
  }
}

// ==================== 端口分流（策略路由） ====================
let policyConfig = {};
let policyRules = [];
let policyWanInterfaces = [];

function addPolicyRule() {
  policyRules.push({
    enabled: true,
    ip_range: '',
    gateway: '',
    table: 100 + policyRules.length,
    wan_interface: policyWanInterfaces[0] || ''
  });
  renderPolicyRules();
}

function removePolicyRule(index) {
  policyRules.splice(index, 1);
  renderPolicyRules();
}

function toggleRuleEnabled(index) {
  policyRules[index].enabled = !policyRules[index].enabled;
  renderPolicyRules();
  savePolicyConfig();  // 实时保存规则启用状态, 切标签/刷新不丢
}

function updateRuleField(index, field, value) {
  policyRules[index][field] = value;
}

function renderPolicyRules() {
  const tbody = document.getElementById('policyRuleBody');
  tbody.innerHTML = '';
  policyRules.forEach(function(rule, index) {
    const tr = document.createElement('tr');
    
    const td1 = document.createElement('td');
    const div = document.createElement('div');
    div.className = 'switch-btn ' + (rule.enabled ? 'on' : 'off');
    div.textContent = rule.enabled ? '启用' : '禁用';
    div.onclick = function() { toggleRuleEnabled(index); };
    td1.appendChild(div);
    tr.appendChild(td1);
    
    const td2 = document.createElement('td');
    const inputIp = document.createElement('input');
    inputIp.type = 'text';
    inputIp.className = 'config-input';
    inputIp.placeholder = '例如: 10.0.0.0/8';
    inputIp.value = rule.ip_range || '';
    inputIp.oninput = function() { updateRuleField(index, 'ip_range', this.value); };
    td2.appendChild(inputIp);
    tr.appendChild(td2);
    
    const tdWan = document.createElement('td');
    const selWan = document.createElement('select');
    selWan.className = 'config-select';
    policyWanInterfaces.forEach(function(iface) {
      const opt = document.createElement('option');
      opt.value = iface;
      opt.textContent = iface;
      if (iface === (rule.wan_interface || '')) opt.selected = true;
      selWan.appendChild(opt);
    });
    selWan.onchange = function() { updateRuleField(index, 'wan_interface', this.value); };
    tdWan.appendChild(selWan);
    tr.appendChild(tdWan);
    
    const td3 = document.createElement('td');
    const inputGw = document.createElement('input');
    inputGw.type = 'text';
    inputGw.className = 'config-input';
    inputGw.placeholder = '备注';
    inputGw.value = rule.gateway || '';
    inputGw.oninput = function() { updateRuleField(index, 'gateway', this.value); };
    td3.appendChild(inputGw);
    tr.appendChild(td3);
    
    const td4 = document.createElement('td');
    const btn = document.createElement('button');
    btn.className = 'btn btn-danger btn-sm';
    btn.textContent = '删除';
    btn.onclick = function() { removePolicyRule(index); };
    td4.appendChild(btn);
    tr.appendChild(td4);
    
    tbody.appendChild(tr);
  });
}

async function loadPolicyConfig() {
  try {
    const res = await fetch('/api/policyroute/config');
    const data = await res.json();
    if (data.success) {
      policyConfig = data.data;
      policyRules = data.data.rules || [];
      policyWanInterfaces = data.wan_interfaces || [];
      renderPolicyRules();
    }
  } catch(e) {
    showToast('加载失败: ' + e.message, 'error');
  }
}

async function savePolicyConfig() {
  try {
    // 无总开关: enabled 固定 true(由后端按『有无启用规则』判断), 每条规则各自 wan_interface
    policyConfig.enabled = true;
    policyConfig.rules = policyRules;
    const res = await fetch('/api/policyroute/config', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(policyConfig)
    });
    const data = await res.json();
    if (data.success) {
      showToast(data.message, 'success');
      loadPolicyConfig();
    } else {
      showToast('保存失败', 'error');
    }
  } catch(e) {
    showToast('保存失败: ' + e.message, 'error');
  }
}

document.addEventListener('click', function(e) {
  if (e.target.matches('.tab[data-tab="policyroute"]')) {
    setTimeout(loadPolicyConfig, 100);
  }
});

document.addEventListener('DOMContentLoaded', function() {
  document.querySelectorAll('.switch-btn').forEach(function(btn) {
    if (!btn.classList.contains('on') && !btn.classList.contains('off')) {
      btn.classList.add('off');
      btn.textContent = '已禁用';
    }
  });
  
  // 等登录后再预加载 tab 数据(避免未登录时 401 刷屏)
  function preloadModules() {
    function tryLoadModule(moduleName, loadFunc, retries) {
      const container = document.getElementById('panel-' + moduleName) || document.getElementById(moduleName + '-container');
      if (!container && retries > 0) {
        setTimeout(function() { tryLoadModule(moduleName, loadFunc, retries - 1); }, 100);
        return;
      }
      loadFunc();
    }
    // 预加载udpxy，进去直接显示
    tryLoadModule('udpxy', loadUdpxyConfig, 10);
    // 预加载IGMP 代理
    tryLoadModule('igmpproxy', loadIgmpproxyConfig, 10);
    // 预加载端口分流（策略路由）
    tryLoadModule('policyroute', loadPolicyConfig, 10);
    // 加载代理转发端口
    loadProxyPort();
  }
  if (window.LOGGED_IN) {
    preloadModules();
  } else {
    var _waitLogin = setInterval(function() {
      if (window.LOGGED_IN) {
        clearInterval(_waitLogin);
        preloadModules();
      }
    }, 500);
  }
});

// ==================== 代理转发端口 ====================
async function loadProxyPort(){
  try {
    const r = await fetch('/api/proxy/port');
    const d = await r.json();
    if (d && d.port) {
      const inp = document.getElementById('proxyPortInput');
      if (inp) inp.value = d.port;
      updateProxyFmt(d.port);
    }
  } catch(e){}
}

function updateProxyFmt(port){
  const fmt = document.getElementById('proxyFmt');
  const ex = document.getElementById('proxyExample');
  if (fmt) fmt.textContent = 'http://网址或IP:' + port + '/单播地址';
  if (ex) ex.textContent = 'http://www.baidu.com:' + port + '/http://10.10.10.10/PLTV/...?fmt=ts2hls';
}

async function saveProxyPort(){
  const inp = document.getElementById('proxyPortInput');
  if (!inp) return;
  const port = inp.value.trim();
  if (!port || !/^\d+$/.test(port)) { showToast('端口必须是数字', 'error'); return; }
  const p = parseInt(port, 10);
  if (p < 1 || p > 65535) { showToast('端口范围 1-65535', 'error'); return; }
  const btn = inp.nextElementSibling;
  if (btn) { btn.textContent = '⏳保存中...'; btn.disabled = true; }
  try {
    const r = await fetch('/api/proxy/port', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({port:p})});
    const d = await r.json();
    if (d && d.success) {
      showToast('代理端口已改为 ' + p + '，服务已重启生效', 'success');
      updateProxyFmt(p);
    } else {
      showToast('保存失败：' + ((d && d.detail) || '未知错误'), 'error');
    }
  } catch(e) {
    showToast('保存失败：' + e.message, 'error');
  }
  if (btn) { btn.textContent = '保存'; btn.disabled = false; }
}
