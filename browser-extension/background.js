const api=globalThis.browser||globalThis.chrome;
let baseUrl='', token='', browser='chromium';
const visible=new Map(), injected=new Set();
function origin(url){try{const u=new URL(url);return ['http:','https:'].includes(u.protocol)?`${u.protocol}//${u.hostname.toLowerCase()}`:null}catch{return null}}
async function emit(tabId){
 const t=await api.tabs.get(tabId).catch(()=>null); if(!t?.url)return;
 const o=origin(t.url); if(!o||!baseUrl||!token)return;
 const w=await api.windows.get(t.windowId).catch(()=>null);
 const active=!!t.active&&!!w?.focused&&visible.get(tabId)?.visible===true;
 let media=visible.get(tabId)?.media||{state:'unavailable',provider_domain:null,is_embedded:false,measured_active_playback_seconds:0};
 if(!active)media={...media,state:'unavailable',measured_active_playback_seconds:0};
 const body={schema_version:1,event_type:'browser_activity',browser,tab_ref:String(tabId),top_level_origin:o,
  active_tab:!!t.active,window_focused:!!w?.focused,document_visible:visible.get(tabId)?.visible===true,media};
 fetch(`${baseUrl}/api/browser/event`,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${token}`},body:JSON.stringify(body)}).catch(()=>{});
}
async function inject(tabId,url){const o=origin(url);if(!o)return;const key=`${tabId}:${o}`;if(injected.has(key))return;
 try {let ok=await api.permissions.contains({origins:[`${o}/*`]});if(!ok)ok=await api.permissions.request({origins:[`${o}/*`]});if(!ok)return;
 await api.scripting.executeScript({target:{tabId,allFrames:true},files:['content.js']});injected.add(key)}catch(_){}}
api.tabs.onUpdated.addListener((id,change,t)=>{if(change.status==='complete'||change.url){inject(id,t.url);emit(id)}});
api.tabs.onActivated.addListener(async({tabId})=>{const t=await api.tabs.get(tabId).catch(()=>null);if(t){await inject(tabId,t.url);emit(tabId)}});
api.tabs.onRemoved.addListener(id=>{visible.delete(id);for(const k of injected)if(k.startsWith(`${id}:`))injected.delete(k)});
api.windows.onFocusChanged.addListener(async id=>{if(id===api.windows.WINDOW_ID_NONE)return;const ts=await api.tabs.query({active:true,windowId:id}).catch(()=>[]);if(ts[0])emit(ts[0].id)});
api.runtime.onMessage.addListener((m,s,reply)=>{
 if(m?.type==='activity'&&s.tab?.id!=null){visible.set(s.tab.id,{visible:m.visible===true,media:m.media});if(s.frameId!==0)m.media.is_embedded=true;emit(s.tab.id)}
 if(m?.type==='configure'){baseUrl=m.baseUrl;token=m.token;reply({ok:true})}
 if(m?.type==='pair') {pair(m.baseUrl,m.code).then(reply);return true}
 if(m?.type==='status')reply({paired:!!token});
 return true;
});
async function pair(url,code){const r=await fetch(`${url}/api/browser/pair`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});const d=await r.json();if(!r.ok)throw Error(d.detail||'Pairing failed');baseUrl=url;token=d.extension_token;return{ok:true}}
api.alarms?.create('heartbeat',{periodInMinutes:0.25});
api.alarms?.onAlarm.addListener(a=>{if(a.name==='heartbeat'&&token)fetch(`${baseUrl}/api/browser/heartbeat`,{method:'POST',headers:{Authorization:`Bearer ${token}`}}).then(r=>{if(!r.ok)token=''}).catch(()=>{})});
