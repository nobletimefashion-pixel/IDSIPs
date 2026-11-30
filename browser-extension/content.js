(()=>{
 const api=globalThis.browser||globalThis.chrome;let accumulated=0;const prior=new WeakMap();
 function send(el,state){const now=performance.now(),p=prior.get(el);if(p&&el.currentTime>p.time&&el.currentTime-p.time<10&&el.currentTime-p.time<=Math.max(1,(now-p.at)/1000*3))accumulated+=Math.min(now-p.at,3000);prior.set(el,{at:now,time:el.currentTime});
  api.runtime.sendMessage({type:'activity',visible:document.visibilityState==='visible',media:{state,provider_domain:location.hostname.toLowerCase(),is_embedded:window.top!==window,measured_active_playback_seconds:Math.floor(accumulated/1000)}}).catch(()=>{});}
 function bind(el){for(const e of ['play','playing','pause','ended','waiting','stalled','timeupdate','seeking'])el.addEventListener(e,()=>send(el,el.paused?(el.ended?'ended':'paused'):['waiting','stalled'].includes(e)?'waiting':'playing'),{passive:true});if(!el.paused&&!el.ended)send(el,'playing')}
 document.querySelectorAll('video,audio').forEach(bind);new MutationObserver(rs=>rs.forEach(r=>r.addedNodes.forEach(n=>{if(n instanceof HTMLMediaElement)bind(n);else n.querySelectorAll?.('video,audio').forEach(bind)}))).observe(document.documentElement,{childList:true,subtree:true});
 document.addEventListener('visibilitychange',()=>document.querySelectorAll('video,audio').forEach(e=>send(e,document.visibilityState==='visible'&&!e.paused?'playing':'paused')));
})();
