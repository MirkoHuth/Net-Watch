'use strict';
const $=(s,r=document)=>r.querySelector(s),$$=(s,r=document)=>[...r.querySelectorAll(s)];
// Alles, was von außen kommt (Hostnamen, Programmnamen), läuft durch esc().
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---------- Verbindung zum Kern ---------- */
const pend={};let seq=0;
window.__reply=(id,r)=>{const p=pend[id];delete pend[id];if(p)r.e?p[1](new Error(r.e)):p[0](r.v)};
const native=()=>typeof window.nwCall==='function';
function api(m,p={}){
  if(native())return new Promise((a,b)=>{const id=++seq;pend[id]=[a,b];window.nwCall(id,m,JSON.stringify(p))});
  return fetch('/call?m='+m,{method:'POST',body:JSON.stringify(p)}).then(r=>r.json()).then(r=>{if(r.e)throw new Error(r.e);return r.v});
}
async function run(m,p,ok){try{const v=await api(m,p);if(ok)toast(ok);return v===undefined||v===null?true:v}catch(e){toast(e.message,'err');return null}}

/* ---------- Formate ---------- */
const nf=(n,d=0)=>n.toLocaleString('en-GB',{maximumFractionDigits:d,minimumFractionDigits:d});
function bytes(n){if(!n)return '0 B';const u=['B','KB','MB','GB','TB'];let i=0;while(n>=999.5&&i<4){n/=1000;i++}return nf(n,i&&n<100?1:0)+' '+u[i]}
const axis=n=>bytes(n).replace('.0 ',' ');
const rate=n=>bytes(n)+'/s';
const country=c=>{try{return new Intl.DisplayNames(['en'],{type:'region'}).of(c)}catch{return c}};
const cc=c=>c?`<span class="cc" data-tip="${esc(country(c))}">${esc(c)}</span>`:'';
function ago(t){const s=Math.max(0,S.t-t);if(s<60)return s+' s';if(s<3600)return Math.floor(s/60)+' min';if(s<86400)return Math.floor(s/3600)+' h';return Math.floor(s/86400)+' days'}
const clock=t=>new Date(t*1000).toLocaleString('en-GB',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const plural=(n,a,b)=>n+' '+(n===1?a:b);
const STATE={ESTABLISHED:'Connected',SYN_SENT:'Connecting',SYN_RCVD:'Connecting',TIME_WAIT:'Ended',CLOSED:'Ended',CLOSE_WAIT:'Closing',FIN_WAIT1:'Closing',FIN_WAIT2:'Closing',CLOSING:'Closing',LAST_ACK:'Closing',UDP:'No fixed connection'};

/* ---------- Zustand ---------- */
const S={t:0,view:'live',conns:[],apps:{},tick:{},info:{},set:{},series:[],alerts:[],icons:{},fw:null,paused:false,
  conn:{q:'',scope:'',group:'app',ended:false,open:{},sort:'rate'},app:{q:'',sort:'rate'},fwtab:'neu',ruleq:'',rulef:'mine',usage:24,sev:-1,cc:'',drawer:null,
  rule:{block:true,app:'',dir:'out',where:'any',addrs:'',proto:'',ports:'',minutes:0,asn:0,orgName:'',name:''}};
const appOf=k=>S.apps[k]||{key:k,name:'Unknown',exe:'',path:'',spark:[],pids:[],signed:0};
const appName=a=>a.svc&&a.svc.length?a.name+' ('+a.svc[0]+(a.svc.length>1?' and more':'')+')':a.name;
const place=c=>c.sc==='lan'?'Home network':c.sc==='multicast'?'Broadcast to the home network':c.sc==='loopback'?'This PC':(c.org||'Unknown provider');
const target=c=>c.host||c.r;
function icon(a){const i=S.icons[a.key];return i?`<img class="ic" src="${esc(i)}" alt="">`:`<span class="ic x" aria-hidden="true">${esc((a.name||'?')[0].toUpperCase())}</span>`}
const asked={};
async function loadIcons(){const k=Object.values(S.apps).filter(a=>a.icon&&!asked[a.key]).map(a=>a.key);if(!k.length)return;k.forEach(x=>asked[x]=1);const r=await run('icons',{keys:k});if(r)Object.assign(S.icons,r)}

/* Zeilen nur dort austauschen, wo sich etwas geändert hat: Klicks und Fokus bleiben erhalten */
function sync(box,items,tag='div'){
  const old=new Map([...box.children].map(e=>[e.dataset.k,e]));let at=box.firstElementChild;
  for(const it of items){let e=old.get(it.k);
    if(!e){e=document.createElement(tag);e.dataset.k=it.k}else old.delete(it.k);
    if(e._h!==it.h){e.innerHTML=it.h;e._h=it.h}
    if(e.className!==(it.c||''))e.className=it.c||'';
    if(it.a&&e._a!==JSON.stringify(it.a)){e._a=JSON.stringify(it.a);for(const k in it.a)e.setAttribute(k,it.a[k])}
    if(e!==at)box.insertBefore(e,at);else at=at.nextElementSibling}
  old.forEach(e=>e.remove());
}
const put=(e,h)=>{if(e&&e._h!==h){e.innerHTML=h;e._h=h}};

/* ---------- Navigation ---------- */
const NAV=[['live','Live'],['conns','Connections'],['apps','Programs'],['map','World map'],['firewall','Firewall'],['alerts','Alerts'],['usage','History'],['settings','Settings']];
function nav(){
  const t=S.tick;
  put($('#navlist'),NAV.map(([k,n],i)=>`<button class="nav" data-go="${k}" data-tip="Key ${i+1}" ${S.view===k?'aria-current="page"':''}>${n}${k==='alerts'&&t.unread?`<b class="w${t.worst}">${t.unread}</b>`:''}</button>`).join(''));
  put($('#fwstate'),t.fwKnown?`<i class="dot ${t.fwOn?'':'off'}"></i>${t.fwOn?'Windows Firewall is on':'Windows Firewall is off'}`:'<i class="dot na"></i>Reading firewall status');
  const l=$('#lock');l.classList.toggle('on',!!t.lock);put(l,t.lock?'Lift lockdown':'Lockdown');
}
function go(v){if(!NAV.some(n=>n[0]===v))return;S.view=v;$$('.view').forEach(e=>e.hidden=e.id!=='v-'+v);nav();$('#main').scrollTop=0;open[v]&&open[v]();draw()}
window.__goto=go;

/* ---------- Banner ---------- */
function banner(){
  const b=[],t=S.tick,i=S.info;
  if(t.lock)b.push('<div class="crit"><span>Lockdown is active. No program can send or receive.</span><button class="btn red" data-do="lock">Lift lockdown</button></div>');
  if(i.demo)b.push('<div class="info"><span>Demo mode: all data is made up, and nothing on your PC is changed.</span></div>');
  if(!S.hideWarn)(i.warnings||[]).forEach(w=>b.push(`<div><span>${esc(w)}</span><button class="btn sm" data-do="hidewarn">Dismiss</button></div>`));
  if(S.paused)b.push('<div class="info"><span>Display paused. Measuring continues in the background.</span><button class="btn sm" data-do="pause">Resume</button></div>');
  put($('#banner'),b.join(''));
}

/* ---------- Live ---------- */
const open={},views={};
open.live=()=>{
  if($('#flow'))return;
  $('#v-live').innerHTML=`<div class="livehead"><div><h1 id="say"></h1><p class="soft" id="say2"></p></div>
  <div class="rate"><div class="big num" id="rdn"></div><span class="key"><i></i>Download</span></div><div class="rate"><div class="big num" id="rup"></div><span class="key"><i class="u"></i>Upload</span></div></div>
  <div id="flow"><div class="zone pc" id="zpc"><span>This PC</span></div><div class="zone net" id="znet"><span>Internet</span></div><div class="zone lan" id="zlan"><span>Home network</span></div><canvas></canvas><button id="wall" data-go="firewall"><span></span></button><div id="nl"></div><div id="nr"></div><div class="empty" id="flowempty" hidden><h2>All quiet</h2>As soon as a program goes online, its wire pair appears here.</div></div>
  <div class="livefoot"><div><h2>Last ten minutes</h2><canvas id="chart"></canvas></div><div><h2>Latest alerts</h2><div id="lastalerts"></div></div></div>`;
  F.init();chartInit();
};
function sentence(){
  const ap=new Set(),tg=new Set(),land=new Set();let top=null;
  for(const c of S.conns)if(!c.x&&!c.bc&&c.sc!=='multicast'){ap.add(c.app);tg.add(place(c));if(c.cc)land.add(c.cc)}
  for(const a of Object.values(S.apps))if(a.rd+a.ru>20000&&(!top||a.rd+a.ru>top.rd+top.ru))top=a;
  let h;
  if(S.tick.lock)h='Everything is blocked.';
  else if(S.tick.unread&&S.tick.worst>=2)h=S.tick.unread===1?'One alert is waiting for you.':'You have unread alerts.';
  else if(top)h=`${top.name} is ${top.ru>top.rd?'uploading':'downloading'} the most right now.`;
  else h='Not much traffic right now.';
  let p=`${plural(ap.size,'program','programs')} connected to ${plural(tg.size,'destination','destinations')}`+(land.size?`, servers in ${plural(land.size,'country','countries')}.`:'.');
  if(S.tick.learn>0)p+=` Net Watch is still learning which programs are normal for you: ${Math.ceil(S.tick.learn/60)} min left.`;
  return[h,p];
}
views.live=()=>{
  const[a,b]=sentence();put($('#say'),esc(a));put($('#say2'),esc(b));
  const m=S.info.traffic;put($('#rdn'),m?rate(S.tick.dn||0):'–');put($('#rup'),m?rate(S.tick.up||0):'–');
  F.data();chart();
  put($('#lastalerts'),S.alerts.slice(0,4).map(x=>`<button class="mini" data-go="alerts"><span class="tag ${SEV[x.sev][1]}">${SEV[x.sev][0]}</span><span class="el">${esc(x.title)}</span><time>${ago(x.last)}</time></button>`).join('')||'<p class="soft">Nothing unusual so far.</p>');
};

/* Adernpaare: jede Verbindung ist ein verdrilltes Paar aus Empfang (blau) und Versand (orange) */
const F={colAt:null,nodes:{l:[],r:[]},links:[],sm:{},ph:0,hover:null,
  init(){this.box=$('#flow');this.cv=$('canvas',this.box);this.cx=this.cv.getContext('2d');new ResizeObserver(()=>this.size()).observe(this.box);this.size();
    this.box.addEventListener('mouseover',e=>{const n=e.target.closest('.node');this.hover=n?n.dataset.k:null;this.dim()});
    this.box.addEventListener('mouseleave',()=>{this.hover=null;this.dim()});
    this.calm=matchMedia('(prefers-reduced-motion:reduce)').matches;let last=0;
    const loop=t=>{requestAnimationFrame(loop);if(S.view!=='live'||document.hidden||t-last<30)return;const dt=Math.min(100,t-last);last=t;this.frame(dt)};requestAnimationFrame(loop)},
  size(){const r=this.box.getBoundingClientRect(),d=devicePixelRatio||1;this.w=r.width;this.h=r.height;this.cv.width=r.width*d;this.cv.height=r.height*d;this.cx.setTransform(d,0,0,d,0,0);this.pick=0;this.data()},
  data(){
    if(!this.h)return;
    const ls={},A={},T={};
    // Viele Geräte im Heimnetz zu einem Ziel zusammenfassen, sonst verdrängen sie die Internetziele
    const lan=new Set(S.conns.filter(c=>!c.x&&!c.bc&&c.sc==='lan').map(c=>c.host||c.r)),home=c=>lan.size>4&&c.src!=='router';
    for(const c of S.conns){if(c.x||c.bc||c.sc==='multicast'||c.sc==='loopback')continue;
      const tk=c.sc==='lan'?(home(c)?'lan:':'lan:'+(c.host||c.r)):c.org||c.host||c.r,k=c.app+'\n'+tk;
      const l=ls[k]||(ls[k]={k,a:c.app,t:tk,rd:0,ru:0,n:0,bad:false});l.rd+=c.rd;l.ru+=c.ru;l.n++;l.bad=l.bad||c.bad;
      const t=T[tk]||(T[tk]={k:tk,name:c.sc==='lan'?(home(c)?'Home devices':c.host||c.r):(c.org||c.host||c.r),sc:c.sc,cc:new Set,hosts:{},v:0,n:0,bad:false});
      if(c.cc)t.cc.add(c.cc);t.hosts[c.host||c.r]=1;t.v+=c.rd+c.ru;t.n++;t.bad=t.bad||c.bad;
      const a=A[c.app]||(A[c.app]={k:c.app,v:0,n:0});a.v+=c.rd+c.ru;a.n++}
    for(const a of Object.values(S.apps))if(a.blocked==='alles'&&!A[a.key]&&a.pids.length)A[a.key]={k:a.key,v:0,n:0,stop:true};
    for(const k in A)if(appOf(k).blocked==='alles')A[k].stop=true;
    for(const o of[A,T])for(const k in o){const s=this.sm[k]||0;o[k].s=this.sm[k]=s*.85+(o[k].v+o[k].n*40)*.15}
    for(const k in this.sm)if(!A[k]&&!T[k])delete this.sm[k];
    const cap=Math.max(3,Math.floor(this.h/42));
    const choose=(o,cur,n)=>{const all=Object.values(o).sort((a,b)=>b.s-a.s);
      // Reihenfolge nur alle paar Sekunden neu bestimmen, sonst springt das Bild
      if(!this.pick||S.t-this.pick>=6)return all.slice(0,n);
      const keep=cur.map(x=>o[x.k]).filter(Boolean),rest=all.filter(x=>!keep.includes(x));return keep.concat(rest).slice(0,n)};
    const pickT=f=>Object.fromEntries(Object.entries(T).filter(([,t])=>f(t))),inLan=t=>t.sc==='lan';
    const l=choose(A,this.nodes.l,Math.min(Math.floor((this.h-26)/42),9)),rl=choose(pickT(inLan),this.nodes.r.filter(inLan),4),rn=choose(pickT(t=>!inLan(t)),this.nodes.r.filter(t=>!inLan(t)),Math.max(2,Math.min(cap,11)-rl.length));
    // Was nicht mehr hinpasst, landet in einem Sammelziel, damit kein Programm ohne Leitung dasteht
    const nets=Object.values(T).filter(t=>!inLan(t));
    if(nets.length>rn.length){rn.pop();const keep=new Set(rn),rest=nets.filter(t=>!keep.has(t)),m={k:'\nmore',more:true,name:plural(rest.length,'more destination','more destinations'),sc:'internet',cc:new Set,hosts:{},v:0,n:0};
      const gone=new Set(rest.map(t=>t.k));rest.forEach(t=>{m.v+=t.v;m.n+=t.n;m.bad=m.bad||t.bad});rn.push(m);
      for(const k in ls){const x=ls[k];if(!gone.has(x.t))continue;delete ls[k];const nk=x.a+'\n\nmore',o=ls[nk]||(ls[nk]={k:nk,a:x.a,t:m.k,rd:0,ru:0,n:0,bad:false});o.rd+=x.rd;o.ru+=x.ru;o.n+=x.n;o.bad=o.bad||x.bad}}
    const r=rn.concat(rl);
    if(!this.pick||S.t-this.pick>=6)this.pick=S.t||1;
    // Rechts oben das Internet, unten das Heimnetz; Höhe nach Zahl der Ziele
    const H=this.h,top=26,y=(arr,a,b)=>arr.forEach((n,i)=>n.y=a+(i+.5)*(b-a)/arr.length),slot=(H-2*top)/Math.max(1,r.length),cut=rl.length?(rn.length?Math.round(top+slot*rn.length):0):H;
    y(l,top,H);y(rn,top,cut);y(rl,cut+top,H);
    $('#znet').style.cssText=`top:0;height:${cut}px`;$('#zlan').style.cssText=`top:${cut}px;height:${H-cut}px`;$('#znet').hidden=!cut;$('#zlan').hidden=cut>=H;
    this.nodes={l,r};const L=new Map(l.map(n=>[n.k,n])),R=new Map(r.map(n=>[n.k,n])),old=new Map(this.links.map(x=>[x.k,x]));
    this.links=Object.values(ls).filter(x=>L.has(x.a)&&R.has(x.t)).map(x=>{const o=old.get(x.k),y1=L.get(x.a).y,y2=R.get(x.t).y;return{...x,ty1:y1,ty2:y2,y1:o?o.y1:y1,y2:o?o.y2:y2,wd:o?o.wd:0,wu:o?o.wu:0,ph:o?o.ph:Math.random()*6,run:o?o.run:Math.random()}});
    this.stops=l.filter(n=>n.stop);
    sync($('#nl'),l.map(n=>{const a=appOf(n.k);return{k:n.k,c:'node l',a:{style:`top:${n.y-17}px`,'data-app':n.k},h:`${icon(a)}<span class="t"><b>${esc(a.name)}</b><small class="num">${n.stop?'blocked':n.v>200?rate(n.v):plural(n.n,'connection','connections')}</small></span>`}}),'button');
    sync($('#nr'),r.map(n=>{const c=[...n.cc],h=Object.keys(n.hosts);return{k:n.k,c:'node r',a:{style:`top:${n.y-17}px`,'data-target':n.more?'\n':n.name},h:`${n.sc==='lan'?'<span class="cc">LAN</span>':cc(c[0])||`<span class="cc">${n.more?'…':'?'}</span>`}<span class="t"><b>${esc(n.name)}</b><small class="num">${n.bad?'<span class="tag crit">reported</span>':n.v>200?rate(n.v):n.more?plural(n.n,'connection','connections'):h.length>1?plural(h.length,n.sc==='lan'?'device':'address',n.sc==='lan'?'devices':'addresses'):esc(h[0]===n.name?'connected':h[0])}</small></span>`}}),'button');
    $('#flowempty').hidden=l.length>0;
    const w=$('#wall'),t=S.tick;w.className=t.lock?'locked':t.fwKnown&&!t.fwOn?'off':'';put($('span',w),t.lock?'Everything blocked':t.fwKnown&&!t.fwOn?'Firewall is off':'Windows Firewall');
    this.dim();if(this.calm)this.frame(16)},
  dim(){const h=this.hover,on=new Set([h]);if(h)for(const l of this.links)if(l.a===h||l.t===h){on.add(l.a);on.add(l.t)}$$('.node',this.box).forEach(n=>n.classList.toggle('dim',!!h&&!on.has(n.dataset.k)))},
  frame(dt){
    const x=this.cx,W=this.w,css=getComputedStyle(document.documentElement),col=n=>css.getPropertyValue(n).trim();
    if(this.colAt!==document.documentElement.dataset.dark){this.colAt=document.documentElement.dataset.dark;this.c={dn:col('--dn'),up:col('--up'),line:col('--idle'),crit:col('--crit')}}
    const C=this.c;x.clearRect(0,0,W,this.h);
    const nw=W<830?180:212,x1=nw+8,x2=W-nw-8,mid=W/2,ease=1-Math.pow(.002,dt/1000);
    const wid=v=>v<1?0:Math.min(6,.9+Math.log10(1+v/300)*1.15);
    const curve=(l,u)=>{ // zwei Bögen, die sich an der Firewall treffen
      const ym=(l.y1+l.y2)/2;const left=u<.5,s=left?u*2:(u-.5)*2,e=s*s*(3-2*s);
      return left?[x1+(mid-x1)*s,l.y1+(ym-l.y1)*e]:[mid+(x2-mid)*s,ym+(l.y2-ym)*e]};
    const order=[...this.links].sort((a,b)=>(a.rd+a.ru)-(b.rd+b.ru));
    for(const l of order){
      l.y1+=(l.ty1-l.y1)*ease;l.y2+=(l.ty2-l.y2)*ease;l.wd+=(wid(l.rd)-l.wd)*ease;l.wu+=(wid(l.ru)-l.wu)*ease;
      const act=l.wd+l.wu>.3;if(!this.calm)l.run=(l.run+dt/1000*(.12+.06*Math.max(l.wd,l.wu)))%1;
      const dim=this.hover&&l.a!==this.hover&&l.t!==this.hover;x.globalAlpha=dim?.12:act?1:.75;
      const stop=S.tick.lock||appOf(l.a).blocked==='alles',N=170,end=stop?.485:1,amp=act?2.6+Math.max(l.wd,l.wu)*.75:2.2,turns=(x2-x1)/46;
      const strand=(sg,width,color)=>{x.beginPath();for(let i=0;i<=N;i++){const u=i/N*end,[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12),o=Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k;i?x.lineTo(px,py+o):x.moveTo(px,py+o)}x.lineWidth=width;x.strokeStyle=color;x.stroke()};
      x.lineCap='round';x.lineJoin='round';
      strand(1,Math.max(1,l.wd),l.bad||stop?C.crit:l.wd>.3?C.dn:C.line);strand(-1,Math.max(1,l.wu),l.bad||stop?C.crit:l.wu>.3?C.up:C.line);
      if(act&&!stop&&!this.calm){ // Impulse zeigen die Richtung
        const pulse=(sg,wd,color,dir)=>{for(let q=0;q<3;q++){let u=(l.run+q/3)%1;if(dir<0)u=1-u;const[px,py]=curve(l,u),k=Math.min(1,u*12,(1-u)*12);x.beginPath();x.arc(px,py+Math.sin(u*turns*Math.PI*2+l.ph)*amp*sg*k,wd/2+1.6,0,7);x.fillStyle=color;x.fill()}};
        if(l.wd>.3)pulse(1,l.wd,C.dn,-1);if(l.wu>.3)pulse(-1,l.wu,C.up,1)}
      x.globalAlpha=1}
    for(const n of this.stops||[]){x.strokeStyle=C.crit;x.lineWidth=2;x.beginPath();x.moveTo(x1,n.y);x.lineTo(mid-24,n.y);x.stroke();x.beginPath();x.moveTo(mid-24,n.y-9);x.lineTo(mid-24,n.y+9);x.lineWidth=5;x.stroke()}
  }};

/* Durchsatz: Empfang nach oben, Versand nach unten, gleiche Skala */
function chartInit(){const c=$('#chart');c.addEventListener('mousemove',e=>{const r=c.getBoundingClientRect(),i=Math.round((e.clientX-r.left-CH.l)/(r.width-CH.l)*599)-(600-S.series.length),v=S.series[i];CH.x=e.clientX-r.left;chart();
  if(v)tip(`${ago(S.t-(S.series.length-1-i))} ago<br>Download ${rate(v[0])}<br>Upload ${rate(v[1])}`,e.clientX,e.clientY);else tip()});c.addEventListener('mouseleave',()=>{CH.x=null;tip();chart()})}
const CH={l:62,x:null};
function fit(c){const r=c.getBoundingClientRect(),d=devicePixelRatio||1;if(c.width!==Math.round(r.width*d)||c.height!==Math.round(r.height*d)){c.width=Math.round(r.width*d);c.height=Math.round(r.height*d)}const x=c.getContext('2d');x.setTransform(d,0,0,d,0,0);x.clearRect(0,0,r.width,r.height);return[x,r.width,r.height]}
const css=n=>getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function nice(m){const p=Math.pow(10,Math.floor(Math.log10(m)));return[1,2,5,10].map(k=>k*p).find(v=>v>=m)}
function chart(){
  const c=$('#chart');if(!c||!c.offsetWidth)return;const[x,W,H]=fit(c),s=S.series;let u=0,d=0;for(const v of s){d=Math.max(d,v[0]);u=Math.max(u,v[1])}
  const top=nice(Math.max(d,2000)),bot=Math.min(top,nice(Math.max(u,top/8))),base=8+(H-24)*top/(top+bot),k=(H-24)/(top+bot),L=CH.l,X=i=>L+(W-L)*(i+600-s.length)/599;
  x.font='12px "Segoe UI",sans-serif';x.textAlign='right';x.textBaseline='middle';x.lineWidth=1;
  for(const[v,y]of[[top,base-top*k],[top/2,base-top/2*k],[0,base]]){x.strokeStyle=css(v?'--hair':'--line');x.beginPath();x.moveTo(L,Math.round(y)+.5);x.lineTo(W,Math.round(y)+.5);x.stroke();x.fillStyle=css('--soft');x.fillText(v?axis(v)+'/s':'0',L-8,y)}
  for(const[j,sg,cl]of[[0,-1,css('--dn')],[1,1,css('--up')]]){if(s.length<2)continue;x.beginPath();s.forEach((v,i)=>{const y=base+sg*v[j]*k;i?x.lineTo(X(i),y):x.moveTo(X(i),y)});x.strokeStyle=cl;x.lineWidth=2;x.lineJoin='round';x.stroke();x.lineTo(X(s.length-1),base);x.lineTo(X(0),base);x.globalAlpha=.16;x.fillStyle=cl;x.fill();x.globalAlpha=1}
  x.fillStyle=css('--soft');x.textAlign='left';x.fillText('10 min ago',L,H-6);x.textAlign='right';x.fillText('now',W,H-6);
  if(CH.x>L){x.strokeStyle=css('--ink');x.lineWidth=1;x.beginPath();x.moveTo(CH.x,4);x.lineTo(CH.x,H-16);x.stroke()}
}

/* ---------- Verbindungen ---------- */
open.conns=()=>{const f=S.conn;if(!$('#cq'))$('#v-conns').innerHTML=`<h1>Connections</h1><div class="bar">
  <input id="cq" class="field grow" type="search" placeholder="Search program, destination, country or port">
  <span class="seg" id="cscope"></span><select id="cgroup" class="field" aria-label="Group"><option value="">No grouping</option><option value="app">By program</option><option value="org">By provider</option><option value="cc">By country</option></select>
  <button class="btn" data-do="ended" id="cended"></button><button class="btn" data-do="pause" id="cpause"></button><button class="btn" data-do="export-conns">Save as CSV</button></div>
  <div class="grid" style="--c:minmax(150px,1.5fr) 74px minmax(200px,2.4fr) minmax(110px,1.1fr) 92px 92px 86px 58px"><div class="ghead" id="chead"></div><div id="crows"></div></div>`;
  $('#cq').value=f.q;$('#cq').oninput=e=>{f.q=e.target.value;views.conns()};$('#cgroup').value=f.group;$('#cgroup').onchange=e=>{f.group=e.target.value;views.conns()}};
const inout=c=>c.bc?'broadcast':c.in?'inbound':'outbound';
views.conns=()=>{
  const f=S.conn,q=f.q.trim().toLowerCase();
  put($('#cscope'),[['','All'],['internet','Internet'],['lan','Home network'],['on','With traffic']].map(([k,n])=>`<button data-scope="${k}" aria-pressed="${f.scope===k}">${n}</button>`).join(''));
  put($('#cended'),f.ended?'Hide ended':'Show ended');
  put($('#cpause'),S.paused?'Resume':'Pause');
  put($('#chead'),[['app','Program'],['dir','Direction'],['target','Destination'],['use','Purpose'],['rd','Download','r'],['ru','Upload','r'],['sum','Total','r'],['t','Open for','r']].map(([k,n,c])=>`<button class="${c||''}" data-sort="${k}" ${f.sort===k?'aria-sort="descending"':''}>${n}</button>`).join(''));
  let ended=0,l=S.conns.filter(c=>{const a=appOf(c.app);if(c.x&&!f.ended){ended++;return false}if(f.scope==='on'?!(c.rd+c.ru):f.scope&&c.sc!==f.scope&&!(f.scope==='lan'&&c.sc==='multicast'))return false;
    return!q||[a.name,a.exe,c.host,c.r,c.org,c.cc,c.cc&&country(c.cc),c.use,c.rp,c.lp,c.p,...(a.svc||[]),place(c)].some(v=>v&&String(v).toLowerCase().includes(q))});
  const nm=c=>appOf(c.app).name.toLowerCase(),by={rate:null,app:(a,b)=>nm(a).localeCompare(nm(b)),dir:(a,b)=>(b.in|0)-(a.in|0),target:(a,b)=>target(a).localeCompare(target(b)),use:(a,b)=>(a.use||'~').localeCompare(b.use||'~'),rd:(a,b)=>b.rd-a.rd,ru:(a,b)=>b.ru-a.ru,sum:(a,b)=>b.dn+b.up-a.dn-a.up,t:(a,b)=>b.t-a.t}[f.sort];
  if(by)l=[...l].sort(by);
  // Rundrufe je Programm und Zweck zu einer aufklappbaren Zeile bündeln
  const cast=new Map();l=l.filter(c=>{if(!c.bc)return true;const k=c.app+'|'+(c.use||'');let b=cast.get(k);if(!b){b={bcast:k,app:c.app,use:c.use||'Broadcast',l:[],rd:0,ru:0,dn:0,up:0,t:c.t,sc:'lan',id:'bc'+k};cast.set(k,b)}b.l.push(c);b.rd+=c.rd;b.ru+=c.ru;b.dn+=c.dn;b.up+=c.up;b.t=Math.min(b.t,c.t);return false});
  l=l.concat([...cast.values()]);
  const total=l.length;l=l.slice(0,400);
  const cells=c=>`<span class="r num">${c.rd?rate(c.rd):''}</span><span class="r num">${c.ru?rate(c.ru):''}</span><span class="r num">${c.dn+c.up?bytes(c.dn+c.up):''}</span><span class="r num soft">${ago(c.t)}</span>`;
  const rows=c=>{if(!c.bcast)return[row(c)];const a=appOf(c.app),on=f.open[c.bcast],n=new Set(c.l.filter(x=>x.sc!=='multicast').map(target)).size;
    return[{k:c.id,c:'row',a:{role:'button',tabindex:0,'data-bc':c.bcast,'aria-expanded':String(!!on)},h:`<div class="two">${icon(a)}<div><span class="el">${esc(a.name)}</span><span class="sub el">${esc(a.exe)}</span></div></div><span class="arrow">broadcast</span><div class="two"><span class="cc">LAN</span><div><span class="el">${n?plural(n,'device','devices')+' heard':'Asking the home network'}</span><span class="sub el">Announcements to everyone, not targeted access. ${on?'Hide':'Show'} details</span></div></div><span class="el">${esc(c.use)}</span>${cells(c)}`},...(on?c.l.map(x=>{const y=row(x);y.c+=' nest';return y}):[])]};
  const row=c=>{const a=appOf(c.app);return{k:c.id,c:'row'+(c.x?' x':'')+(c.bad?' bad':''),a:{role:'button',tabindex:0,'data-conn':c.id},h:`<div class="two">${icon(a)}<div><span class="el">${esc(a.name)}</span><span class="sub el">${esc(a.svc&&a.svc.length?a.svc.join(', '):a.exe)}</span></div></div>
   <span class="arrow">${inout(c)}</span><div class="two">${cc(c.cc)||(c.sc==='lan'||c.sc==='multicast'?'<span class="cc">LAN</span>':'')}<div><span class="el">${esc(target(c))}</span><span class="sub el">${esc(place(c))}${c.host?', '+esc(c.r):''}, port ${c.in?c.lp:c.rp}</span></div></div>
   <span class="el">${esc(c.use||'')}</span>${cells(c)}`}};
  let items;
  if(f.group){const g=new Map();for(const c of l){const k=f.group==='app'?c.app:f.group==='org'?place(c):c.cc||(c.sc==='internet'?'?':'LAN');g.has(k)||g.set(k,[]);g.get(k).push(c)}
    const gs=[...g].map(([k,v])=>[k,v,v.reduce((s,c)=>s+c.rd+c.ru,0),v.reduce((s,c)=>s+c.dn+c.up,0)]).sort((a,b)=>f.group==='app'?appOf(a[0]).name.localeCompare(appOf(b[0]).name):b[3]-a[3]||String(a[0]).localeCompare(b[0]));
    items=gs.flatMap(([k,v,r])=>[{k:'g'+k,c:'group',h:`${f.group==='app'?esc(appName(appOf(k))):f.group==='cc'?(k==='LAN'?'Home network':k==='?'?'Country unknown':esc(country(k))):esc(k)} <span class="soft">${v.length}${r?', '+rate(r):''}</span>`},...v.flatMap(rows)])}
  else items=l.flatMap(rows);
  if(!total)items=[{k:'none',c:'empty',h:q||f.scope?'<h2>No matches</h2>Change the search or the filter.':'<h2>No connections</h2>No program is using the network right now.'}];
  if(total>400)items.push({k:'more',c:'empty',h:`${total-400} more. Narrow the list with the search.`});
  sync($('#crows'),items);
};

/* ---------- Programme ---------- */
const SIG=[['Signature unchecked',''],['Valid signature','good'],['Unsigned','warn'],['Invalid signature','crit']];
function spark(v,w=110,h=26){const m=Math.max(...v,1),n=v.length;if(n<2||m<2)return`<svg width="${w}" height="${h}" aria-hidden="true"><path d="M0 ${h-1}H${w}" stroke="var(--hair)" stroke-width="2"/></svg>`;
  return`<svg width="${w}" height="${h}" aria-hidden="true"><polyline fill="none" stroke="var(--soft)" stroke-width="1.5" points="${v.map((y,i)=>((i+60-n)*w/59).toFixed(1)+','+(h-2-y/m*(h-4)).toFixed(1)).join(' ')}"/></svg>`}
open.apps=()=>{if(!$('#aq'))$('#v-apps').innerHTML=`<h1>Programs</h1><div class="bar"><input id="aq" class="field grow" type="search" placeholder="Search programs"><select id="asort" class="field" aria-label="Sort"><option value="rate">Most active first</option><option value="sum">Most data first</option><option value="name">By name</option><option value="new">Newest first</option></select></div>
  <div class="grid" style="--c:minmax(190px,2fr) 118px minmax(130px,1fr) 118px 88px 88px 110px"><div class="ghead"><span>Program</span><span>Last minute</span><span>Origin</span><span>Connections</span><span class="r">Received</span><span class="r">Sent</span><span class="r">Network access</span></div><div id="arows"></div></div>`;
  $('#aq').oninput=e=>{S.app.q=e.target.value;views.apps()};$('#asort').value=S.app.sort;$('#asort').onchange=e=>{S.app.sort=e.target.value;views.apps()}};
views.apps=()=>{
  const n={},q=S.app.q.toLowerCase();for(const c of S.conns)if(!c.x&&!c.bc)n[c.app]=(n[c.app]||0)+1;
  const sp=a=>a.spark.reduce((x,y)=>x+y,0),so={rate:(a,b)=>sp(b)-sp(a)||(n[b.key]||0)-(n[a.key]||0)||a.name.localeCompare(b.name),sum:(a,b)=>b.dn+b.up-a.dn-a.up||a.name.localeCompare(b.name),name:(a,b)=>a.name.localeCompare(b.name),new:(a,b)=>b.first-a.first}[S.app.sort];
  const l=Object.values(S.apps).filter(a=>!q||(a.name+a.exe+a.path+(a.svc||[])).toLowerCase().includes(q)).sort(so);
  sync($('#arows'),l.length?l.map(a=>({k:a.key,c:'row',a:{role:'button',tabindex:0,'data-app':a.key},h:`<div class="two">${icon(a)}<div><span class="el">${esc(a.name)}</span><span class="sub el">${esc(a.exe)}</span></div></div>${spark(a.spark)}
   <div><span class="tag ${SIG[a.signed][1]}">${a.path?SIG[a.signed][0]:'Windows'}</span><span class="sub el">${esc(a.company||'')}</span></div><span class="num">${n[a.key]||0}</span><span class="r num">${bytes(a.dn)}</span><span class="r num">${bytes(a.up)}</span>
   <span class="r">${a.path?`<button class="btn sm ${a.blocked?'':'red'}" data-block="${esc(a.key)}" data-on="${a.blocked?'':1}">${a.blocked?'Unblock':'Block'}</button>`:''}</span>`})):[{k:'none',c:'empty',h:'<h2>No matches</h2>Change the search.'}]);
};

/* ---------- Karte ---------- */
open.map=()=>{if(!$('#world'))$('#v-map').innerHTML=`<h1>Where your data goes</h1><p class="soft">Color and line width show the data volume of open connections. The place is where the network is registered, which is not always where the server stands.</p>
  <div class="mapwrap" style="margin-top:16px"><svg id="world" viewBox="0 0 970 480" role="img" aria-label="World map of connections"><g id="lands">${Object.entries(WORLD).map(([k,d])=>`<path class="land" data-cc="${esc(k)}" d="${d}"/>`).join('')}</g><g id="arcs"></g></svg><div><h2 id="mapt"></h2><div id="maplist"></div></div></div>`};
views.map=()=>{
  const by={};for(const c of S.conns)if(c.sc==='internet'&&c.cc){const b=by[c.cc]||(by[c.cc]={k:c.cc,dn:0,up:0,rd:0,ru:0,n:0,x:0,apps:{},bad:0});b.dn+=c.dn;b.up+=c.up;b.rd+=c.rd;b.ru+=c.ru;b.n+=!c.x;b.bad+=c.bad?1:0;const a=b.apps[c.app]||(b.apps[c.app]={n:0,v:0});a.n++;a.v+=c.dn+c.up}
  const l=Object.values(by).sort((a,b)=>b.dn+b.up-a.dn-a.up||b.n-a.n),mx=Math.max(1,...l.map(b=>b.dn+b.up)),lg=v=>Math.log10(1+v/1000)/Math.log10(1+mx/1000||10);
  $$('#lands .land').forEach(p=>{const b=by[p.dataset.cc];p.classList.toggle('on',!!b);p.classList.toggle('pick',S.cc===p.dataset.cc);if(b)p.style.setProperty('--k',(25+60*(lg(b.dn+b.up)||0)).toFixed(0)+'%')});
  const home=CENTER[S.set.home||S.info.home]||CENTER.DE;
  put($('#arcs'),l.filter(b=>CENTER[b.k]&&b.n).reverse().map(b=>{const[x,y]=CENTER[b.k],[hx,hy]=home,d=Math.hypot(x-hx,y-hy);if(d<3)return'';const w=1+3.2*(lg(b.dn+b.up)||0),cx=(x+hx)/2,cy=(y+hy)/2-d*.28,live=b.rd+b.ru>500;return`<path class="arc" d="M${hx} ${hy}Q${cx.toFixed(1)} ${cy.toFixed(1)} ${x} ${y}" stroke="var(--${b.bad?'crit':b.up>b.dn?'up':'dn'})" stroke-width="${w.toFixed(1)}" opacity="${live?.95:.45}"/><circle cx="${x}" cy="${y}" r="${(w/2+2).toFixed(1)}" fill="var(--${b.bad?'crit':b.up>b.dn?'up':'dn'})"/>`}).join('')+`<circle class="home" cx="${home[0]}" cy="${home[1]}" r="5"/>`);
  const p=S.cc&&by[S.cc];
  put($('#mapt'),p?`${esc(country(S.cc))} <button class="btn sm" data-cc="">All countries</button>`:plural(l.length,'country','countries'));
  if(p)sync($('#maplist'),[...Object.entries(p.apps).sort((a,b)=>b[1].v-a[1].v).map(([k,v])=>({k,c:'row',a:{role:'button',tabindex:0,'data-app':k,style:'--c:1fr auto'},h:`<div class="two">${icon(appOf(k))}<span class="el">${esc(appOf(k).name)}</span></div><span class="num soft">${bytes(v.v)}</span>`})),{k:'go',c:'',h:`<p style="margin-top:12px"><button class="btn" data-search="${esc(country(S.cc))}">Show connections</button></p>`}]);
  else sync($('#maplist'),l.map(b=>({k:'c'+b.k,c:'row',a:{role:'button',tabindex:0,'data-cc':b.k,style:'--c:1fr auto'},h:`<div><div class="two">${cc(b.k)}<span class="el">${esc(country(b.k))}</span></div><div class="meter"><i style="width:${(b.dn/mx*100).toFixed(1)}%"></i><i style="width:${(b.up/mx*100).toFixed(1)}%"></i></div></div><span class="num soft">${bytes(b.dn+b.up)}</span>`})));
};

/* ---------- Firewall ---------- */
async function loadFw(){const r=await run('fw');if(r&&r!==true){S.fw=r;if(S.view==='firewall')views.firewall()}}
open.firewall=()=>{if(!$('#fwbody'))$('#v-firewall').innerHTML='<h1>Firewall</h1><div class="profiles" id="prof"></div><div class="tabs" role="tablist" id="fwtabs"></div><div id="fwbody"></div>';S.fwshown='';loadFw()};
views.firewall=()=>{
  const f=S.fw;if(!f)return;
  put($('#prof'),(f.profiles||[]).map(p=>`<div class="${p.active?'':'idle'}"><div class="two"><i class="dot ${p.on?'':'off'}"></i><b>${esc(p.name)}</b>${p.active?'<span class="tag">Active network</span>':''}</div><div class="sub">${p.on?`Inbound ${p.inBlock?'only with permission':'open'}, outbound ${p.outBlock?'only with permission':'open'}`:'No protection'}</div>${p.on?'':`<button class="btn sm" style="margin-top:6px" data-prof="${p.id}">Turn on</button>`}</div>`).join('')||`<div class="idle">${esc(f.error||'Reading firewall status.')}</div>`);
  put($('#fwtabs'),[['neu','New rule'],['regeln','Rules'],['ports','Open ports'],['block','Rejected']].map(([k,n])=>`<button role="tab" data-tab="${k}" aria-selected="${S.fwtab===k}">${n}</button>`).join(''));
  if(S.fwshown!==S.fwtab){S.fwshown=S.fwtab;$('#fwbody').innerHTML='';$('#fwbody')._h=null;FW[S.fwtab].open()}else FW[S.fwtab].draw&&FW[S.fwtab].draw();
};
const FW={
  neu:{open(){ruleEditor()}},
  regeln:{open(){$('#fwbody').innerHTML=`<div class="bar"><input id="rq" class="field grow" type="search" placeholder="Search rule, program or port"><span class="seg" id="rf"></span><button class="btn" data-do="fwbackup">Back up all rules</button></div><div class="grid" style="--c:46px minmax(200px,2.2fr) 92px 82px minmax(150px,1.4fr) 100px"><div class="ghead"><span>On</span><span>Rule</span><span>Effect</span><span>Direction</span><span>Applies to</span><span></span></div><div id="rrows"></div></div>`;$('#rq').value=S.ruleq;$('#rq').oninput=e=>{S.ruleq=e.target.value;this.draw()};this.draw()},
    draw(){const f=S.fw,q=S.ruleq.toLowerCase(),fl=S.rulef;
      put($('#rf'),[['mine','By Net Watch'],['in','Allowed inbound'],['block','Blocking'],['','All']].map(([k,n])=>`<button data-rf="${k}" aria-pressed="${fl===k}">${n}</button>`).join(''));
      const l=(f.rules||[]).filter(r=>(fl==='mine'?r.mine:fl==='in'?!r.out&&!r.block&&r.on:fl==='block'?r.block:true)&&(!q||[r.name,r.app,r.lports,r.rports,r.group,r.service,r.remote.length<200?r.remote:''].join(' ').toLowerCase().includes(q))).sort((a,b)=>b.mine-a.mine||a.name.localeCompare(b.name));
      const it=l.slice(0,300).map(r=>({k:r.key,c:'row',h:`<input type="checkbox" class="switch" data-rule="${esc(r.key)}" ${r.on?'checked':''} aria-label="Rule ${esc(r.name)}"><div><span class="el" data-tip="${esc(r.desc)}">${esc(r.name)}</span><span class="sub el">${esc(r.app||(r.package?'Store app':r.group||''))}${r.expires?`, expires ${clock(r.expires)}`:''}</span></div><span class="tag ${r.block?'crit':'good'}" style="justify-self:start">${r.block?'Blocks':'Allows'}</span><span>${r.out?'outbound':'inbound'}</span><span class="el">${esc(scopeText(r))}</span><span class="r">${r.mine?`<button class="btn sm red" data-del="${esc(r.name)}">Delete</button>`:''}</span>`}));
      if(l.length>300)it.push({k:'more',c:'empty',h:`${l.length-300} more rules. Narrow the list with the search.`});
      if(!l.length)it.push({k:'none',c:'empty',h:f.error?`<h2>Rules cannot be read</h2>${esc(f.error)}`:!f.ok?'Reading rules.':fl==='mine'&&!q?'<h2>No rules of your own yet</h2>Create one under “New rule” or block a program straight from the list.':'<h2>No matches</h2>Change the search or the filter.'});
      sync($('#rrows'),it)}},
  ports:{async open(){$('#fwbody').innerHTML='<p class="soft" style="margin:16px 0 8px">Programs are waiting for connections here. Net Watch estimates who can reach them from your firewall rules.</p><div class="grid" style="--c:minmax(120px,.8fr) minmax(170px,1.3fr) minmax(130px,1fr) minmax(210px,2fr) 118px"><div class="ghead"><span>Port</span><span>Program</span><span>Purpose</span><span>Reachable</span><span></span></div><div id="prow"></div></div>';this.draw()},
    async draw(){const l=await run('ports');if(!l||l===true||!$('#prow'))return;const N={offen:['Open to others','warn'],lan:['Certain senders only',''],geschuetzt:['Shielded','good'],lokal:['This PC only','good'],unbekannt:['Unclear','']};
      sync($('#prow'),l.map(p=>{const a=appOf(p.app);return{k:p.app+p.proto+p.port,c:'row',h:`<span class="num"><b>${p.port}</b> ${esc(p.proto)}</span><div class="two">${icon(a)}<div><span class="el">${esc(a.name)}</span><span class="sub el">${esc(a.svc&&a.svc.length?a.svc.join(', '):a.exe)}</span></div></div><span class="el">${esc(p.use||'')}</span><div><span class="tag ${N[p.level][1]}">${N[p.level][0]}</span><span class="sub" style="display:block">${esc(p.why)}</span></div><span class="r">${p.level==='offen'||p.level==='lan'?`<button class="btn sm red" data-closeport="${p.port}" data-proto="${esc(p.proto)}">Close port</button>`:''}</span>`}}))}},
  block:{async open(){this.draw()},async draw(){const b=await run('blocked');if(!b||b===true||S.fwtab!=='block')return;const box=$('#fwbody');
      if(!$('#brow')||S.auditWas!==b.on){S.auditWas=b.on;box.innerHTML=`<div class="set" style="max-width:none"><b>Record rejected connections</b><input type="checkbox" class="switch" data-do="audit" ${b.on?'checked':''} aria-label="Record"><span class="soft">Turns on the Windows audit policy “Filtering Platform Connection” for failures. Windows writes these entries to its security log, even when Net Watch is closed, until you turn this off here.</span></div><div class="grid" style="--c:minmax(170px,1.4fr) 92px minmax(200px,2fr) 100px 70px 90px 118px;margin-top:12px"><div class="ghead"><span>Program</span><span>Direction</span><span>Remote side</span><span>Port</span><span class="r">Count</span><span class="r">Last seen</span><span></span></div><div id="brow"></div></div>`}
      sync($('#brow'),b.rows.length?b.rows.map((r,i)=>({k:[r.path,r.ip,r.port,r.out,r.proto].join('|'),c:'row',h:`<span class="el" data-tip="${esc(r.path)}">${esc(r.app)}</span><span>${r.out?'outbound':'inbound'}</span><div class="two">${cc(r.cc)}<div><span class="el">${esc(r.host||r.ip)}</span><span class="sub el">${esc(r.org||'Home network')}</span></div></div><span class="num">${r.port} ${esc(r.proto)}</span><span class="r num">${r.count}</span><span class="r num soft">${ago(r.last)}</span><span class="r"><button class="btn sm" data-allow='${esc(JSON.stringify({app:/[\\/]/.test(r.path)?r.path:'',ip:r.ip,out:r.out,port:r.port,proto:r.proto}))}'>Allow…</button></span>`})):[{k:'none',c:'empty',h:b.on?'<h2>Nothing rejected</h2>The firewall has not blocked any connection since the start.':'<h2>Recording is off</h2>Turn it on to see what the firewall rejects.'}])}}
};
function scopeText(r){const o=[];if(r.proto)o.push(r.proto);if(r.lports)o.push('Port '+r.lports);if(r.rports)o.push('remote port '+r.rports);
  if(r.remote&&r.remote!=='*')o.push(r.remote==='LocalSubnet'?'home network only':r.remote.startsWith('1.0.0.0-9.255')?'internet only':r.remote.split(',').length>2?r.remote.split(',').length+' address ranges':r.remote.replaceAll('/255.255.255.255',''));if(r.service)o.push('service '+r.service);return o.join(', ')||'all destinations'}

/* Regel als Satz */
function ruleEditor(){
  const r=S.rule,ap=Object.values(S.apps).filter(a=>a.path).sort((a,b)=>a.name.localeCompare(b.name)),known=ap.some(a=>a.path===r.app);
  const sel=(k,o,c='')=>`<select data-r="${k}" class="${c}" aria-label="${k}">${o.map(([v,n])=>`<option value="${esc(v)}" ${String(r[k])===String(v)?'selected':''}>${esc(n)}</option>`).join('')}</select>`;
  const custom=S.ruleCustom||r.app&&!known;
  $('#fwbody').innerHTML=`<div class="quick"><span class="soft">Templates:</span><button class="btn sm" data-tpl="off">Cut a program off the internet</button><button class="btn sm" data-tpl="lan">Limit a program to the home network</button><button class="btn sm" data-tpl="port">Open a port for the home network</button><button class="btn sm" data-tpl="addr">Block an address</button></div>
  <div class="sentence">${sel('block',[[true,'Block'],[false,'Allow']],r.block?'v-block':'v-allow')} ${custom?`<input data-r="app" value="${esc(r.app)}" placeholder="C:\\Path\\program.exe" size="30" aria-label="Program path"> <button class="btn sm" data-do="applist">List</button>`:`<select data-r="app" aria-label="Program"><option value="">all programs</option>${ap.map(a=>`<option value="${esc(a.path)}" ${a.path===r.app?'selected':''}>${esc(appName(a))}</option>`).join('')}<option value="?">Other program…</option></select>`}
  ${sel('dir',[['out','outbound'],['in','inbound'],['both','in both directions']])}<br>${r.dir==='in'?'from':'to'} ${sel('where',[['any',r.dir==='in'?'any sender':'any destination'],['internet',r.dir==='in'?'senders on the internet':'internet destinations'],['lan','devices on the home network'],['addr','specific addresses'],...(r.asn?[['org','servers of '+r.orgName]]:[])])}
  ${r.where==='addr'?`<input data-r="addrs" value="${esc(r.addrs)}" placeholder="203.0.113.5, 198.51.100.0/24" size="26" aria-label="Addresses">`:''}<br>
  over ${sel('proto',[['','any protocol'],['TCP','TCP'],['UDP','UDP']])} ${r.proto?`on port <input data-r="ports" value="${esc(r.ports)}" placeholder="all" size="9" aria-label="Ports">`:''} ${sel('minutes',[[0,'permanently'],[15,'for 15 minutes'],[60,'for one hour'],[480,'for eight hours'],[1440,'for one day']])}.</div>
  <div id="rprev" class="preview"></div><div class="bar"><button class="btn pri" data-do="addrule" id="addrule">Create rule</button><button class="btn" data-do="resetrule">Reset</button></div>`;
  $$('[data-r]',$('#fwbody')).forEach(e=>{const h=()=>{let v=e.value;const k=e.dataset.r;if(k==='app'&&v==='?'){S.ruleCustom=true;r.app='';return ruleEditor()}if(k==='block')v=v==='true';if(k==='minutes')v=+v;r[k]=v;if(k==='proto'&&!v)r.ports='';if(e.tagName==='SELECT')ruleEditor(),$(`[data-r=${k}]`).focus();else preview()};e.addEventListener(e.tagName==='SELECT'?'change':'input',h)});preview();
}
function ruleReq(){const r=S.rule,a=Object.values(S.apps).find(x=>x.path&&x.path===r.app),who=a?a.name:r.app?r.app.split(/[\\/]/).pop():'all programs';
  const wh={any:'',internet:' on the internet',lan:' on the home network',addr:' for '+r.addrs.split(/[\s,;]+/).filter(Boolean).slice(0,2).join(', '),org:' for '+r.orgName}[r.where];
  return{...r,addrs:r.addrs.split(/[\s,;]+/).filter(Boolean),name:`${r.block?'Block':'Allow'} ${who}${wh}${r.ports?' port '+r.ports:''}`}}
let pvT;function preview(){clearTimeout(pvT);pvT=setTimeout(async()=>{const q=ruleReq(),v=await run('fw.preview',{rule:q}),b=$('#rprev');if(!b||!v||v===true)return;
  const fresh=!S.rule.app&&S.rule.where==='any'&&!S.rule.ports||S.rule.where==='addr'&&!S.rule.addrs;b.classList.toggle('err',!!v.error&&!fresh);$('#addrule').disabled=!!v.error;if(v.error)return put(b,fresh?(S.rule.where==='addr'?'Enter the address this rule should apply to.':'Choose a program, a destination or a port.'):esc(v.error)+'.');
  const r=S.rule;put(b,`<div>${r.block?'Affected connections are cut immediately and new ones are rejected.':'Windows allows matching connections unless a block rule applies.'}${r.minutes?' Net Watch then deletes the rule itself, at the latest on its next start.':''}</div>${(v.hints||[]).map(h=>`<div class="hint">${esc(h)}</div>`).join('')}<details><summary>Show as Windows command</summary><pre>${v.cmd.map(esc).join('\n')}</pre></details>`)},150)}
const RULE0=()=>({block:true,app:'',dir:'out',where:'any',addrs:'',proto:'',ports:'',minutes:0,asn:0,orgName:''});
function editRule(o){S.rule={...RULE0(),...o};S.ruleCustom=false;S.fwtab='neu';S.fwshown='';closeDrawer();go('firewall')}

/* ---------- Warnungen ---------- */
const SEV=[['Info',''],['Notice',''],['Warning','warn'],['Critical','crit']];
async function loadAlerts(){const r=await run('alerts');if(r&&r!==true){S.alerts=r;if(S.view==='alerts')views.alerts();if(S.view==='live')views.live()}}
open.alerts=()=>{if(!$('#alist'))$('#v-alerts').innerHTML='<h1>Alerts</h1><div class="bar"><span class="seg" id="asev"></span><span class="grow"></span><button class="btn" data-do="readall">Mark all as read</button><button class="btn" data-do="clearalerts">Clear list</button></div><div id="alist"></div>'};
views.alerts=()=>{
  put($('#asev'),[[-1,'All'],[1,'Notice and up'],[2,'Warning and up']].map(([k,n])=>`<button data-sev="${k}" aria-pressed="${S.sev===k}">${n}</button>`).join(''));
  const l=S.alerts.filter(a=>a.sev>=S.sev);
  sync($('#alist'),l.length?l.map(a=>{const p=S.apps[a.path],mem=p&&p.path;return{k:a.id,c:'alert s'+a.sev,h:`<header><span class="tag ${SEV[a.sev][1]}">${SEV[a.sev][0]}</span><h2 class="${a.read?'read':''}">${esc(a.title)}</h2><time>${clock(a.last)}${a.count>1?`, ${a.count} times`:''}</time></header><p>${esc(a.text)}</p><p class="soft">${esc(a.advice)}</p><div class="acts">
   ${mem?(p.blocked==='alles'?`<button class="btn sm" data-block="${esc(a.path)}" data-on="">Unblock program</button>`:`<button class="btn sm ${a.sev>1?'red':''}" data-block="${esc(a.path)}" data-on="1">Block program</button>`):''}${a.remote&&a.kind!=='gateway'?`<button class="btn sm ${a.sev>1?'red':''}" data-blockip="${esc(a.remote)}">Block address</button>`:''}${a.kind.startsWith('fw')?'<button class="btn sm" data-go="firewall">Open Firewall</button>':''}${a.kind==='listen'||a.kind==='inbound'?'<button class="btn sm" data-ports="1">Show open ports</button>':''}
   ${p?`<button class="btn sm" data-app="${esc(a.path)}">View program</button>${a.sev<3&&!p.trusted?`<button class="btn sm" data-trust="${esc(a.path)}">Trust this program</button>`:''}`:''}${a.read?'':`<button class="btn sm" data-read="${a.id}">Mark as read</button>`}</div>`}}):[{k:'none',c:'empty',h:'<h2>Nothing unusual</h2>Net Watch reports new programs, suspicious destinations, unusual uploads and firewall changes here.'}]);
};

/* ---------- Verlauf ---------- */
open.usage=async()=>{if(!$('#bars')){$('#v-usage').innerHTML='<h1>History</h1><div class="bar"><span class="seg" id="urange"></span><span class="key"><i></i>Download</span><span class="key"><i class="u"></i>Upload</span><span class="grow"></span><button class="btn" data-do="export-usage">Save as CSV</button></div><canvas id="bars"></canvas><div class="usage"><div><h2>Programs</h2><div id="uapps"></div></div><div><h2>Destinations</h2><div id="uhosts"></div></div></div>';
  const c=$('#bars');c.onmousemove=e=>{const u=S.udata;if(!u)return;const r=c.getBoundingClientRect(),i=Math.floor((e.clientX-r.left-62)/(r.width-62)*u.buckets.length),b=u.buckets[i];if(b&&i>=0)tip(`${bucket(b.t,u.daily,1)}<br>Download ${bytes(b.dn)}<br>Upload ${bytes(b.up)}`,e.clientX,e.clientY);else tip()};c.onmouseleave=()=>tip()}
  put($('#urange'),[[24,'24 hours'],[168,'7 days'],[720,'30 days']].map(([k,n])=>`<button data-range="${k}" aria-pressed="${S.usage===k}">${n}</button>`).join(''));
  const u=await run('usage',{hours:S.usage});if(!u||u===true)return;S.udata=u;S.uat=S.t;
  const list=(l,app)=>{const m=Math.max(1,...l.map(x=>x.dn+x.up));return l.slice(0,20).map(x=>`<div class="urow"><span class="el">${esc(app?(S.apps[x.key]?.name||x.name.split(/[\\/]/).pop()):x.name)}</span><span class="num soft">${bytes(x.dn+x.up)}</span><div class="meter"><i style="width:${(x.dn/m*98).toFixed(1)}%"></i><i class="u" style="width:${(x.up/m*98).toFixed(1)}%"></i></div></div>`).join('')||'<p class="soft">No measurements for this period yet.</p>'};
  put($('#uapps'),list(u.apps,true));put($('#uhosts'),list(u.hosts));bars()};
const bucket=(t,d,l)=>{const x=new Date(t*1000);return d?x.toLocaleDateString('en-GB',l?{weekday:'long',day:'numeric',month:'long'}:{day:'numeric',month:'numeric'}):x.getHours()+':00'+(l?' to '+(x.getHours()+1)%24+':00':'')};
function bars(){const u=S.udata,c=$('#bars');if(!u||!c.offsetWidth)return;const[x,W,H]=fit(c),n=u.buckets.length,L=62,top=nice(Math.max(1e6,...u.buckets.map(b=>b.dn+b.up))),k=(H-36)/top,bw=(W-L)/n,base=H-24,w=Math.min(34,bw-3);
  x.font='12px "Segoe UI",sans-serif';x.textBaseline='middle';for(const v of[0,top/2,top]){const y=Math.round(base-v*k)+.5;x.strokeStyle=css(v?'--hair':'--line');x.beginPath();x.moveTo(L,y);x.lineTo(W,y);x.stroke();x.fillStyle=css('--soft');x.textAlign='right';x.fillText(v?axis(v):'0',L-8,y)}
  u.buckets.forEach((b,i)=>{const X=L+i*bw+(bw-w)/2,d=b.dn*k,p=b.up*k;x.fillStyle=css('--dn');if(d>.5)x.fillRect(X,base-d,w,d);x.fillStyle=css('--up');if(p>.5)x.fillRect(X,base-d-p-(d>.5?2:0),w,p);
    const st=Math.ceil(52/bw);if((n-1-i)%st===0){x.fillStyle=css('--soft');x.textAlign='center';x.fillText(i===n-1?(u.daily?'today':'now'):bucket(b.t,u.daily),Math.min(W-16,X+w/2),H-8)}})}
views.usage=()=>{if(S.t-(S.uat||0)>=20)open.usage();else bars()};

/* ---------- Einstellungen ---------- */
open.settings=async()=>{
  const s=S.set,i=S.info,st=await run('status')||{};
  const sw=(k,t,d,on=s[k],dis)=>`<label class="set"><b>${t}</b><input type="checkbox" class="switch" data-set="${k}" ${on?'checked':''} ${dis?'disabled':''}><span class="soft">${d}</span></label>`;
  const se=(k,t,d,o)=>`<label class="set"><b>${t}</b><select class="field" data-set="${k}">${o.map(([v,n])=>`<option value="${esc(v)}" ${String(s[k])===String(v)?'selected':''}>${esc(n)}</option>`).join('')}</select><span class="soft">${d}</span></label>`;
  $('#v-settings').innerHTML=`<h1>Settings</h1><h2>General</h2>
  ${se('theme','Appearance','Automatic follows the Windows setting.',[['auto','Automatic'],['hell','Light'],['dunkel','Dark']])}
  ${sw('autostart','Start with Windows','Starts in the notification area at sign-in, without a User Account Control prompt.',st.autostart,!i.admin)}
  ${sw('tray','Keep monitoring when closed','The window disappears, and Net Watch stays active next to the clock.')}
  <h2>Alerts</h2>
  ${se('notify','Windows notifications','The list always shows every alert.',[['wichtig','Warnings and critical only'],['alles','Everything'],['aus','None']])}
  ${sw('alertNewApp','Report new programs','Reports every program that goes online for the first time.')}
  <label class="set"><b>Report uploads larger than</b><span><input class="field num" type="number" min="10" max="100000" data-set="uploadMb" value="${s.uploadMb}" style="width:92px"> MB</span><span class="soft">Per program within five minutes, and only if it is clearly more than before.</span></label>
  ${sw('blocklist','Check against blocklist',`Downloads the public “FireHOL Level 1” list of known attacker networks from GitHub once a day. Your connections are only compared on this PC.${s.blocklist&&st.threats?` Currently ${nf(st.threats)} networks, updated ${clock(st.threatAt)}.`:''}`)}
  <h2>Name lookup</h2>
  ${sw('reverseDns','Look up unknown addresses','Asks your DNS server for the name behind an IP address.')}
  ${sw('sniff','Read server names from TLS','Recognizes websites even in browsers with their own name lookup. Reads only the unencrypted start of a connection (IPv4, port 443), never its contents. Uses some CPU during fast downloads, and some virus scanners may flag it.',s.sniff,!i.sniffOK)}
  ${sw('loopback','Show connections within this PC','For example between a program and its local database.')}
  <h2>Data</h2>
  ${se('keepDays','Keep history for','Everything stays on this PC. Net Watch sends no usage data.',[[7,'7 days'],[31,'31 days'],[90,'90 days'],[365,'One year']])}
  <div class="set"><b>Data folder</b><button class="btn" data-open="">Open</button><span class="soft sel">${esc(i.dataDir)}</span></div>
  <div class="set"><b>Delete history</b><button class="btn red" data-do="wipe">Delete</button><span class="soft">Removes all measured data volumes. Alerts and rules stay.</span></div>
  <p class="soft" style="margin-top:20px">Net Watch ${esc(i.version)}. Keys: 1 to 8 switch sections, Space pauses the display, Ctrl+F searches.</p>`;
};
function theme(){const t=S.set.theme,d=t==='dunkel'||t!=='hell'&&matchMedia('(prefers-color-scheme:dark)').matches;if(d)document.documentElement.dataset.dark='1';else delete document.documentElement.dataset.dark;if(native())window.nwCall(0,'ui.dark',String(d))}
matchMedia('(prefers-color-scheme:dark)').addEventListener('change',()=>{theme();draw()});

/* ---------- Einzelheiten ---------- */
function closeDrawer(){S.drawer=null;$('#drawer').hidden=true}
function drawer(){
  const d=S.drawer,b=$('#drawer');if(!d)return;b.hidden=false;let h='';
  if(d.conn){const c=S.conns.find(x=>x.id===d.conn)||d.last;if(!c)return closeDrawer();d.last=c;const a=appOf(c.app),gone=!S.conns.some(x=>x.id===d.conn)||c.x;
    h=`<header><h2>${esc(target(c))}</h2><button class="btn sm" data-do="close">Close</button></header>${c.bad?'<span class="tag crit">On the blocklist</span>':''}<p>${c.bc?`This device announces itself to the whole home network, and ${esc(a.name)} is listening`:c.in?`${esc(a.name)} was contacted from here`:`${esc(a.name)} opened this connection`}${c.use?`. Purpose: ${esc(c.use)}`:''}.</p>
    <dl><dt>Status</dt><dd>${gone?'Ended':STATE[c.st]||esc(c.st)}</dd><dt>Provider</dt><dd>${esc(place(c))}${c.asn?` (AS${c.asn})`:''}</dd>${c.cc?`<dt>Country</dt><dd>${esc(country(c.cc))}</dd>`:''}<dt>IP address</dt><dd>${esc(c.r)}</dd><dt>Port</dt><dd>${c.rp} (${c.p}), local ${c.lp}</dd><dt>Name from</dt><dd>${{dns:'DNS answer',sni:'TLS handshake',ptr:'reverse lookup',router:'router detected',mac:'hardware address'}[c.src]||'unknown'}</dd>
    <dt>Received</dt><dd class="num">${bytes(c.dn)}, now ${rate(c.rd)}</dd><dt>Sent</dt><dd class="num">${bytes(c.up)}, now ${rate(c.ru)}</dd><dt>Open since</dt><dd>${clock(c.t)} (${ago(c.t)})</dd><dt>Process</dt><dd>${esc(a.exe)}, PID ${c.pid}</dd></dl>
    <div class="acts"><button class="btn red" data-blockip="${esc(c.r)}" data-host="${esc(c.host||'')}">Block this destination</button>${c.asn?`<button class="btn" data-org="${c.asn}" data-name="${esc(c.org)}">Block all servers of ${esc(c.org)}…</button>`:''}${a.path?`<button class="btn" data-rulefor="${esc(c.id)}">Customize a rule for this connection…</button>`:''}${!gone&&c.p==='TCP'?`<button class="btn" data-cut="${esc(c.id)}">Close connection</button>`:''}<button class="btn" data-app="${esc(c.app)}">View ${esc(a.name)}</button><button class="btn" data-copy="${esc(c.r)}">Copy IP address</button></div>`;
  }else{const a=appOf(d.app),cs=S.conns.filter(c=>c.app===d.app&&!c.x),tg={};for(const c of cs){const t=tg[target(c)]||(tg[target(c)]={c,v:0});t.v+=c.dn+c.up}
    h=`<header>${icon(a)}<h2>${esc(a.name)}</h2><button class="btn sm" data-do="close">Close</button></header><span class="tag ${SIG[a.signed][1]}">${a.path?SIG[a.signed][0]:'Windows'}</span> ${a.blocked?`<span class="tag crit">${a.blocked==='alles'?'Blocked':'Partly blocked'}</span>`:''} ${a.trusted?'<span class="tag good">Trusted</span>':''}
    <dl><dt>Publisher</dt><dd>${esc(a.company||'not stated')}</dd><dt>File</dt><dd>${esc(a.path||a.exe)}</dd>${a.svc?`<dt>Services</dt><dd>${esc(a.svc.join(', '))}</dd>`:''}<dt>Processes</dt><dd>${a.pids.join(', ')||'none active'}</dd>${a.first?`<dt>First seen</dt><dd>${clock(a.first)}</dd>`:''}<dt>Received</dt><dd class="num">${bytes(a.dn)}, now ${rate(a.rd)}</dd><dt>Sent</dt><dd class="num">${bytes(a.up)}, now ${rate(a.ru)}</dd></dl>${spark(a.spark,364,44)}
    <div class="acts">${a.path?`<button class="btn ${a.blocked?'':'red'}" data-block="${esc(a.key)}" data-on="${a.blocked?'':1}">${a.blocked?'Unblock network access':'Block network access'}</button><button class="btn" data-ruleapp="${esc(a.path)}">Create a custom rule…</button><button class="btn" data-open="${esc(a.path)}">Show file in Explorer</button>`:''}<button class="btn" data-trust="${esc(a.key)}" data-off="${a.trusted?1:''}">${a.trusted?'Stop trusting':'Trust and stop alerting'}</button>${a.path&&a.pids.length===1?`<button class="btn red" data-kill="${a.pids[0]}">End process…</button>`:''}</div>
    <h3>${plural(Object.keys(tg).length,'destination','destinations')}</h3>${Object.entries(tg).sort((x,y)=>y[1].v-x[1].v).slice(0,25).map(([n,t])=>`<div class="row" role="button" tabindex="0" data-conn="${esc(t.c.id)}" style="--c:1fr auto"><div><span class="el">${esc(n)}</span><span class="sub el">${esc(place(t.c))}</span></div><span class="num soft">${bytes(t.v)}</span></div>`).join('')}`}
  if(b._h!==h){const y=b.scrollTop;b.innerHTML=h;b._h=h;b.scrollTop=y}
}

/* ---------- Hinweise ---------- */
function toast(t,c='',act){const e=document.createElement('div');e.className='toast '+c;e.innerHTML=`<span>${esc(t)}</span>${act?`<button>${esc(act[0])}</button>`:''}`;if(act)$('button',e).onclick=()=>{e.remove();act[1]()};$('#toasts').append(e);setTimeout(()=>e.remove(),c==='err'?9000:6500)}
function tip(h,x,y){const t=$('#tip');if(!h){t.hidden=true;return}t.innerHTML=h;t.hidden=false;const r=t.getBoundingClientRect();t.style.left=Math.min(innerWidth-r.width-8,x+14)+'px';t.style.top=Math.min(innerHeight-r.height-8,y+16)+'px'}
function ask(title,text,ok,cls='pri'){return new Promise(res=>{const d=$('#dialog');d.innerHTML=`<h2>${esc(title)}</h2><p>${esc(text)}</p><div class="acts"><button class="btn" value="">Cancel</button><button class="btn ${cls}" value="1">${esc(ok)}</button></div>`;d.onclose=()=>res(d.returnValue==='1');d.returnValue='';$$('button',d).forEach(b=>b.onclick=()=>d.close(b.value));d.showModal()})}

/* ---------- Aktionen ---------- */
async function blockApp(k,on){const a=appOf(k);
  if(on&&/\\svchost\.exe$/i.test(a.path)&&!await ask('Block Windows services?','This file runs many Windows services. Updates, name lookup and often the whole internet will stop working.','Block anyway','red'))return;
  const r=await run('fw.blockApp',{key:k,on});if(r!==null){toast(on?`${a.name} is blocked.`:`${a.name} can use the network again.`,'',['Undo',()=>blockApp(k,!on)]);loadFw()}}
async function addRule(q,msg){const r=await run('fw.add',{rule:q});if(r!==null){toast(msg||'Rule created.','',['Undo',async()=>{for(const n of r)await run('fw.delete',{key:n});toast('Rule removed.');loadFw()}]);loadFw()}return r}
async function lock(){if(S.tick.lock){if(await run('fw.lock',{on:false},'Lockdown lifted.')!==null)S.tick.lock=false}
  else if(await ask('Block everything?','No program will be able to send or receive, not even on the home network. Running downloads and calls will drop. The lockdown stays active after a restart until you lift it here.','Block everything','red'))if(await run('fw.lock',{on:true},'Everything is blocked.')!==null)S.tick.lock=true;nav();banner()}
const DO={lock,ended(){S.conn.ended=!S.conn.ended;views.conns()},pause(){S.paused=!S.paused;banner();draw()},hidewarn(){S.hideWarn=true;banner()},close:closeDrawer,
  async 'export-conns'(){const f=await run('export',{kind:'conns'});if(f)toast('Saved: '+f,'',['Show',()=>run('open',{path:f})])},
  async 'export-usage'(){const f=await run('export',{kind:'usage',hours:S.usage});if(f)toast('Saved: '+f,'',['Show',()=>run('open',{path:f})])},
  async fwbackup(){const f=await run('fw.backup');if(f)toast('Rules backed up: '+f,'',['Show',()=>run('open',{path:f})])},
  applist(){S.ruleCustom=false;S.rule.app='';ruleEditor()},resetrule(){S.rule=RULE0();S.ruleCustom=false;ruleEditor()},
  async addrule(){const q=ruleReq();if(await addRule(q)!==null){S.rule=RULE0();S.rulef='mine';S.fwtab='regeln';views.firewall()}},
  readall(){run('alerts.read',{})},async clearalerts(){if(await ask('Clear the list?','All alerts will be deleted. Rules and history stay.','Clear','red'))run('alerts.clear')},
  async wipe(){if(await ask('Delete history?','All measured data volumes will be deleted. This cannot be undone.','Delete','red'))run('wipe',{},'History deleted.')}};
document.addEventListener('click',async e=>{
  const t=e.target.closest('button,[role=button],.land.on,[data-do]');if(!t||t.closest('dialog')||t.closest('.toast'))return;const d=t.dataset;
  if(d.do==='audit')return;
  if(t.id==='lock'||d.do==='lock')return lock();
  if(d.do)return DO[d.do]&&DO[d.do]();
  if(d.go)return go(d.go);
  if('block'in d)return blockApp(d.block,!!d.on);
  if(d.blockip){let l=[d.blockip];if(d.host){const m=await run('host.ips',{host:d.host});if(Array.isArray(m)&&m.length)l=[...new Set([d.blockip,...m])]}
    return addRule({name:`Block ${d.host||d.blockip}`,block:true,dir:'both',where:'addr',addrs:l},`${d.host||d.blockip} is blocked${l.length>1?` (${l.length} addresses)`:''}.`)}
  if(d.org)return editRule({where:'org',asn:+d.org,orgName:d.name,dir:'both'});
  if(d.rulefor){const c=S.conns.find(x=>x.id===d.rulefor)||S.drawer?.last;return c&&editRule({app:appOf(c.app).path,where:'addr',addrs:c.r,proto:c.p,ports:String(c.in||c.bc?c.lp:c.rp),dir:c.in||c.bc?'in':'out',asn:c.asn||0,orgName:c.org||''})}
  if(d.ruleapp)return editRule({app:d.ruleapp,where:'internet'});
  if(d.allow){const a=JSON.parse(d.allow);return editRule({block:false,app:a.app,where:'addr',addrs:a.ip,dir:a.out?'out':'in',proto:/TCP|UDP/.test(a.proto)?a.proto:'',ports:/TCP|UDP/.test(a.proto)?String(a.port):''})}
  if(d.cut)return run('conn.close',{conn:d.cut},'Connection closed.');
  if(d.kill){if(await ask('End process?','Unsaved work in this program will be lost.','End process','red'))run('proc.kill',{pid:+d.kill},'Process ended.');return}
  if('trust'in d){await run('app.trust',{key:d.trust,on:!d.off},d.off?'Net Watch will alert you about this program again.':'Only critical alerts will be shown for this program.');return}
  if(d.copy){navigator.clipboard?.writeText(d.copy).then(()=>toast('Copied.'),()=>copyOld(d.copy))||copyOld(d.copy);return}
  if('open'in d)return run('open',{path:d.open});
  if(d.closeport)return addRule({name:`Close port ${d.closeport} ${d.proto}`,block:true,dir:'in',where:'any',proto:d.proto,ports:d.closeport},`Port ${d.closeport} is closed to other devices.`).then(()=>S.view==='firewall'&&FW.ports.draw());
  if(d.del){if(await ask('Delete rule?',d.del,'Delete','red')){await run('fw.delete',{key:d.del},'Rule deleted.');loadFw()}return}
  if(d.prof){await run('fw.profileOn',{profile:+d.prof},'Firewall turned on.');return loadFw()}
  if(d.tab){S.fwtab=d.tab;return views.firewall()}
  if('rf'in d){S.rulef=d.rf;return FW.regeln.draw()}
  if(d.tpl){S.rule={...RULE0(),...{off:{app:S.rule.app,dir:'both',where:'internet'},lan:{app:S.rule.app,where:'internet'},port:{block:false,dir:'in',where:'lan',proto:'TCP',ports:'8080'},addr:{dir:'both',where:'addr'}}[d.tpl]};return ruleEditor()}
  if(d.ports){S.fwtab='ports';return go('firewall')}
  if(d.read)return run('alerts.read',{id:+d.read});
  if(d.sev){S.sev=+d.sev;return views.alerts()}
  if(d.range){S.usage=+d.range;return open.usage()}
  if('scope'in d){S.conn.scope=d.scope;return views.conns()}
  if(d.bc){const o=S.conn.open;o[d.bc]=!o[d.bc];return views.conns()}
  if(d.sort){S.conn.sort=S.conn.sort===d.sort?'rate':d.sort;return views.conns()}
  if('cc'in d){S.cc=d.cc;return views.map()}
  if(d.search){S.conn.q=d.search;S.conn.group='';go('conns');$('#cq').value=d.search;return}
  if(d.target){if(d.target==='\n'){S.conn.q='';S.conn.scope='internet';S.conn.group='org';return go('conns')}if(d.target==='Home devices'){S.conn.q='';S.conn.group='app';S.conn.scope='lan';return go('conns')}S.conn.q=d.target;S.conn.group='app';S.conn.scope='';go('conns');return}
  if(d.app){S.drawer={app:d.app};return drawer()}
  if(d.conn){S.drawer={conn:d.conn};return drawer()}
});
function copyOld(t){const a=document.createElement('textarea');a.value=t;document.body.append(a);a.select();const ok=document.execCommand('copy');a.remove();toast(ok?'Copied.':'Copying is not possible.',ok?'':'err')}
document.addEventListener('change',async e=>{const t=e.target,d=t.dataset;
  if(d.rule){const r=await run('fw.toggle',{key:d.rule,on:t.checked},t.checked?'Rule turned on.':'Rule turned off.');if(r===null)t.checked=!t.checked;return loadFw()}
  if(d.do==='audit'){const r=await run('audit',{on:t.checked});if(r===null)t.checked=!t.checked;return FW.block.draw()}
  if(d.set){const k=d.set,v=t.type==='checkbox'?t.checked:['uploadMb','keepDays'].includes(k)?+t.value:t.value;
    if(k==='autostart'){if(await run('autostart',{on:v},v?'Net Watch will start with Windows.':'Autostart removed.')===null)t.checked=!v;return}
    const r=await run('settings',{settings:{[k]:v}});if(r&&r!==true){S.set=r;theme();if(k==='blocklist'||k==='uploadMb')open.settings()}else if(t.type==='checkbox')t.checked=!v}});
document.addEventListener('keydown',e=>{const f=/INPUT|SELECT|TEXTAREA/.test(e.target.tagName);
  if(e.key==='Escape')return closeDrawer();
  if((e.ctrlKey||e.metaKey)&&e.key==='f'){e.preventDefault();const q=$('#v-'+S.view+' input[type=search]');if(q)q.focus();else{go('conns');$('#cq').focus()}return}
  if((e.key==='Enter'||e.key===' ')&&e.target.getAttribute('role')==='button'){e.preventDefault();return e.target.click()}
  if(f||e.ctrlKey||e.altKey||$('#dialog').open)return;
  if(e.key>='1'&&e.key<='8')return go(NAV[e.key-1][0]);
  if(e.key===' '&&e.target.tagName!=='BUTTON'){e.preventDefault();DO.pause()}});
document.addEventListener('mouseover',e=>{const t=e.target.closest('[data-tip]');if(t&&t.dataset.tip)tip(esc(t.dataset.tip),e.clientX,e.clientY);else if(!e.target.closest('canvas'))tip()});

/* ---------- Takt ---------- */
function draw(){if(views[S.view])views[S.view]();if(S.drawer)drawer()}
let aRev=-1,fRev=-1;
window.__tick=t=>{
  S.series.push([t.dn,t.up]);if(S.series.length>600)S.series.shift();
  const fwCh=t.fwRev!==fRev,alCh=t.alertRev!==aRev;fRev=t.fwRev;aRev=t.alertRev;S.t=t.t;
  const c=t.conns,a=t.apps;delete t.conns;delete t.apps;S.tick=t;
  if(!S.paused||!S.conns.length){S.conns=c;S.apps=Object.fromEntries(a.map(x=>[x.key,x]))}
  nav();banner();loadIcons();
  if(alCh)loadAlerts();if(fwCh)loadFw();
  if(!S.paused&&!(S.view==='firewall'&&(S.fwtab==='neu'||S.fwtab==='regeln')))draw();
};
window.addEventListener('resize',()=>{if(S.view==='live')chart();if(S.view==='usage')bars()});
(async()=>{
  const i=await run('init')||{};S.info=i===true?{}:i;S.set=S.info.settings||{};S.series=S.info.series||[];theme();go('live');
  if(!native()){const p=async()=>{try{const r=await fetch('/tick');const t=await r.json();if(t.t!==S.t)window.__tick(t)}catch{}};setInterval(p,1000);p()}
})();
