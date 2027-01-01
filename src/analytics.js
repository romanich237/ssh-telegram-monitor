import { createHash } from 'node:crypto';
import { geoDetails } from './geo.js';

export const isAuth = e => ['success','failure'].includes(e.type);
const keyFor = (e,kind,value) => createHash('sha256').update(JSON.stringify([e.server||'',e.user,kind,value])).digest('hex');
function rememberLogin(state,e,kind,value,notify) {
  if(!value)return false;
  const key=keyFor(e,kind,value), known=Object.hasOwn(state.data.loginSeen,key);
  state.data.loginSeen[key]=Math.max(e.time,state.data.loginSeen[key]||0);
  return !known&&notify;
}
export function observeLogin(config,state,event,geoOnly=false,notify=true) {
  if(event.type!=='success')return;
  const fields=geoOnly?[['country','Страна',event.country,config.alertNewCountry]]:[
    ['ip','IP',event.ip,config.alertNewIP],['key','SSH-ключ',event.fingerprint,config.alertNewKey]
  ];
  const changes=fields.filter(([kind,,value,enabled])=>rememberLogin(state,event,kind,value,notify&&enabled));
  if(changes.length)state.enqueue('security','🆕 Первый замеченный SSH-вход\nСервер: '+config.server+'\nПользователь: '+event.user+'\n'+changes.map(([,label,value])=>label+': '+value).join('\n'));
}
export function seedLogins(config,state) {
  if(state.data.loginBaseline)return;
  for(const e of state.data.history.filter(e=>isAuth(e)&&!e.agentId&&(!e.server||e.server===config.server))) {
    e.server ||= config.server;
    observeLogin(config,state,e,false,false);observeLogin(config,state,e,true,false);
  }
  state.data.loginBaseline=true;
}
export function recordAuth(config,state,event) {
  event.server=config.server;
  event.authId=crypto.randomUUID();
  if(config.ipinfoToken)event.geoPending=true;
  if(config.mode==='agent')event.syncPending=true;
  observeLogin(config,state,event);
}
export async function enrichAuth(config,state,lookup=geoDetails) {
  const rows=state.data.history.filter(e=>e.geoPending).slice(0,20);
  if(!rows.length)return;
  for(let i=0;i<rows.length;i+=4)await Promise.all(rows.slice(i,i+4).map(async e=>{
    const details=config.ipinfoToken?await lookup(e.ip,config):{};
    if(!state.data.history.includes(e))return;
    if(details.country&&config.ipinfoShowLocation!==false)e.country=details.country;
    if(details.provider)e.provider=details.provider;
    if(details.asn)e.asn=details.asn;
    if(!e.agentId)observeLogin(config,state,e,true);
    delete e.geoPending;
  }));
  await state.save();
}
export const csvCell=v=>'"'+String(v??'').replace(/^[\s\u0000-\u001f]*[=+@-]/,"'$&").replaceAll('"','""')+'"';
const day=e=>new Date(e.time).toISOString().slice(0,10);
export const serverKey=e=>e.agentId?'agent:'+e.agentId:'local';
export function selectAuth(history,days=7,server='all',now=Date.now()) {
  const start=new Date(now);start.setUTCHours(0,0,0,0);start.setUTCDate(start.getUTCDate()-days+1);
  return history.filter(e=>isAuth(e)&&e.time>=start.getTime()&&e.time<=now&&(server==='all'||serverKey(e)===server));
}
export function groups(events,keys) {
  const map=new Map();
  for(const e of events) {
    const values=keys.map(k=>k(e)||'—'),key=JSON.stringify(values);
    if(!map.has(key))map.set(key,{values,success:0,failure:0});
    map.get(key)[e.type]++;
  }
  return [...map.values()].sort((a,b)=>b.success+b.failure-a.success-a.failure);
}
export function statsText(events,days,now=Date.now()) {
  const totals=groups(events,[()=> 'all'])[0]||{success:0,failure:0};
  const each=groups(events,[day]),max=Math.max(1,...each.flatMap(e=>[e.success,e.failure]));
  const bar=n=>n?'█'.repeat(Math.max(1,Math.round(n/max*12))):'—';
  const lines=[];
  for(let n=days-1;n>=0;n--) {
    const date=new Date(now-n*86400000).toISOString().slice(0,10), row=each.find(e=>e.values[0]===date)||{success:0,failure:0};
    lines.push(date.slice(5)+'  ✅ '+bar(row.success)+' '+row.success+'  ❌ '+bar(row.failure)+' '+row.failure);
  }
  const top=(title,key)=>title+'\n'+(groups(events,[key]).slice(0,5).map(e=>e.values[0]+' · ✅ '+e.success+' / ❌ '+e.failure).join('\n')||'—');
  return ['📊 SSH за '+days+' дн. (UTC)','✅ '+totals.success+' / ❌ '+totals.failure,lines.join('\n'),top('Серверы',e=>e.agentId?e.agentId+' · '+e.server:e.server||'Локальный'),top('IP',e=>e.ip),top('Страны',e=>e.country),top('Провайдеры / ASN',e=>[e.asn,e.provider].filter(Boolean).join(' ')),'По сохранённым событиям; — = неизвестно.'].join('\n\n');
}
export function statsCSV(events) {
  return '\uFEFFdate,server_id,server,ip,country,asn,provider,success,failure\r\n'+groups(events,[day,serverKey,e=>e.server,e=>e.ip,e=>e.country,e=>e.asn,e=>e.provider]).map(e=>[...e.values,e.success,e.failure].map(csvCell).join(',')).join('\r\n');
}
