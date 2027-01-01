import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import { createHmac,timingSafeEqual } from 'node:crypto';
import { resources } from './monitoring.js';
import { isAuth } from './analytics.js';
import { normalizeIP } from './ip.js';

const signature=(secret,ts,body)=>createHmac('sha256',secret).update(ts+'\n'+body).digest('hex');
const validId=id=>typeof id==='string'&&/^[a-zA-Z0-9_-]{1,48}$/.test(id);
export function remoteSecrets(value) {
  const result=new Map();
  for(const entry of value.split(',').filter(Boolean)) {
    const index=entry.indexOf(':'); const id=entry.slice(0,index),secret=entry.slice(index+1);
    if(!validId(id)||secret.length<32||result.has(id))throw new Error('Некорректный AGENT_SECRETS');
    result.set(id,secret);
  }
  return result;
}
export async function publish(config, payload) {
  const body=JSON.stringify({...payload,agent:config.agentId,server:config.server});
  const ts=String(Date.now());
  const url=new URL('/v1/events',config.hubUrl);
  const response=await fetch(url,{method:'POST',redirect:'error',headers:{'Content-Type':'application/json','X-Timestamp':ts,'X-Signature':signature(config.agentSecret,ts,body)},body,signal:AbortSignal.timeout(10000)});
  if(!response.ok)throw Object.assign(new Error('Hub HTTP '+response.status),{code:response.status});
}
export function startHub(config,state) {
  const secrets=remoteSecrets(config.agentSecrets);
  const limits=new Map();
  const handler=async(req,res)=>{
    const end=(code)=>{res.writeHead(code,{'Content-Type':'text/plain'});res.end()};
    if(req.method!=='POST'||req.url!=='/v1/events')return end(404);
    const ts=req.headers['x-timestamp'],sig=req.headers['x-signature'];
    if(typeof ts!=='string'||!/^\d{13}$/.test(ts)||Math.abs(Date.now()-Number(ts))>60000||typeof sig!=='string'||! /^[0-9a-f]{64}$/.test(sig))return end(401);
    let body='',size=0;const chunks=[];
    try {
      for await(const chunk of req) {size+=chunk.length;if(size>32768){req.destroy();return;}chunks.push(chunk);}
      body=Buffer.concat(chunks).toString('utf8');const data=JSON.parse(body);
      const secret=secrets.get(data.agent);
      if(!secret||!timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(secret,ts,body),'hex')))return end(401);
      const now=Date.now(); let rate=limits.get(data.agent);
      if(!rate||now-rate.since>60000){rate={since:now,count:0};limits.set(data.agent,rate);}
      if(++rate.count>180)return end(429);
      const d=state.data;
      if(typeof data.server!=='string'||data.server.length>150||/[\r\n]/.test(data.server))return end(400);
      // Хаб принимает только события и метрики, не удалённые команды и не кнопки.
      if(data.type==='heartbeat') {
        if(!data.status||typeof data.status!=='object')return end(400);
        Object.defineProperty(d.remote,data.agent,{value:{name:data.server,lastSeen:now,status:JSON.stringify(data.status).slice(0,2000)},enumerable:true,writable:true,configurable:true});
      } else if(data.type==='auth') {
        if(!Array.isArray(data.rows)||!data.rows.length||data.rows.length>30)return end(400);
        const clean=v=>typeof v==='string'&&!/[\u0000-\u001f\u007f]/.test(v)&&v.length<=150?v:'';
        const rows=[];
        for(const e of data.rows) {
          if(!e||!isAuth(e)||typeof e.authId!=='string'||! /^[0-9a-f-]{36}$/.test(e.authId)||!Number.isSafeInteger(e.time)||e.time>now+60000||!normalizeIP(e.ip)||!clean(e.user))return end(400);
          if(e.time<now-(config.retentionDays||30)*86400000)continue;
          rows.push({authId:e.authId,type:e.type,time:e.time,user:clean(e.user),ip:normalizeIP(e.ip),method:clean(e.method),server:data.server,agentId:data.agent,country:clean(e.country),asn:clean(e.asn),provider:clean(e.provider),...(config.ipinfoToken&&!e.country&&!e.provider?{geoPending:true}:{})});
        }
        for(const e of rows) {
          const key='auth:'+data.agent+':'+e.authId;
          if(Object.hasOwn(d.seen,key)||d.history.some(x=>x.agentId===data.agent&&x.authId===e.authId))continue;
          state.remember(key,now);d.history.push(e);
          if(d.history.length>10000)d.history.shift();
        }
      } else if(data.type==='event') {
        if(typeof data.id!=='string'||! /^[0-9a-f-]{36}$/.test(data.id)||typeof data.text!=='string'||data.text.length>4000||!['success','failure','session','2fa','general','sudo','sftp','security'].includes(data.kind))return end(400);
        const key='remote:'+data.agent+':'+data.id;
        if(!Object.hasOwn(d.seen,key)) {
          state.enqueue(data.kind,'🌐 '+data.agent+' · '+data.server+'\n'+data.text,null,normalizeIP(data.ip));
          state.remember(key,now);
          d.stats.remote=(d.stats.remote||0)+1;
          if(!data.structuredAuth||!['success','failure'].includes(data.kind)){
            d.history.push({type:data.kind,user:'—',ip:normalizeIP(data.ip),server:data.server,agentId:data.agent,time:now,summary:data.text.slice(0,300)});
            if(d.history.length>10000)d.history.shift();
          }
        }
      } else return end(400);
      await state.save(); return end(204);
    } catch {if(!res.headersSent)end(400);}
  };
  const server=config.tlsCert?https.createServer({cert:fs.readFileSync(config.tlsCert),key:fs.readFileSync(config.tlsKey)},handler):http.createServer(handler);
  server.requestTimeout=15000;server.headersTimeout=5000;server.maxConnections=100;
  server.listen(config.hubPort,config.hubHost);
  return server;
}
export function agentStatus(config,state) {
  const r=resources(config);
  return {uptime:r.uptime,load:r.load,memory:r.memory,freeMemory:r.freeMemory,disk:r.disk,sessions:Object.keys(state.data.sessions).length,queue:state.data.outbox.length,stats:state.data.stats};
}

// Отправка событий авторизации не зависит от группировки Telegram-уведомлений.
export async function syncAuth(config,state) {
  const rows=state.data.history.filter(e=>e.syncPending&&!e.geoPending).slice(0,30);
  if(!rows.length)return;
  await publish(config,{type:'auth',rows:rows.map(({authId,type,time,user,ip,method,country,asn,provider})=>({authId,type,time,user,ip,method,country,asn,provider}))});
  for(const row of rows)delete row.syncPending;
  await state.save();
}
