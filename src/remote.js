import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import { createHmac,timingSafeEqual } from 'node:crypto';
import { resources } from './monitoring.js';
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
      } else if(data.type==='event') {
        if(typeof data.id!=='string'||! /^[0-9a-f-]{36}$/.test(data.id)||typeof data.text!=='string'||data.text.length>4000||!['success','failure','session','2fa','general','sudo','sftp','security'].includes(data.kind))return end(400);
        const key='remote:'+data.agent+':'+data.id;
        if(!Object.hasOwn(d.seen,key)) {
          state.enqueue(data.kind,'🌐 '+data.agent+' · '+data.server+'\n'+data.text,null,normalizeIP(data.ip));
          state.remember(key,now);
          d.stats.remote=(d.stats.remote||0)+1;
          d.history.push({type:data.kind,user:'—',ip:normalizeIP(data.ip),server:data.agent,time:now,summary:data.text.slice(0,300)});
          if(d.history.length>10000)d.history.shift();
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
