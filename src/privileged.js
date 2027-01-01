// Отдельная локальная служба с root-правами. Протокол содержит только разрешённые операции.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { loadConfig } from './config.js';
import { createState } from './state.js';
import { createUser,deleteUser,lockPassword,keys,fail2ban,reloadService,terminateSession } from './system.js';

if(process.getuid()!==0)throw new Error('Привилегированная служба должна работать от root');
const config=loadConfig({...process.env,USE_PRIVILEGED_HELPER:'false'});
const state=createState(config.stateDir,{databaseType:'sqlite'});
const socket=config.helperSocket;
if(!path.isAbsolute(socket))throw new Error('Некорректный путь сокета');
const dir=fs.lstatSync(path.dirname(socket));
if(!dir.isDirectory()||dir.uid!==0||(dir.mode&0o022))throw new Error('Небезопасный каталог IPC');
try{if(!fs.lstatSync(socket).isSocket())throw new Error('Не сокет');fs.unlinkSync(socket);}catch(e){if(e.code!=='ENOENT')throw e;}
const ops={
  createUser:args=>createUser(config,state,...args),
  deleteUser:args=>deleteUser(config,state,...args),
  lockPassword:args=>lockPassword(config,state,...args),
  keys:args=>keys(config,state,...args),
  fail2ban:args=>fail2ban(config,...args),
  reloadService:args=>reloadService(config,...args),
  terminateSession:args=>config.systemAdmin&&terminateSession(args[0])
};
let queue=Promise.resolve();
const server=net.createServer(client=>{
  let body='',received=false;
  client.on('error',()=>{});
  client.setTimeout(15000,()=>client.destroy());
  client.on('data',chunk=>{
    if(received)return;
    body+=chunk;if(body.length>20000)return client.destroy();
    if(!body.includes('\n'))return;
    received=true;
    queue=queue.then(async()=>{
      if(client.destroyed)return;
      let operation='';
      try{
        const req=JSON.parse(body);
        operation=req.operation;
        if(!Object.hasOwn(ops,operation)||!Array.isArray(req.args)||req.args.length>3)throw new Error('Недопустимая операция');
        if(operation==='terminateSession'&&(!req.args[0]||typeof req.args[0]!=='object'))throw new Error('Некорректная сессия');
        if(operation!=='terminateSession'&&req.args.some(x=>typeof x!=='string'))throw new Error('Некорректные параметры');
        const result=await ops[operation](req.args);state.audit(operation,'success');await state.save();client.end(JSON.stringify({ok:true,result})+'\n');
      }catch{state.audit(operation||'unknown','error');await state.save();client.end(JSON.stringify({ok:false,error:'Привилегированная операция не выполнена'})+'\n');}
    }).catch(()=>client.destroy());
  });
});
server.maxConnections=32;
server.listen(socket,()=>{fs.chownSync(socket,0,dir.gid);fs.chmodSync(socket,0o660);});
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>server.close(()=>{state.close();process.exit(0);}));
