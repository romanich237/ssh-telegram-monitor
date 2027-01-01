import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { users } from './system.js';

export function resources(config) {
  let disk=null;
  try {const d=fs.statfsSync(config.diskPath); disk={total:d.blocks*d.bsize,free:d.bavail*d.bsize};} catch {}
  return { uptime:os.uptime(),load:os.loadavg(),cores:os.cpus().length,memory:os.totalmem(),freeMemory:os.freemem(),disk };
}
function inspect(file) {
  try {
    const stat=fs.lstatSync(file);
    if(!stat.isFile()||stat.size>1024*1024)return 'unavailable';
    const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    try {const s=fs.fstatSync(fd);if(!s.isFile()||s.size>1024*1024)return 'unavailable';return createHash('sha256').update(fs.readFileSync(fd)).digest('hex')+':'+s.uid+':'+s.mode;} finally {fs.closeSync(fd);}
  } catch(error) {return error.code==='ENOENT'?'missing':'unavailable';}
}
export function watchSecurity(config,state) {
  if(!config.watchFiles&&!config.watchSSHConfig)return;
  const files=config.watchSSHConfig||config.watchFiles?['/etc/ssh/sshd_config','/etc/pam.d/sshd']:[];
  let directoryOK=true;
  try {for(const name of fs.readdirSync('/etc/ssh/sshd_config.d').filter(n=>n.endsWith('.conf')))files.push(path.join('/etc/ssh/sshd_config.d',name));} catch(error) {directoryOK=error.code==='ENOENT';}
  if(config.watchFiles)for(const user of users().filter(u=>u.uid===0||config.managedUsers.includes(u.name)||state.data.managedUsers.includes(u.name))) files.push(path.join(user.home,'.ssh','authorized_keys'));
  const d=state.data;
  const next=Object.fromEntries(files.map(file=>[file,inspect(file)]));
  if(!directoryOK)for(const [file,value] of Object.entries(d.securityFiles))if(file.startsWith('/etc/ssh/sshd_config.d/'))next[file]??=value;
  for(const file of Object.keys(next))if(next[file]==='unavailable'&&Object.hasOwn(d.securityFiles,file))next[file]=d.securityFiles[file];
  if(Object.keys(d.securityFiles).length) {
    for(const file of new Set([...Object.keys(next),...Object.keys(d.securityFiles)])) {
      if((config.watchFiles||!file.endsWith('/authorized_keys')) && next[file]!==d.securityFiles[file] && next[file]!=='unavailable' && d.securityFiles[file]!=='unavailable') {
        d.stats.security++; state.enqueue('security','⚠️ Изменён файл SSH\nСервер: '+config.server+'\nФайл: '+file);
        state.audit('ssh-file','changed',file);
      }
    }
  }
  d.securityFiles=next;
}
export function flushIncidents(config,state,now=Date.now()) {
  for(const [key,incident] of Object.entries(state.data.incidents)) {
    if(now-incident.since<config.failureSummarySeconds*1000)continue;
    if(incident.count>1)state.enqueue('failure','⚠️ Повторные ошибки SSH\nСервер: '+config.server+'\nIP: '+incident.ip+'\nДополнительных попыток: '+(incident.count-1)+'\nПользователи: '+incident.users.join(', '),null,incident.ip);
    delete state.data.incidents[key];
  }
}
export function dailyReport(config,state,now=new Date()) {
  const day=now.toISOString().slice(0,10);
  if(!config.dailyReport||now.getUTCHours()<config.reportHour||state.data.lastReport===day)return;
  const cutoff=now.getTime()-86400000;
  const stats=state.data.history.filter(x=>x.time>=cutoff).reduce((a,e)=>(a[e.type]=(a[e.type]||0)+1,a),{});
  state.enqueue('general','📊 Отчёт за 24 часа (UTC)\nСервер: '+config.server+'\nУспешные: '+(stats.success||0)+'\nОшибки: '+(stats.failure||0)+'\nЗавершённые: '+(stats.session||0)+'\nБлокировки: '+Object.keys(state.data.blocks).length+'\nОчередь: '+state.data.outbox.length+'\nДиск/память: '+Math.round((1-resources(config).freeMemory/resources(config).memory)*100)+'% RAM');
  state.data.lastReport=day;
}


// Снимок локальных учётных записей без чтения /etc/shadow и без передачи содержимого sudoers.
export function accountSnapshot(passwd,group,sudo={}) {
  const groups=group.trim().split('\n').map(line=>line.split(':')).filter(x=>x.length===4);
  return {users:Object.fromEntries(passwd.trim().split('\n').map(line=>line.split(':')).filter(x=>x.length===7).map(([name,,uid,gid,,,shell])=>[
    name,{uid,gid,shell,groups:groups.filter(g=>g[2]===gid||g[3].split(',').includes(name)).map(g=>g[0]+':'+g[2]).sort()}
  ])),sudo};
}
export function compareAccounts(config,state,next) {
  const old=state.data.accounts;
  if(old) {
    for(const name of new Set([...Object.keys(old.users),...Object.keys(next.users)])) {
      const a=Object.hasOwn(old.users,name)?old.users[name]:null,b=Object.hasOwn(next.users,name)?next.users[name]:null;
      const change=!a?'Создан пользователь':!b?'Удалён пользователь':JSON.stringify(a)!==JSON.stringify(b)?'Изменены UID, группы или оболочка':null;
      if(change)state.enqueue('security','⚠️ '+change+'\nСервер: '+config.server+'\nПользователь: '+name+(a&&b?'\nГруппы: '+a.groups.join(', ')+' → '+b.groups.join(', ')+'\nUID/GID: '+a.uid+'/'+a.gid+' → '+b.uid+'/'+b.gid:''));
    }
    for(const file of new Set([...Object.keys(old.sudo),...Object.keys(next.sudo)])) {
      if(next.sudo[file]==='unavailable'){next.sudo[file]=old.sudo[file]||'unavailable';continue;}
      if(old.sudo[file]!=='unavailable'&&old.sudo[file]!==next.sudo[file])state.enqueue('security','⚠️ Изменена конфигурация sudo\nСервер: '+config.server+'\nФайл: '+file);
    }
  }
  state.data.accounts=next;
}
export function watchAccounts(config,state) {
  if(!config.watchAccounts)return;
  try {
    const sudo={'/etc/sudoers':inspect('/etc/sudoers')};
    try {for(const name of fs.readdirSync('/etc/sudoers.d').filter(n=>!n.includes('.')&&!n.endsWith('~')))sudo[path.join('/etc/sudoers.d',name)]=inspect(path.join('/etc/sudoers.d',name));}
    catch(error){if(error.code!=='ENOENT')for(const [file,value] of Object.entries(state.data.accounts?.sudo||{}))if(file.startsWith('/etc/sudoers.d/'))sudo[file]=value;}
    compareAccounts(config,state,accountSnapshot(fs.readFileSync('/etc/passwd','utf8'),fs.readFileSync('/etc/group','utf8'),sudo));
  }catch(error){console.warn('Снимок пользователей недоступен:',error.code||error.message);}
}
const exec=promisify(execFile);
const cmdOptions={timeout:15000,maxBuffer:2*1024*1024,env:{PATH:'/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL:'C'}};
export function checkBoot(config,state,bootId) {
  const old=state.data.health.bootId;
  if(config.alertReboot&&old&&old!==bootId)state.enqueue('general','🔄 Сервер перезагрузился\nСервер: '+config.server);
  state.data.health.bootId=bootId;
}
export function transition(config,state,key,bad,message,good,confirm=2) {
  const h=state.data.health;
  const item=Object.hasOwn(h,key)?h[key]:{active:false,count:0};
  item.count=bad?(item.count||0)+1:0;
  if(bad&&!item.active&&item.count>=confirm){item.active=true;state.enqueue('general',message);}
  if(!bad&&item.active){item.active=false;state.enqueue('general',good);}
  Object.defineProperty(h,key,{value:item,writable:true,configurable:true,enumerable:true});
}
export function monitorAgents(config,state,now=Date.now()) {
  if(config.mode!=='hub'||!config.alertAgentOffline)return;
  const ids=config.agentSecrets.split(',').map(s=>s.split(':')[0]);
  for(const id of ids) {
    if(!id)continue;
    const r=Object.hasOwn(state.data.remote,id)?state.data.remote[id]:null;
    const key='agent:'+id;
    const since=state.data.health['agentStart:'+id]??now;
    state.data.health['agentStart:'+id]=since;
    const bad=now-(r?.lastSeen??since)>config.agentTimeout;
    transition(config,state,key,bad,'🔴 Нет связи с агентом '+id,'🟢 Восстановлена связь с агентом '+id,1);
  }
}
function cpuSnapshot() {
  const times=os.cpus().map(c=>c.times);
  return times.reduce((a,t)=>({idle:a.idle+t.idle,total:a.total+Object.values(t).reduce((x,y)=>x+y,0)}),{idle:0,total:0});
}
export function cpuPercent(previous,current) {
  const elapsed=current.total-previous.total;
  return elapsed>0?Math.max(0,Math.min(100,100*(1-(current.idle-previous.idle)/elapsed))):null;
}
export function securityPackages(output) {
  return [...new Set(output.split('\n').filter(line=>/^Inst\s/.test(line)&&/\([^)]*(?:-security|Debian-Security)[^)]*\)/i.test(line)).map(line=>line.split(/\s+/)[1]))].sort();
}
export function createHealthMonitor(config,state) {
  let prev=cpuSnapshot();
  return async()=>{
    const r=resources(config),current=cpuSnapshot(),cpu=cpuPercent(prev,current);prev=current;
    let available=r.freeMemory;
    try{const m=fs.readFileSync('/proc/meminfo','utf8').match(/^MemAvailable:\s+(\d+) kB/m);if(m)available=Number(m[1])*1024;}catch{}
    const list=[['cpu',config.cpuAlert,cpu,'CPU'],['memory',config.memoryAlert,100*(1-available/r.memory),'RAM'],['disk',config.diskAlert,r.disk?.total?100*(1-r.disk.free/r.disk.total):null,'Диск '+config.diskPath]];
    for(const [key,limit,value,label] of list)if(limit&&Number.isFinite(value)){
      const active=state.data.health['resource:'+key]?.active;
      transition(config,state,'resource:'+key,value>=(active?Math.max(1,limit-5):limit),'⚠️ '+label+': '+Math.round(value)+'% · '+config.server,'✅ '+label+': нагрузка нормализовалась · '+config.server);
    }
    await Promise.all(config.monitoredServices.map(async name=>{
      try {
        const {stdout}=await exec('systemctl',['show','--property=LoadState,ActiveState','--',name],cmdOptions);
        const info=Object.fromEntries(stdout.trim().split('\n').map(l=>l.split('=')));
        if(!info.ActiveState)return;
        transition(config,state,'service:'+name,!['active','reloading'].includes(info.ActiveState),'⚠️ Служба '+name+' неактивна ('+info.ActiveState+') · '+config.server,'✅ Служба '+name+' снова активна · '+config.server);
      }catch{}
    }));
    monitorAgents(config,state);
    const now=Date.now();
    if(config.securityUpdates&&now-(state.data.health.securityChecked||0)>=config.securityUpdateHours*3600000) {
      state.data.health.securityChecked=now;
      try {
        const {stdout}=await exec('apt-get',['-s','-o','Debug::NoLocking=1','dist-upgrade'],{...cmdOptions,timeout:60000});
        const packages=securityPackages(stdout),hash=createHash('sha256').update(packages.join('\n')).digest('hex');
        if(packages.length&&hash!==state.data.health.securityPackages)state.enqueue('general','🛡 Доступны обновления безопасности: '+packages.length+' · '+config.server+'\n'+packages.slice(0,20).join(', '));
        state.data.health.securityPackages=hash;
      }catch(error){console.warn('Проверка обновлений безопасности недоступна:',error.code||error.message);}
    }
    await state.save();
  };
}
