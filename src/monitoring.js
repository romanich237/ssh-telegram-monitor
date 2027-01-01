import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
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
  if(!config.watchFiles)return;
  const files=['/etc/ssh/sshd_config','/etc/pam.d/sshd'];
  try {for(const name of fs.readdirSync('/etc/ssh/sshd_config.d').filter(n=>n.endsWith('.conf')))files.push(path.join('/etc/ssh/sshd_config.d',name));} catch {}
  for(const user of users().filter(u=>u.uid===0||config.managedUsers.includes(u.name)||state.data.managedUsers.includes(u.name))) files.push(path.join(user.home,'.ssh','authorized_keys'));
  const d=state.data;
  const next=Object.fromEntries(files.map(file=>[file,inspect(file)]));
  if(Object.keys(d.securityFiles).length) {
    for(const file of new Set([...Object.keys(next),...Object.keys(d.securityFiles)])) {
      if(next[file]!==d.securityFiles[file] && next[file]!=='unavailable' && d.securityFiles[file]!=='unavailable') {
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
