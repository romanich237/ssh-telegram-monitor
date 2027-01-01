import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { createState, prepareStateDir } from './state.js';
import { followJournal, parseEvent, processStart } from './journal.js';
import { Telegram, sleep } from './telegram.js';
import { createControl } from './control.js';
import { VERSION } from './version.js';
import { matchesIP } from './ip.js';
import { seedLogins,recordAuth,enrichAuth,isAuth } from './analytics.js';
import { flushIncidents,watchSecurity,dailyReport,watchAccounts,checkBoot,createHealthMonitor } from './monitoring.js';
import { startHub,publish,agentStatus,syncAuth } from './remote.js';
import { recoverSessions } from './system.js';
import { geoInfo } from './geo.js';

const formatTime = time => new Date(time).toLocaleString('ru-RU', { timeZoneName: 'short' });
const shortDuration = ms => {
  const secs = Math.max(0, Math.floor(ms / 1000));
  return Math.floor(secs / 3600) + ' ч. ' + Math.floor(secs / 60) % 60 + ' мин. ' + secs % 60 + ' с.';
};

export async function handleEntry(config, state, entry) {
  const d = state.data;
  if (!entry.__CURSOR || entry.__CURSOR === d.cursor) return null;
  if(Object.hasOwn(d.seen,entry.__CURSOR)) {
    if(!d.cursor || Number(entry.__REALTIME_TIMESTAMP)/1000>d.since){d.cursor=entry.__CURSOR;d.since=Math.max(d.since||0,Number(entry.__REALTIME_TIMESTAMP)/1000||0);await state.save();}
    return null;
  }
  const event = parseEvent(entry,config);
  let autoBan = null;
  if (event) {
    const { user, ip, time, type, pid, port, boot, method } = event;
    const sessionId = Object.keys(d.sessions).find(key => {
      const session = d.sessions[key];
      return session.boot === boot && session.user === user && (pid && session.pid === pid || ip && port && session.ip === ip && session.port === port);
    });
    let text, buttons, suppress=false, duplicate=false;
    const base = '\nСервер: ' + config.server + '\nПользователь: ' + user;
    if (type === 'success') {
      if (!sessionId) d.sessions[crypto.randomUUID()] = { user, ip, time, pid, port, boot, processStart: processStart(pid) };
      text = '🟢 Успешная SSH-авторизация' + base + '\nIP: ' + ip + '\nМетод: ' + method;
    } else if (type === 'failure') {
      const now = Date.now();
      // Учитываем только актуальные попытки, даже если journalctl воспроизводит старые записи.
      let count = 1;
      if (time >= now - config.attemptWindow) {
        const previous = d.attempts[ip];
        const attempts=(previous?.times||[]).filter(ts=>ts>=time-config.attemptWindow && ts<=time);
        // PAM и sshd иногда записывают одну попытку двумя сообщениями.
        if(previous && previous.pid===pid && previous.user===user && previous.method!==method && (previous.method==='PAM'||method==='PAM') && Math.abs(time-previous.last)<2000) { count=Math.max(1,attempts.length); suppress=true;duplicate=true; }
        else {attempts.push(time);count=attempts.length;}
        d.attempts[ip] = { times:attempts.slice(-1000), last:time,count,pid,user,method };
      }
      // Группируем только сообщения; учёт и блокировки остаются по каждому событию.
      if(config.failureSummarySeconds>0 && !suppress) {
        const incident=d.incidents[ip];
        if(incident && now-incident.since<config.failureSummarySeconds*1000) {
          incident.count++; if(!incident.users.includes(user)&&incident.users.length<10)incident.users.push(user); suppress=true;
        } else {
          if(incident)flushIncidents(config,state,now);
          d.incidents[ip]={ip,since:now,count:1,users:[user]};
        }
      }
      if(Object.keys(d.attempts).length>10000){const first=Object.keys(d.attempts)[0];delete d.attempts[first];}
      if(Object.keys(d.incidents).length>10000){const first=Object.keys(d.incidents)[0];delete d.incidents[first];}
      const limit = d.settings.maxAttempts ?? config.maxAttempts;
      text = '🔴 Неудачная SSH-авторизация' + base + '\nIP: ' + ip + '\nМетод: ' + method + '\nПопыток за интервал: ' + count;
      if (config.autoBlock && d.settings.autoBlock !== false && d.settings.users?.[user]?.fail2ban !== false
        && (count >= limit || matchesIP(ip,[...config.blacklist,...(d.settings.blacklist||[])])) && time >= now - config.attemptWindow && !matchesIP(ip,[...config.whitelist,...(d.settings.whitelist||[])]) && !(d.blocks[ip]?.until > now)) autoBan = ip;
    } else if (type === 'session' && sessionId) {
      const session = d.sessions[sessionId];
      event.ip = session.ip;
      text = '🔵 SSH-сессия завершена' + base + '\nIP: ' + session.ip + '\nПродолжительность: ' + shortDuration(time - session.time);
      delete d.sessions[sessionId];
    }
    else if(type==='sudo') text='⚙️ Использован sudo'+base+'\nЦелевой пользователь: '+event.target;
    else if(type==='sftp') text='📁 Открыта SFTP-сессия'+base+'\nIP: '+ip;
    if (text&&!duplicate) {
      if(isAuth(event))recordAuth(config,state,event);
      d.stats[type]++;
      d.history.push(event);
      if (d.history.length > 10000) d.history.shift();
      if (config.blocking && (type === 'success' || type === 'failure') && !matchesIP(ip,[...config.whitelist,...(d.settings.whitelist||[])])) {
        buttons = { inline_keyboard: [[{ text: '🚫 Заблокировать IP', callback_data: 'block:' + ip }]] };
      }
      if(!suppress) state.enqueue(type, text + '\nВремя: ' + formatTime(time), buttons, event.ip);
    }
  }
  state.remember(entry.__CURSOR,Number(entry.__REALTIME_TIMESTAMP)/1000||Date.now());
  if(autoBan&&!d.pendingBans[autoBan])d.pendingBans[autoBan]={time:Date.now(),user:event?.user,attempts:0};
  d.cursor = entry.__CURSOR;
  d.since = Number(entry.__REALTIME_TIMESTAMP) / 1000 || Date.now();
  await state.save();
  return autoBan;
}

export async function deliverOne(config, state, telegram) {
  const item = state.data.outbox.filter(x=>!(x.nextAttemptAt>Date.now())).sort((a,b)=>(b.priority??(['success','2fa','security','general'].includes(b.kind)?1:0))-(a.priority??(['success','2fa','security','general'].includes(a.kind)?1:0)))[0];
  if (!item) return false;
  if(config.mode==='agent') {
    try{await publish(config,{type:'event',id:item.id,kind:item.kind,text:item.text.slice(0,4000),ip:item.ip,structuredAuth:true});}
    catch(error){if(error.code===400){state.data.deadLetters.push({...item,failedAt:Date.now(),error:error.message});}
      else if([401,403].includes(error.code)){item.nextAttemptAt=Date.now()+60000;await state.save();return true;}else throw error;}
    state.data.outbox=state.data.outbox.filter(x=>x.id!==item.id);await state.save();return true;
  }
  if(state.data.settings.notifications?.[item.kind]===false && !['2fa','security'].includes(item.kind)){state.data.outbox=state.data.outbox.filter(x=>x.id!==item.id);await state.save();return true;}
  const target = config.group || config.owner;
  const topics = state.data.topics.group === config.group ? state.data.topics : {};
  const topic = config.topics[item.kind] || topics[item.kind] || (['sudo','sftp','security'].includes(item.kind)?config.topics.general||topics.general:null);
  const info = await geoInfo(item.ip,config);
  const text = item.text + (info ? '\nИнформация об IP: ' + info : '');
  const extra = {};
  if(info&&config.ipinfoToken)extra.link_preview_options={is_disabled:true};
  if (config.group && topic) extra.message_thread_id = topic;
  if (!config.group && item.buttons) extra.reply_markup = item.buttons;
  try {
    await telegram.send(target, text, extra,item.priority?2:0,1);
  } catch (error) {
    let failure=error;
    if(config.group && [400,403].includes(error.code)) {
      try {await telegram.send(config.owner,text,{...(item.buttons?{reply_markup:item.buttons}:{}),...(info&&config.ipinfoToken?{link_preview_options:{is_disabled:true}}:{})},item.priority?2:0,1);failure=null;}
      catch(err){failure=err;}
    }
    if(failure) {
      // Ошибочная запись не блокирует все последующие. 401/403 оставляем для повторов после восстановления доступа.
      if(failure.code===400) {
        state.data.deadLetters.push({...item,failedAt:Date.now(),error:failure.message});
        state.data.deadLetters=state.data.deadLetters.slice(-500);
      } else if([401,403].includes(failure.code)) {
        item.attempts=(item.attempts||0)+1;item.nextAttemptAt=Date.now()+Math.min(3600000,60000*2**Math.min(item.attempts-1,6));await state.save();return true;
      } else throw failure;
    }
  }
  const index = state.data.outbox.findIndex(row => row.id === item.id);
  if (index >= 0) state.data.outbox.splice(index, 1);
  await state.save();
  return true;
}

function acquireLock(dir) {
  const file = path.join(dir, 'monitor.lock');
  const start = processStart(process.pid);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, start }));
      fs.closeSync(fd);
      process.once('exit', () => { try { fs.unlinkSync(file); } catch {} });
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let old;
      try { old = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw new Error('Проверьте файл monitor.lock: уже запущен или аварийно завершился другой экземпляр'); }
      if (!old.start || processStart(old.pid) === old.start) throw new Error('Монитор уже запущен');
      if (attempt === 0) fs.unlinkSync(file);
    }
  }
  throw new Error('Не удалось получить блокировку');
}

async function main() {
  const config = loadConfig();
  prepareStateDir(config.stateDir);
  acquireLock(config.stateDir);
  let fatal=false;
  const state = await createState(config.stateDir,config,error=>{console.error(error.message);fatal=true;process.exitCode=1;setTimeout(()=>process.exit(1),1000).unref();});
  if(fatal)throw new Error("PostgreSQL недоступен");
  const telegram = config.mode==='agent'?null:new Telegram(config.token);
  const health={journalRunning:false,telegramReady:false};
  let hub;
  let stop = false, journalChild, exitTimer;
  const finish = code => {
    if (stop) return;
    stop = true;
    journalChild?.kill();
    control?.closePam();
    hub?.close();
    exitTimer = setTimeout(() => process.exit(code), 5000);
    Promise.resolve().then(()=>state.close()).then(()=>{clearTimeout(exitTimer);process.exit(code);}).catch(()=>{});
  };
  const control = createControl(config, state, telegram, () => finish(1),health);
  process.once('SIGINT', () => finish(0));
  process.once('SIGTERM', () => finish(0));
  const bootId = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim().replaceAll('-', '');
  for (const [id, session] of Object.entries(state.data.sessions)) if (session.boot !== bootId) delete state.data.sessions[id];
  seedLogins(config,state);checkBoot(config,state,bootId);
  await state.save();
  recoverSessions(state,bootId).catch(()=>{});

  try {
    if(config.mode!=='agent')control.startPam();
    if(config.mode==='hub') {hub=startHub(config,state);hub.on('error',error=>{console.error('Hub:',error.message);finish(1);});}
    // Telegram не является условием запуска чтения journald.
    async function connectTelegram() {
      if(!telegram)return;
      while(!stop) {
        try {
          await telegram.call('getMe',{},1);
          const webhook=await telegram.call('getWebhookInfo',{},1);
          if(webhook.url)throw new Error('Активен webhook Telegram');
          health.telegramReady=true;
          await telegram.call('setMyCommands',{commands:[
            ['menu','Панель управления'],['status','Статус сервера'],['sessions','SSH-сессии'],['history','История'],['stats','Статистика SSH'],['statscsv','Экспорт статистики'],['users','Пользователи'],['blocks','Блокировки'],['security','Безопасность'],['servers','Серверы'],['export','Экспорт истории']
          ].map(([command,description])=>({command,description}))},1).catch(()=>{});
          await control.run(()=>stop); return;
        } catch(error) {health.telegramReady=false;console.error('Telegram недоступен, мониторинг продолжается:',error.message); await sleep(Math.max(10000,(error.retryAfter||0)*1000));}
      }
    }
    console.log('SSH Telegram Monitor '+VERSION+' запущен:',config.server);
    watchSecurity(config,state);watchAccounts(config,state);state.cleanup(config.retentionDays);
    await state.save();
    const checkHealth=createHealthMonitor(config,state);
    const healthLoop=async()=>{while(!stop){try{await checkHealth();}catch(error){console.warn('Мониторинг состояния:',error.message);}await sleep(60000);}};
    const analyticsLoop=async()=>{while(!stop){try{await enrichAuth(config,state);if(config.mode==='agent')await syncAuth(config,state);}catch(error){console.warn('Статистика:',error.message);}await sleep(3000);}};
    const cleanup = setInterval(async () => {
      try {
      const now = Date.now();
      for (const [ip, item] of Object.entries(state.data.attempts)) if (now - item.last > config.attemptWindow) delete state.data.attempts[ip];
      control.expireBlocks(now).catch(()=>{});
      for (const [ip, item] of Object.entries(state.data.blocks)) if (item.until < now) delete state.data.blocks[ip];
      for (const [id, session] of Object.entries(state.data.sessions)) if (session.processStart && processStart(session.pid) !== session.processStart && now - session.time > 60000) delete state.data.sessions[id];
      recoverSessions(state,bootId).catch(()=>{});
      flushIncidents(config,state,now); watchSecurity(config,state); watchAccounts(config,state); dailyReport(config,state); state.cleanup(config.retentionDays);
      await state.save();
      if(config.mode==='agent') publish(config,{type:'heartbeat',status:agentStatus(config,state)}).catch(()=>{});
      }catch(error){console.error('Не удалось сохранить состояние:',error.message);finish(1);}
    }, 60000);
    cleanup.unref();
    if(config.mode==='agent') publish(config,{type:'heartbeat',status:agentStatus(config,state)}).catch(()=>{});
    const outbox = async () => {
      while (!stop) {
        try {
          if(telegram&&!health.telegramReady){await sleep(1000);continue;}
          const sent = await deliverOne(config, state, telegram);
          await sleep(sent ? 1100 : 500);
        } catch (error) {
          console.error('Уведомление остаётся в очереди:', error.message);
          await sleep(Math.max(5000, (error.retryAfter || 0) * 1000));
        }
      }
    };
    const inFlight=new Set();
    async function bans() {
      while(!stop) {
        const d=state.data,now=Date.now();
        for(const [ip,job] of Object.entries(d.pendingBans)) {
          if(inFlight.size>=3)break;
          if(inFlight.has(ip)||job.nextAttemptAt>now)continue;
          if(d.blocks[ip]?.until>now||!config.autoBlock||d.settings.autoBlock===false||d.settings.users?.[job.user]?.fail2ban===false||matchesIP(ip,[...config.whitelist,...(d.settings.whitelist||[])])||now-job.time>config.attemptWindow) {delete d.pendingBans[ip];await state.save();continue;}
          inFlight.add(ip);
          control.applyBlock(ip,'ban').then(async()=>{
            delete d.pendingBans[ip];
            state.enqueue('security','🚫 Автоматически заблокирован IP: '+ip+'\nСервер: '+config.server,{inline_keyboard:[[ {text:'🔓 Разблокировать',callback_data:'unblock:'+ip} ]]},ip);
            await state.save();
          }).catch(async()=>{job.attempts++;job.nextAttemptAt=Date.now()+Math.min(60000,1000*2**Math.min(job.attempts,6));await state.save();}).catch(error=>{console.error('Ошибка базы:',error.message);finish(1);}).finally(()=>inFlight.delete(ip));
        }
        await sleep(500);
      }
    }
    fs.writeFileSync(path.join(config.stateDir,'ready.json'), JSON.stringify({pid:process.pid,version:VERSION,backend:state.backend}),{mode:0o600});
    const journal = followJournal(state, entry => handleEntry(config,state,entry), () => stop, child => {journalChild=child;},config,health);
    await Promise.all([journal, connectTelegram(), outbox(),bans(),healthLoop(),analyticsLoop()]);
  } catch (error) {
    console.error('Ошибка мониторинга:', error.message);
    finish(1);
  }
  if (!exitTimer) finish(0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
