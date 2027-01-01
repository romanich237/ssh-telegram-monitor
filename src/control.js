import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { dashboard, users, createUser, deleteUser, lockPassword, keys, fail2ban, terminateSession, reloadService } from './system.js';
import { sleep } from './telegram.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { matchesIP,parseRule,normalizeIP } from './ip.js';
import { VERSION } from './version.js';
import { helperCall } from './helper-client.js';
import { selectAuth,statsText,statsCSV } from './analytics.js';
import { geoInfo } from './geo.js';

const labels = { sudo:'⚙️ sudo',sftp:'📁 SFTP',security:'⚠️ Безопасность', success: '✅ Успешные входы', failure: '❌ Неудачные входы', session: '🚪 Завершение сессий', '2fa': '🔐 Подтверждения входа', general: '📢 Общие уведомления' };
const button = (text, callback_data) => ({ text, callback_data });
const keyboard = (...rows) => ({ inline_keyboard: rows });
const menu = keyboard(
  [button('🖥 Статус', 'status'), button('📊 Статистика', 'stats')],
  [button('🔌 Сессии', 'sessions'), button('🚫 Блокировки', 'blocks')],
  [button('👥 Пользователи', 'users'), button('🔐 Безопасность', 'security')],
  [button('🖥 Серверы', 'servers'),button('🔎 Поиск', 'searchhelp')],
  [button('📜 Журнал', 'audit'),button('🔔 Настройки', 'notifications')],
  [button('🌐 IP', 'iphelp'),button('⚙️ Сервис', 'service')]
);

export function createControl(config, state, telegram, stop, health={}) {
  const d = state.data;
  const pending = new Map(), confirmations = new Map(), limits=new Map(), pamLimits=new Map();
  const context=new AsyncLocalStorage();
  const role=id=>id===config.owner?'owner':config.adminIds.includes(id)?'admin':config.viewerIds.includes(id)?'viewer':null;
  const readOnly=new Set(['start','menu','status','history','sessions','users','blocks','servers','search','searchhelp','ip','iphelp','audit','export','stats','statscsv']);
  const adminOnly=new Set(['block','unblock','confirm','cancel']);
  const allowed=(r,action)=>r==='owner'||readOnly.has(action)||r==='admin'&&adminOnly.has(action);
  const rate=(id,urgent=false)=>{if(urgent)return true;const now=Date.now(); let entry=limits.get(id);if(!entry||now-entry.start>10000){entry={start:now,count:0};limits.set(id,entry);}return ++entry.count<=12;};
  const pageSize=10;
  const pageOf=(items,raw)=>{const max=Math.max(1,Math.ceil(items.length/pageSize)); const page=Math.min(max,Math.max(1,Number(raw)||1));return {rows:items.slice((page-1)*pageSize,page*pageSize),max,page};};
  const nav=(name,p)=>[...(p.page>1?[button('◀',name+':'+(p.page-1))]:[]),button(p.page+'/'+p.max,'noop'),...(p.page<p.max?[button('▶',name+':'+(p.page+1))]:[])];

  let server;
  const global2fa = () => config.twoFA && (d.settings.twoFA ?? true);
  const twoFARequired = user => global2fa() && ((Object.hasOwn(d.settings.users || {}, user) ? d.settings.users[user].twoFA : undefined) ?? true);
  const userSettings = user => {
    d.settings.users ||= Object.create(null);
    if (!Object.hasOwn(d.settings.users, user)) Object.defineProperty(d.settings.users, user, { value: {}, writable: true, enumerable: true, configurable: true });
    return d.settings.users[user];
  };
  const chatSend = async(text,markup) => {
    const ctx=context.getStore();const chat=ctx?.id||config.owner;
    if(markup&&ctx?.role&&ctx.role!=='owner')markup={inline_keyboard:markup.inline_keyboard.map(row=>row.filter(b=>allowed(ctx.role,b.callback_data.split(':')[0])||b.callback_data==='noop')).filter(row=>row.length)};
    if(ctx?.messageId && markup) {
      try {return await telegram.call('editMessageText',{chat_id:chat,message_id:ctx.messageId,text:String(text).slice(0,4000),reply_markup:markup,...(String(text).includes('IPinfo (https://ipinfo.io/)')?{link_preview_options:{is_disabled:true}}:{})},1,2);}
      catch(error){if(error.code!==400)throw error;}
    }
    return telegram.send(chat,text,{...(markup?{reply_markup:markup}:{}),...(String(text).includes('IPinfo (https://ipinfo.io/)')?{link_preview_options:{is_disabled:true}}:{})},2);
  };
  const clearButtons=(chat,id)=>telegram.call('editMessageReplyMarkup',{chat_id:chat,message_id:id,reply_markup:{inline_keyboard:[]}},1,3).catch(()=>{});
  const confirm = async (label, action) => {
    const id = crypto.randomUUID();
    confirmations.set(id, { expires: Date.now() + 60000, action, label:String(label).split('\n')[0].slice(0,200), actor:context.getStore()?.id||config.owner });
    await chatSend(label, keyboard([button('Подтвердить', 'confirm:' + id), button('Отмена', 'cancel:' + id)]));
  };
  async function initTopics() {
    if (!config.group) throw new Error('В .env не задан GROUP_ID');
    for (const [kind, name] of Object.entries(labels).filter(([kind])=>['success','failure','session','2fa','general'].includes(kind))) {
      if (config.topics[kind] || (d.topics.group === config.group && d.topics[kind])) continue;
      const topic = await telegram.call('createForumTopic', { chat_id: config.group, name });
      if (d.topics.group !== config.group) d.topics = { group: config.group };
      d.topics[kind] = topic.message_thread_id;
      await state.save();
    }
    await chatSend('✅ Темы настроены.');
  }
  const disconnect=async session=>config.helper?helperCall(config,'terminateSession',[session]):terminateSession(session);
  async function applyBlock(ip, operation,duration=null) {
    ip=normalizeIP(ip);
    if(!ip)throw new Error('Некорректный IP');
    if(operation==='ban' && matchesIP(ip,[...config.whitelist,...(d.settings.whitelist||[])]))throw new Error('IP находится в белом списке');
    const changed=await fail2ban(config, operation, ip);
    if (operation === 'ban') {
      const seconds = await fail2ban(config, 'bantime').catch(() => config.blockSeconds);
      const until=seconds===-1?Number.MAX_SAFE_INTEGER:Date.now()+(Number.isFinite(seconds)?seconds:config.blockSeconds)*1000;
      // Не сокращаем блокировки, созданные Fail2Ban независимо от монитора.
      d.blocks[ip]={since:Date.now(),until,...(duration&&changed===1&&Date.now()+duration*1000<until?{unbanAt:Date.now()+duration*1000}:{})};
      if (config.disconnectOnBlock) for (const session of Object.values(d.sessions)) if (session.ip === ip) await disconnect(session).catch(()=>false);
    } else delete d.blocks[ip];
    state.audit(operation,'success',ip);
    await state.save();
  }
  function statsArgs(raw,server) {
    const days=raw?Number(raw):7;
    if(![1,7,30].includes(days))throw new Error('/stats 1|7|30 [local|all|ID агента]');
    const filter=!server||server==='all'?'all':server==='local'?'local':'agent:'+server;
    if(filter.startsWith('agent:')&&!Object.hasOwn(d.remote,server)&&!d.history.some(e=>e.agentId===server))throw new Error('Неизвестный агент');
    return {days,events:selectAuth(d.history,days,filter)};
  }
  const commands = {
    stats:async(raw,server)=>{const {days,events}=statsArgs(raw,server);const suffix=server?':'+server:'';await chatSend(statsText(events,days),keyboard([button('1 день','stats:1'+suffix),button('7 дней','stats:7'+suffix),button('30 дней','stats:30'+suffix)],[button('CSV','statscsv:'+days+suffix),button('История','history')],[button('Серверы','servers'),button('Назад','menu')]));},
    statscsv:async(raw,server)=>{const {days,events}=statsArgs(raw,server);await telegram.document(context.getStore()?.id||config.owner,'ssh-statistics-'+days+'d.csv',statsCSV(events),'text/csv');},
    start: async () => chatSend('SSH Telegram Monitor • '+VERSION+'\nУправление сервером: ' + config.server, menu),
    menu: async () => commands.start(),
    status: async () => chatSend(dashboard(config, state,health), menu),
    history:async page=>{const p=pageOf([...d.history].reverse(),page);await chatSend('📊 История\n'+(p.rows.map(e=>new Date(e.time).toLocaleString('ru-RU')+' | '+(labels[e.type]||e.type)+' | '+e.user+' | '+(e.ip||e.server||'—')).join('\n')||'Пока нет событий'),keyboard(nav('history',p),[button('Назад','menu')]));},
    audit:async page=>{const p=pageOf([...d.audit].reverse(),page);await chatSend('📜 Журнал действий\n'+(p.rows.map(e=>new Date(e.time).toLocaleString('ru-RU')+' | '+e.action+' | '+e.result+' | '+e.detail).join('\n')||'Нет записей'),keyboard(nav('audit',p),[button('Назад','menu')]));},
    servers:async page=>{const p=pageOf(Object.entries(d.remote),page);await chatSend('🖥 Серверы\n'+config.server+' (локальный)\n'+(p.rows.map(([id,r])=>id+' · '+r.name+' · '+(Date.now()-r.lastSeen<(config.agentTimeout||180000)?'онлайн':'нет связи')).join('\n')||'Нет подключённых агентов'),keyboard([button('Все серверы','stats:7'),button('Локальный','stats:7:local')],...p.rows.map(([id,r])=>[button('📊 '+id,'stats:7:'+id)]),nav('servers',p),[button('Назад','menu')]));},
    searchhelp:async()=>chatSend('🔎 /search IP или пользователь — поиск истории',menu),
    search:async(...parts)=>{const term=parts.join(' ').toLowerCase();if(!term)throw new Error('Укажите IP или пользователя');await chatSend('🔎 Результаты\n'+(d.history.filter(e=>[e.ip,e.user,e.server].some(x=>String(x||'').toLowerCase().includes(term))).slice(-15).reverse().map(e=>new Date(e.time).toLocaleString('ru-RU')+' · '+e.type+' · '+e.user+' · '+(e.ip||'—')).join('\n')||'Ничего не найдено'),menu);},
    iphelp:async()=>chatSend('🌐 /ip адрес — история и сеть\n/whitelist add|del IP/CIDR\n/blacklist add|del IP/CIDR\n/block IP [секунд] — временная блокировка (если поддерживает jail)',menu),
    ip:async raw=>{const ip=normalizeIP(raw);if(!ip)throw new Error('Укажите IP');const list=d.history.filter(e=>e.ip===ip);const geo=await geoInfo(ip,config);const info=geo?'\n'+geo:'';await chatSend('🌐 '+ip+info+'\nСобытий: '+list.length+'\nБелый список: '+(matchesIP(ip,[...config.whitelist,...(d.settings.whitelist||[])])?'да':'нет')+'\nПоследние: '+list.slice(-10).map(e=>'\n'+new Date(e.time).toLocaleString('ru-RU')+' · '+e.user+' · '+e.type).join(''),menu);},
    whitelist:async(op,rule)=>changeList('whitelist',op,rule),
    blacklist:async(op,rule)=>changeList('blacklist',op,rule),
    notifications:async()=>chatSend('🔔 Категории уведомлений\n2FA и безопасность всегда включены.',keyboard(...['success','failure','session','general','sudo','sftp'].map(k=>[button((d.settings.notifications?.[k]===false?'❌ ':'✅ ')+labels[k],'notify:'+k)]),[button('Назад','menu')])),
    export:async(format='csv')=>{if(!['csv','json'].includes(format))throw new Error('/export csv|json');const history=d.history.map(({_order,...e})=>e);const cell=v=>'"'+String(v??'').replace(/^[=+@-]/,"'$&").replaceAll('"','""')+'"';const csv=['time,type,user,ip,server,method,country,asn,provider',...history.map(e=>[new Date(e.time).toISOString(),e.type,e.user,e.ip,e.server||config.server,e.method,e.country,e.asn,e.provider].map(cell).join(','))].join('\n');await telegram.document(context.getStore()?.id||config.owner,'ssh-history.'+format,format==='json'?JSON.stringify(history,null,2):csv,format==='json'?'application/json':'text/csv');},
    retry:async()=>{for(const item of d.outbox)delete item.nextAttemptAt;for(const item of d.deadLetters.splice(0))state.enqueue(item.kind,item.text,item.buttons,item.ip);await state.save();await chatSend('Очередь повторно поставлена на доставку.');},
    sessions:async page=>{
      const p=pageOf(Object.entries(d.sessions),page);
      const rows=p.rows.filter(([,s])=>s.source!=='logind').map(([id,s])=>[button('Завершить: '+s.user+' '+s.ip,'disconnect:'+id)]);
      await chatSend('🔌 SSH-сессии\n'+(p.rows.map(([,s])=>s.user+' · '+s.ip+' · '+Math.floor((Date.now()-s.time)/60000)+' мин.'+(s.source==='logind'?' (logind)':'')).join('\n')||'Нет сессий'),keyboard(...(config.systemAdmin&&context.getStore()?.role==='owner'?rows:[]),nav('sessions',p),[button('Назад','menu')]));
    },
    users:async page=>{const p=pageOf(users(),page);await chatSend('👥 Пользователи\n'+p.rows.map(u=>u.name+' (UID '+u.uid+')'+((config.managedUsers.includes(u.name)||d.managedUsers.includes(u.name))?' · управляемый':'')).join('\n')+'\n\n/adduser /deluser /keys /addkey /delkey /lockpassword',keyboard(nav('users',p),[button('Назад','menu')]));},
    blocks: async () => {
      if (!config.blocking) return chatSend('Управление Fail2Ban отключено в .env.', menu);
      await chatSend('🚫 Fail2Ban\n' + await fail2ban(config, 'status') + '\n\n/block IP\n/unblock IP', menu);
    },
    security: async () => chatSend('🔐 Безопасность\nTelegram 2FA: ' + (global2fa() ? 'включена' : 'выключена') + '\nАвтоблокировка: ' + (config.autoBlock && (d.settings.autoBlock ?? true) ? 'включена' : 'выключена') + '\nЛимит: ' + (d.settings.maxAttempts ?? config.maxAttempts) + '\n\n/user2fa имя on|off\n/userf2b имя on|off\n/attempts число', keyboard(
      [button('Переключить 2FA', 'toggle2fa'), button('Переключить автоблок', 'toggleblock')], [button('Назад', 'menu')]
    )),
    service: async () => chatSend('⚙️ Перезапуск доступен при использовании systemd или PM2 с автоперезапуском.', keyboard([button('Перезапустить монитор', 'restart')], ...(config.systemAdmin ? [[button('Обновить SSH', 'reload:ssh'), button('Обновить Fail2Ban', 'reload:fail2ban')]] : []), [button('Назад', 'menu')])),
    init: initTopics,
    adduser: async name => { await createUser(config, state, name); await chatSend('✅ Создан пользователь ' + name + '. Пароль заблокирован; добавьте SSH-ключ.'); },
    deluser: async name => confirm('Удалить пользователя ' + name + '? Домашний каталог сохранится.', async () => { await deleteUser(config, state, name); await chatSend('✅ Пользователь удалён.'); }),
    keys: async name => {
      const list = await keys(config, state, name, 'list');
      await chatSend('🔑 Ключи ' + name + '\n' + (list.slice(0, 20).map(item => item.index + '. ' + item.line.slice(0, 180)).join('\n') || 'Нет ключей') + '\n/delkey ' + name + ' номер');
    },
    addkey: async (name, ...key) => { const result = await keys(config, state, name, 'add', key.join(' ')); await chatSend(result.changed ? '✅ Ключ добавлен.' : 'Ключ уже существует.'); },
    delkey: async (name, number) => {
      const list = await keys(config, state, name, 'list');
      const key = list.find(item => item.index === Number(number));
      if (!key) throw new Error('Ключ не найден');
      await confirm('Удалить SSH-ключ ' + name + ' №' + number + '?\n' + key.line.slice(0, 180), async () => { await keys(config, state, name, 'delete', key.line); await chatSend('✅ Ключ удалён.'); });
    },
    lockpassword: async name => confirm('Заблокировать пароль пользователя ' + name + '?', async () => { await lockPassword(config, state, name); await chatSend('✅ Пароль заблокирован.'); }),
    block: async (ip,rawDuration) => {
      if(!normalizeIP(ip))throw new Error('Некорректный IP');
      const duration=rawDuration===undefined?null:Number(rawDuration);
      if(duration!==null&&(!Number.isSafeInteger(duration)||duration<60||duration>86400*30))throw new Error('Срок: от 60 до 2592000 секунд');
      return confirm('Заблокировать IP '+ip+(duration?' на срок до '+duration+' с.':'')+'?',async()=>{await applyBlock(ip,'ban',duration);await chatSend('🚫 IP заблокирован: '+ip+(d.blocks[normalizeIP(ip)]?.unbanAt?' (временная блокировка)':''));});
    },
    unblock: async ip => { await applyBlock(ip, 'unban'); await chatSend('🔓 IP разблокирован: ' + ip); },
    enable2fa: async () => { if (!config.twoFA) throw new Error('Сначала включите 2FA_ENABLED и настройте PAM'); d.settings.twoFA = true; await state.save(); await chatSend('✅ 2FA включена.'); },
    disable2fa: async () => confirm('Отключить подтверждение входов в Telegram?', async () => { d.settings.twoFA = false; await state.save(); await chatSend('2FA отключена.'); }),
    user2fa: async (name, mode) => setUser(name, mode, 'twoFA'),
    userf2b: async (name, mode) => setUser(name, mode, 'fail2ban'),
    attempts: async value => {
      const n = Number(value);
      if (!Number.isSafeInteger(n) || n < 1 || n > 1000) throw new Error('Укажите число от 1 до 1000');
      d.settings.maxAttempts = n;
      await state.save();
      await chatSend('✅ Лимит неудачных попыток: ' + n);
    }
  };
  async function changeList(kind,op,rule) {
    if(!['add','del'].includes(op)||!parseRule(rule))throw new Error('Укажите add|del и IP/CIDR');
    const list=new Set(d.settings[kind]||[]);if(op==='add')list.add(rule);else list.delete(rule);
    d.settings[kind]=[...list];await state.save();await chatSend('✅ Настройка сохранена.');
  }
  async function setUser(name, mode, setting) {
    if (!users().some(user => user.name === name) || !['on', 'off'].includes(mode)) throw new Error('Укажите существующего пользователя и on либо off');
    if (setting === 'twoFA' && !config.twoFA || setting === 'fail2ban' && !config.blocking) throw new Error('Функция отключена в .env');
    const action = async () => { userSettings(name)[setting] = mode === 'on'; await state.save(); await chatSend('✅ Настройка сохранена для ' + name); };
    if (mode === 'off') await confirm('Выключить защиту ' + setting + ' для ' + name + '?', action);
    else await action();
  }
  async function callback(query) {
    const actor=String(query.from?.id),r=role(actor);
    if (!r || query.message?.chat?.type!=='private'||String(query.message.chat.id)!==actor) {
      await telegram.call('answerCallbackQuery', { callback_query_id: query.id, text: 'Нет доступа', show_alert: true });
      return;
    }
    telegram.call('answerCallbackQuery', { callback_query_id: query.id }, 1).catch(() => {});
    const [action, ...parts] = String(query.data || '').split(':');
    const id = parts.join(':');
    if(!allowed(r,action)||!rate(actor,['approve','deny'].includes(action)))return;
    if(action==='noop')return;
    if (['approve', 'deny'].includes(action)) {
      if(r!=='owner')return;
      const item = pending.get(id);
      if (!item) return chatSend('Запрос уже завершён или истёк.');
      await item.finish(action === 'approve');
      clearButtons(actor,query.message.message_id);
      return;
    }
    if (action === 'confirm' || action === 'cancel') {
      const item = confirmations.get(id);
      if(!item||item.actor!==actor)return;
      confirmations.delete(id);
      clearButtons(actor,query.message.message_id);
      if (item.expires < Date.now()) return chatSend('Подтверждение устарело.');
      if(action==='confirm'){try{await item.action();state.audit('confirm','success',actor+' · '+item.label);}catch(error){state.audit('confirm','error',actor+' · '+item.label);throw error;}finally{await state.save();}}
      return;
    }
    if (action === 'disconnect') {
      if (!config.systemAdmin) throw new Error('Управление системой отключено');
      const session = d.sessions[id];
      if (!session) throw new Error('Сессия уже завершена');
      return confirm('Завершить сессию ' + session.user + ' с IP ' + session.ip + '?', async () => {
        if (!await disconnect(session)) throw new Error('Не удалось безопасно идентифицировать процесс сессии');
        await chatSend('✅ Сигнал завершения отправлен.');
      });
    }
    if (action === 'block' || action === 'unblock') return commands[action](id);
    if (action === 'toggle2fa') return global2fa() ? commands.disable2fa() : commands.enable2fa();
    if (action === 'toggleblock') {
      if (!config.autoBlock) throw new Error('AUTO_BLOCK отключён в .env');
      const change = async () => { d.settings.autoBlock = !(d.settings.autoBlock ?? true); await state.save(); await commands.security(); };
      return d.settings.autoBlock !== false ? confirm('Отключить автоблокировку?', change) : change();
    }
    if (action === 'reload' && ['ssh', 'fail2ban'].includes(id)) return confirm('Перечитать конфигурацию ' + id + '?', async () => { await reloadService(config, id); await chatSend('✅ Конфигурация перечитана.'); });
    if (action === 'restart') return confirm('Перезапустить монитор?', async () => { await chatSend('Перезапуск…'); stop(); });
    if(action==='notify'&&['success','failure','session','general','sudo','sftp'].includes(id)){d.settings.notifications||={};d.settings.notifications[id]=d.settings.notifications[id]===false;await state.save();return commands.notifications();}
    if(['stats','statscsv'].includes(action))return commands[action](...parts);
    if(Object.hasOwn(commands,action))await commands[action](id);
  }
  async function update(item) {
    if(item.callback_query) {
      const q=item.callback_query,actor=String(q.from?.id);
      return context.run({id:actor,role:role(actor),messageId:q.message?.message_id},()=>callback(q));
    }
    const msg=item.message;const actor=String(msg?.from?.id),r=role(actor);
    if(!msg||!r||typeof msg.text!=='string'||Date.now()/1000-msg.date>180||!rate(actor))return;
    const [raw,...args]=msg.text.trim().split(/\s+/);
    const command=raw.slice(1).split('@')[0];
    if(!raw.startsWith('/')||!Object.hasOwn(commands,command)||!allowed(r,command))return;
    if(!(msg.chat.type==='private'&&String(msg.chat.id)===actor)&&!(r==='owner'&&command==='init'&&String(msg.chat.id)===config.group))return;
    return context.run({id:actor,role:r},async()=>{
      try{await commands[command](...args);if(!readOnly.has(command)){state.audit(command,'success',actor);await state.save();}}
      catch(error){state.audit(command,'error',actor);await state.save();throw error;}
    });
  }
  async function run(stopping) {
    let queue=Promise.resolve(),queued=0;
    async function processUpdate(item){
      try{await update(item);}
      catch(error){
        const message=error.cmd||error.code&&!Number.isInteger(error.code)?'Системная операция не выполнена. Проверьте права и настройки.':error.message;
        const actor=String(item.message?.from?.id||item.callback_query?.from?.id);
        if(role(actor))telegram.send(actor,'⚠️ '+message,{},1,1).catch(()=>{});
      }
    }
    while(!stopping()){
      try{
        const batch=await telegram.call('getUpdates',{offset:d.updateId,timeout:20,allowed_updates:['message','callback_query']},1);
        health.telegramReady=true;health.lastPoll=Date.now();
        for(const item of batch){
          if(stopping())break;
          if(item.update_id<d.updateId)continue;
          d.updateId=item.update_id+1;await state.save();
          // Не задерживаем подтверждения SSH из-за медленных системных операций.
          const urgent=/^(approve|deny):/.test(item.callback_query?.data||'')&&String(item.callback_query?.from?.id)===config.owner;
          if(urgent){processUpdate(item).catch(()=>{});continue;}
          if(queued>=100){state.audit('telegram-queue','overflow');await state.save();continue;}
          queued++;queue=queue.then(()=>stopping()?undefined:processUpdate(item)).catch(()=>{}).finally(()=>queued--);
        }
      }catch(error){health.lastPollError=error.message;console.error('Получение команд:',error.message);await sleep(Math.max(3000,(error.retryAfter||0)*1000));}
      for(const [id,item] of confirmations)if(item.expires<Date.now())confirmations.delete(id);
    }
  }
  function startPam() {
    if (process.getuid() !== 0) return;
    const socket = path.join(config.stateDir, 'pam.sock');
    try {
      if (!fs.lstatSync(socket).isSocket()) throw new Error('pam.sock не является сокетом');
      fs.unlinkSync(socket);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    server = net.createServer(client => {
      client.on('error', () => {});
      client.setTimeout((config.twoFATimeout + 5) * 1000, () => client.destroy());
      let data = '', received = false, finish;
      client.on('data', chunk => {
        if (received) return;
        data += chunk;
        if (data.length > 2048) return client.destroy();
        if (!data.includes('\n')) return;
        received = true;
        let req;
        try { req = JSON.parse(data); } catch { return client.end('deny\n'); }
        if (!req || typeof req.user !== 'string' || req.user.length > 128 || !net.isIP(req.ip)) return client.end('deny\n');
        if (!twoFARequired(req.user) || matchesIP(req.ip,config.twoFAWhitelist)) return client.end('ok\n');
        const now=Date.now(),ip=normalizeIP(req.ip);
        const limit=pamLimits.get(ip)||{since:now,count:0};
        if(now-limit.since>60000){limit.since=now;limit.count=0;}
        if(pamLimits.size>1000)for(const [key,value] of pamLimits)if(now-value.since>60000)pamLimits.delete(key);
        if(pamLimits.size>2000&&!pamLimits.has(ip))return client.end('deny\n');
        pamLimits.set(ip,limit);if(++limit.count>3||pending.size>=50)return client.end('deny\n');
        const id = crypto.randomUUID();
        let messageId;
        const timer = setTimeout(() => finish(false), config.twoFATimeout * 1000);
        finish = async allowed => {
          if (!pending.delete(id)) return;
          clearTimeout(timer);
          if(messageId)clearButtons(config.owner,messageId);

          state.enqueue('2fa', (allowed ? '✅ Вход разрешён' : '❌ Вход не разрешён') + '\nСервер: ' + config.server + '\nПользователь: ' + req.user + '\nIP: ' + req.ip);
          try{await state.save();}catch{allowed=false;stop();}
          if (!client.destroyed) client.end(allowed?'ok\n':'deny\n');
        };
        pending.set(id, { finish });
        telegram.send(config.owner,'🔐 Подтверждение SSH-входа\nСервер: ' + config.server + '\nПользователь: ' + req.user + '\nIP: ' + req.ip + '\nВремя на решение: ' + config.twoFATimeout + ' с.', {reply_markup:keyboard([button('✅ Разрешить', 'approve:' + id), button('❌ Отклонить', 'deny:' + id)])},10,1,now+config.twoFATimeout*1000)
          .then(message=>{messageId=message.message_id;if(!pending.has(id))clearButtons(config.owner,messageId);}).catch(() => finish(false));
      });
      client.on('close', () => { if (finish) finish(false); });
    });
    server.on('error', error => { console.error('PAM:', error.code); stop(); });
    server.listen(socket, () => fs.chmodSync(socket, 0o600));
  }
  async function expireBlocks(now=Date.now()) {
    for(const [ip,block] of Object.entries(d.blocks))if(block.unbanAt&&block.unbanAt<=now&&block.until>now)try{await applyBlock(ip,'unban');state.enqueue('general','🔓 Истёк срок ручной блокировки: '+ip);await state.save();}catch{}
  }
  function closePam() {
    for (const p of pending.values()) p.finish(false);
    server?.close();
  }
  return { run, startPam, closePam, applyBlock,expireBlocks, update };
}
