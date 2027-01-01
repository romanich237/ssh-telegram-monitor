import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEvent } from '../src/journal.js';
import { loadConfig } from '../src/config.js';
import { createState } from '../src/state.js';
import { handleEntry, deliverOne } from '../src/index.js';
import { Telegram } from '../src/telegram.js';
import { validUsername, validateKey } from '../src/system.js';

const row = (msg, cursor = crypto.randomUUID(), time = Date.now()) => ({
  MESSAGE: msg, SYSLOG_IDENTIFIER: 'sshd', _UID: '0', _PID: '12345', _BOOT_ID: 'test-boot',
  __REALTIME_TIMESTAMP: String(time * 1000), __CURSOR: cursor
});
function setup(t, overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-monitor-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const config = loadConfig({ ENV_FILE: path.join(dir, 'none'), BOT_TOKEN: '123:fake-token', TELEGRAM_CHAT_ID: '123456', ...overrides });
  return { dir, config, state: createState(dir) };
}

test('успешная авторизация по ключу и IPv6', () => {
  const e = parseEvent(row('Accepted publickey for root from 2001:db8::1 port 4567 ssh2: ED25519 SHA256:key'));
  assert.equal(e.type, 'success'); assert.equal(e.user, 'root'); assert.equal(e.method, 'publickey'); assert.equal(e.ip, '2001:db8::1');
});
test('ошибка авторизации с несуществующим пользователем', () => {
  const e = parseEvent(row('Failed password for invalid user admin from 198.51.100.10 port 22 ssh2'));
  assert.equal(e.type, 'failure'); assert.equal(e.user, 'admin');
});
test('не считает события до авторизации завершением сессии', () => {
  assert.equal(parseEvent(row('Connection closed by invalid user admin 198.51.100.10 port 4567 [preauth]')), null);
  assert.equal(parseEvent({ ...row('Accepted password for root from 198.51.100.10 port 22 ssh2'), SYSLOG_IDENTIFIER: 'sudo' }), null);
  assert.equal(parseEvent({ ...row('Accepted password for root from 198.51.100.10 port 22 ssh2'), _UID: '1001', _EXE: '/usr/bin/logger' }), null);
});
test('сессия, завершение, дедупликация и сохранение курсора', async t => {
  const { config, state, dir } = setup(t);
  const event = row('Accepted password for root from 198.51.100.10 port 5555 ssh2', '1');
  await handleEntry(config, state, event); await handleEntry(config, state, event);
  assert.equal(state.data.stats.success, 1);
  assert.equal(Object.keys(state.data.sessions).length, 1);
  await handleEntry(config, state, row('Disconnected from user root 198.51.100.10 port 5555', '2'));
  await handleEntry(config, state, row('pam_unix(sshd:session): session closed for user root', '3'));
  assert.equal(state.data.stats.session, 1);
  assert.equal(Object.keys(state.data.sessions).length, 0);
  const reopened = createState(dir);
  assert.equal(reopened.data.cursor, '3'); assert.equal(reopened.data.outbox.length, 3);
  assert.equal(reopened.data.outbox.filter(e=>e.kind==='security').length,1);
});
test('порог блокировки, белый список и отключение для пользователя', async t => {
  const { config, state } = setup(t);
  Object.assign(config, { autoBlock: true, blocking: true, maxAttempts: 2, whitelist: ['203.0.113.1'] });
  assert.equal(await handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2')), null);
  assert.equal(await handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2')), '198.51.100.10');
  state.data.settings.users = { admin: { fail2ban: false } };
  for (let i = 0; i < 3; i++) {
    assert.equal(await handleEntry(config, state, row('Failed password for admin from 198.51.100.20 port 2222 ssh2')), null);
    assert.equal(await handleEntry(config, state, row('Failed password for root from 203.0.113.1 port 1111 ssh2')), null);
  }
  assert.equal(await handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2', 'old', Date.now() - 86400000)), null);
});
test('не удаляет уведомление при сетевой ошибке; доставляет при повторе', async t => {
  const { config, state } = setup(t);
  state.enqueue('success', 'test'); state.save();
  await assert.rejects(deliverOne(config, state, { send: async () => { throw new Error('offline'); } }));
  assert.equal(state.data.outbox.length, 1);
  const sent = [];
  await deliverOne(config, state, { send: async (...args) => sent.push(args) });
  assert.equal(sent[0][0], config.owner);
  assert.equal(state.data.outbox.length, 0);
});
test('отправка в тему группы и резервная доставка владельцу', async t => {
  const { config, state } = setup(t, { GROUP_ID: '-100123', TOPIC_FAILURE: '51' });
  state.enqueue('failure', 'test');
  const sent = [];
  await deliverOne(config, state, { send: async (...args) => {
    sent.push(args);
    if (args[0] === config.group) throw Object.assign(new Error('missing topic'), { code: 400 });
  } });
  assert.equal(sent[0][0], '-100123'); assert.equal(sent[0][2].message_thread_id, 51);
  assert.equal(sent[1][0], config.owner);
});
test('обработка Telegram 429 с retry_after', async () => {
  let calls = 0;
  const tg = new Telegram('fake', async () => ({
    status: ++calls === 1 ? 429 : 200,
    json: async () => calls === 1 ? { ok: false, error_code: 429, parameters: { retry_after: 1 } } : { ok: true, result: 42 }
  }));
  assert.equal(await tg.call('sendMessage'), 42); assert.equal(calls, 2);
});
test('валидация опасных имён, ключей и параметров', t => {
  assert.equal(validUsername('root'), false); assert.equal(validUsername('-x'), false); assert.equal(validUsername('admin;id'), false); assert.equal(validUsername('developer'), true);
  assert.throws(() => validateKey('command="bad" ssh-rsa AAAA'));
  const { dir } = setup(t);
  const env = { ENV_FILE: path.join(dir, 'none'), BOT_TOKEN: '123:fake-token', TELEGRAM_CHAT_ID: '-123' };
  assert.throws(() => loadConfig(env), /личным/);
  assert.throws(() => loadConfig({ ...env, TELEGRAM_CHAT_ID: '123', AUTO_BLOCK: 'true' }), /ENABLE_BLOCKING/);
});

test('SQLite импортирует JSON и сохраняет старый файл', t => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'monitor-migrate-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  fs.writeFileSync(path.join(dir,'state.json'),JSON.stringify({cursor:'old',stats:{success:4},history:[{time:Date.now(),type:'success',user:'root'}]}),{mode:0o600});
  const state=createState(dir);
  assert.equal(state.data.stats.success,4);
  assert.equal(state.data.stats.sftp,0);
  assert.ok(fs.existsSync(path.join(dir,'state.sqlite')));
  state.remember('cursor',Date.now());state.save();state.close();
  const next=createState(dir);assert.equal(next.data.stats.success,4);assert.ok(Object.hasOwn(next.data.seen,'cursor'));assert.ok(fs.existsSync(path.join(dir,'state.json')));next.close();
});
test('повторный курсор после другого события не учитывается', async t=>{
  const {config,state}=setup(t);
  const a=row('Failed password for root from 198.51.100.10 port 5555 ssh2','a');
  await handleEntry(config,state,a);
  await handleEntry(config,state,row('Failed password for root from 198.51.100.10 port 5555 ssh2','b'));
  await handleEntry(config,state,a);
  assert.equal(state.data.stats.failure,2);assert.equal(state.data.cursor,'b');
});
test('приоритет и постоянная ошибка не блокируют очередь', async t=>{
  const {config,state}=setup(t);
  state.enqueue('failure','обычное');state.enqueue('success','важное');state.save();
  const sent=[];
  await deliverOne(config,state,{send:async (chat,text)=>{sent.push(text);throw Object.assign(new Error('403'),{code:403});}});
  assert.equal(sent[0],'важное');assert.ok(state.data.outbox.find(e=>e.kind==='success').nextAttemptAt>Date.now());
  await deliverOne(config,state,{send:async (chat,text)=>sent.push(text)});
  assert.equal(sent[1],'обычное');
  state.data.outbox[0].nextAttemptAt=0;
  await deliverOne(config,state,{send:async()=>{throw Object.assign(new Error('400'),{code:400});}});
  assert.equal(state.data.deadLetters.length,1);assert.equal(state.data.outbox.length,0);
});
test('группировка ошибок хранит статистику и создаёт итог', async t=>{
  const {flushIncidents}=await import('../src/monitoring.js');
  const {config,state}=setup(t,{FAILURE_SUMMARY_SECONDS:'30'});
  for(let i=0;i<4;i++)await handleEntry(config,state,row('Failed password for root from 198.51.100.10 port 5555 ssh2'));
  assert.equal(state.data.stats.failure,4);assert.equal(state.data.outbox.length,1);
  flushIncidents(config,state,Date.now()+31000);
  assert.equal(state.data.outbox.length,2);assert.match(state.data.outbox[1].text,/3/);
});
test('CIDR и IPv4-mapped IPv6', async()=>{
  const {matchesIP,normalizeIP,parseRule}=await import('../src/ip.js');
  assert.equal(normalizeIP('::ffff:192.0.2.1'),'192.0.2.1');
  assert.equal(normalizeIP('2001:0db8:0:0:0:0:0:1'),'2001:db8::1');
  assert.ok(matchesIP('192.0.2.44',['192.0.2.0/24']));
  assert.ok(matchesIP('2001:db8::ff',['2001:db8::/32']));
  assert.equal(matchesIP('2001:db9::1',['2001:db8::/32']),false);
  assert.equal(parseRule('192.0.2.1/33'),null);
});
test('отдельный учёт sudo и SFTP без передачи команды sudo',()=>{
  const sudo={...row('root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/echo SECRET'),SYSLOG_IDENTIFIER:'sudo',_EXE:'/usr/bin/sudo'};
  const e=parseEvent(sudo,{watchSudo:true});assert.equal(e.type,'sudo');assert.equal(e.target,'root');assert.doesNotMatch(JSON.stringify(e),/SECRET/);
  const sftp=parseEvent({...row('session opened for local user root from [198.51.100.10]'),SYSLOG_IDENTIFIER:'internal-sftp'},{watchSftp:true});
  assert.equal(sftp.type,'sftp');
});
test('роль наблюдателя не меняет настройки и отвечает в своём чате',async t=>{
  const {createControl}=await import('../src/control.js');
  const {config,state}=setup(t,{VIEWER_IDS:'456'});
  const calls=[];const tg={send:async(...a)=>calls.push(a),call:async()=>({})};
  const ctl=createControl(config,state,tg,()=>{});
  const message=text=>({message:{from:{id:456},chat:{id:456,type:'private'},date:Date.now()/1000,text}});
  await ctl.update(message('/attempts 99'));assert.equal(state.data.settings.maxAttempts,undefined);
  await ctl.update(message('/history'));assert.equal(calls[0][0],'456');
});
test('hub принимает подписанные события, игнорирует дубликаты и отвергает неверную подпись',async t=>{
  const {startHub,publish}=await import('../src/remote.js');
  const {once}=await import('node:events');
  const {config,state}=setup(t);
  const secret='x'.repeat(48);
  const hub=startHub({...config,hubHost:'127.0.0.1',hubPort:0,agentSecrets:'agent1:'+secret},state);
  t.after(()=>hub.close());
  await once(hub,'listening');
  const agent={hubUrl:'http://127.0.0.1:'+hub.address().port,agentId:'agent1',agentSecret:secret,server:'Test server'};
  const event={type:'event',id:crypto.randomUUID(),kind:'success',text:'test'};
  await publish(agent,event);await publish(agent,event);
  assert.equal(state.data.outbox.length,1);
  await assert.rejects(publish({...agent,agentSecret:'y'.repeat(48)},event),/401/);
  await publish(agent,{type:'heartbeat',status:{sessions:2}});assert.equal(state.data.remote.agent1.name,'Test server');
});

test('PostgreSQL требует TLS и не передаёт URL-параметры в драйвер',async()=>{
  const {postgresOptions}=await import('../src/postgres.js');
  const config={databaseUrl:'postgresql://test:p%40ss@example.com:5432/db?sslmode=require',databaseInstance:'server-1'};
  const options=postgresOptions(config);
  assert.equal(options.password,'p@ss');assert.equal(options.ssl.rejectUnauthorized,true);assert.equal(options.database,'db');
  assert.throws(()=>postgresOptions({...config,databaseUrl:'postgresql://test:pass@example.com/db?sslmode=disable'}),/TLS/);
  assert.throws(()=>postgresOptions({...config,databaseUrl:'postgresql://test:pass@example.com/db?pgbouncer=true'}),/pooler/);
});
test('PostgreSQL транзакции и namespace используют параметры',async()=>{
  const {openPostgres}=await import('../src/postgres.js');
  const calls=[];
  const fake={on(){},async connect(){},async end(){},async query(sql,params){calls.push([sql,params]);return {rows:sql.includes('pg_try_advisory_lock')?[{locked:true}]:[]};}};
  const config={databaseUrl:'postgresql://test:pass@example.com/db',databaseInstance:'server-1'};
  const backend=await openPostgres(config,()=>{},()=>fake);
  await backend.write([{section:'history',id:'1',value:'"test"'}],[{section:'history',id:'2'}]);
  assert.ok(calls.some(([sql,p])=>sql.startsWith('INSERT')&&p[0]==='server-1'&&JSON.parse(p[1])[0].value==='"test"'));
  assert.ok(calls.some(([sql])=>sql==='COMMIT'));await backend.close();
});
test('облачная конфигурация и автообновление валидируются',t=>{
  const {config}=setup(t,{DATABASE_TYPE:'postgres',DATABASE_URL:'postgresql://test:pass@example.com/db',DATABASE_INSTANCE:'a1',AUTO_UPDATE_ENABLED:'true',AUTO_UPDATE_INTERVAL_HOURS:'12'});
  assert.equal(config.databaseType,'postgres');assert.equal(config.autoUpdate,true);assert.equal(config.autoUpdateIntervalSeconds,43200);
  assert.throws(()=>setup(t,{DATABASE_TYPE:'postgres'}),/DATABASE_URL/);
});

test('IPinfo не выполняет запросы без токена и для приватных IP',async()=>{
  const {geoInfo}=await import('../src/geo.js');
  const request=async()=>{throw new Error('Запрос не должен выполняться');};
  let calls=0;
  const count=async(...args)=>{calls++;return request(...args);};
  assert.equal(await geoInfo('8.8.8.8',{ipinfoToken:'   ',geoIP:false},count),'');
  assert.equal(await geoInfo('192.168.1.1',{ipinfoToken:'secret'},count),'');
  assert.equal(await geoInfo('::ffff:10.1.2.3',{ipinfoToken:'secret'},count),'');
  assert.equal(calls,0);
});
test('IPinfo Lite, отключение локации и кэширование',async()=>{
  const {geoInfo}=await import('../src/geo.js');
  let calls=0;
  const request=async(url,options)=>{
    calls++;const u=new URL(url);
    assert.equal(u.hostname,'api.ipinfo.io');assert.equal(u.pathname,'/lite/8.8.8.8');assert.equal(u.searchParams.get('token'),'test-lite');assert.equal(options.redirect,'error');
    return {ok:true,json:async()=>({country:'United States',asn:'AS15169',as_name:'Google LLC'})};
  };
  const config={ipinfoToken:'test-lite',ipinfoMode:'lite'};
  const a=await geoInfo('8.8.8.8',config,request);
  assert.match(a,/United States.*AS15169.*Google LLC.*IPinfo/);
  assert.equal(await geoInfo('8.8.8.8',config,request),a);
  assert.equal(calls,1);
  const b=await geoInfo('8.8.8.8',{...config,ipinfoShowLocation:false},request);
  assert.doesNotMatch(b,/United States/);assert.match(b,/AS15169/);
});
test('IPinfo Core и безопасная обработка 429 без fallback',async()=>{
  const {geoInfo}=await import('../src/geo.js');
  const core=await geoInfo('1.1.1.1',{ipinfoToken:'test-core',ipinfoMode:'core'},async url=>{
    assert.equal(new URL(url).pathname,'/lookup/1.1.1.1');
    return {ok:true,json:async()=>({geo:{country:'Australia',region:'Queensland',city:'Brisbane'},asn:{asn:'AS13335',name:'Cloudflare'}})};
  });
  assert.match(core,/Australia.*Brisbane.*AS13335/);
  let calls=0;
  const limited=async()=>{calls++;return {ok:false,status:429,headers:{get:()=> '120'}};};
  const conf={ipinfoToken:'test-limited',geoIP:true};
  assert.equal(await geoInfo('8.8.4.4',conf,limited),'');
  assert.equal(await geoInfo('9.9.9.9',conf,limited),'');
  assert.equal(calls,1);
});
test('старый ipwho.is только при явном включении',async()=>{
  const {geoInfo}=await import('../src/geo.js');
  const value=await geoInfo('208.67.222.222',{ipinfoToken:'',geoIP:true},async url=>{
    assert.equal(new URL(url).hostname,'ipwho.is');
    return {ok:true,json:async()=>({success:true,country:'USA',city:'Example',connection:{isp:'Example ISP',asn:123}})};
  });
  assert.match(value,/Example ISP, AS123/);
});

test('локальный PostgreSQL без TLS разрешён только для loopback',async()=>{
  const {postgresOptions}=await import('../src/postgres.js');
  const base={databaseLocal:true,databaseInstance:'server-1',databaseUrl:'postgresql://monitor:pass@127.0.0.1:5433/db?sslmode=disable'};
  const opts=postgresOptions(base);
  assert.equal(opts.host,'127.0.0.1');assert.equal(opts.port,5433);assert.equal(opts.ssl,false);
  assert.equal(postgresOptions({...base,databaseUrl:'postgresql://monitor:pass@[::1]:5432/db?sslmode=disable'}).ssl,false);
  assert.throws(()=>postgresOptions({...base,databaseUrl:'postgresql://monitor:pass@example.com/db?sslmode=disable'}),/только/);
  assert.throws(()=>postgresOptions({...base,databaseUrl:'postgresql://monitor:pass@192.168.1.1/db?sslmode=disable'}),/только/);
  assert.throws(()=>postgresOptions({...base,databaseLocal:false}),/TLS/);
});
test('настройщик сохраняет локальную БД, не раскрывает URI и сохраняет права 0600',async t=>{
  const {execFileSync}=await import('node:child_process');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'monitor-local-db-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,'.env');
  fs.writeFileSync(file,'# config\nDATABASE_TYPE=sqlite\nDATABASE_SSL_CA=/old/ca.pem\n');
  const uri='postgresql://monitor:temporary-secret@127.0.0.1:5433/db?sslmode=disable';
  const env={...process.env,SETUP_DB_TYPE:'postgres',SETUP_DATABASE_LOCAL:'true',SETUP_DATABASE_URL:uri};
  execFileSync(process.execPath,['scripts/setup-env.js','configure',file],{env});
  const get=key=>execFileSync(process.execPath,['scripts/setup-env.js','get',file,key],{encoding:'utf8'}).trim();
  assert.equal(get('DATABASE_LOCAL'),'true');
  assert.equal(get('DATABASE_HAS_URL'),'true');
  assert.match(fs.readFileSync(file,'utf8'),/DATABASE_SSL_CA=''/);
  assert.equal(fs.statSync(file).mode&0o777,0o600);
  execFileSync(process.execPath,['scripts/setup-env.js','configure',file],{env:{...process.env,SETUP_DB_TYPE:'postgres',SETUP_DATABASE_LOCAL:'true',SETUP_DATABASE_URL:''}});
  assert.ok(fs.readFileSync(file,'utf8').includes(uri));
});

test('новый IP и отпечаток ключа: однократно, отдельно по пользователю, после перезапуска',async t=>{
  const {config,state,dir}=setup(t);
  const fingerprint='SHA256:'+'a'.repeat(43);
  const entry=ip=>row('Accepted publickey for root from '+ip+' port 1234 ssh2: ED25519 '+fingerprint);
  assert.equal(parseEvent(entry('8.8.8.8')).fingerprint,fingerprint);
  await handleEntry(config,state,entry('8.8.8.8'));
  await handleEntry(config,state,entry('8.8.8.8'));
  const reopened=createState(dir);
  await handleEntry(config,reopened,entry('1.1.1.1'));
  const alerts=reopened.data.outbox.filter(e=>e.kind==='security');
  assert.equal(alerts.length,2);
  assert.match(alerts[0].text,/SSH-ключ/);assert.doesNotMatch(alerts[1].text,/SSH-ключ/);
  reopened.close();state.close();
});
test('IPinfo: аналитика и новая страна без повтора; выключение геолокации',async t=>{
  const {enrichAuth}=await import('../src/analytics.js');
  const {geoDetails}=await import('../src/geo.js');
  const {config,state}=setup(t,{IPINFO_TOKEN:'test-stats'});
  const data={country:'United States',country_code:'US',asn:'AS15169',as_name:'Google'};
  const geo=await geoDetails('8.8.8.8',config,async()=>({ok:true,json:async()=>data}));
  assert.equal(geo.country,'US');assert.equal(geo.provider,'Google');
  for(const ip of ['8.8.8.8','1.1.1.1'])await handleEntry(config,state,row('Accepted password for root from '+ip+' port 1234 ssh2'));
  await enrichAuth(config,state,async()=>geo);
  assert.equal(state.data.history[0].country,'US');
  assert.equal(state.data.outbox.filter(x=>x.text.includes('Страна: US')).length,1);
  const hidden=await geoDetails('8.8.8.8',{...config,ipinfoShowLocation:false},async()=>({ok:true,json:async()=>data}));
  assert.equal(hidden.country,'');assert.equal(hidden.provider,'Google');
});
test('снимок пользователей: создание, удаление, группы, UID и sudo',async t=>{
  const {accountSnapshot,compareAccounts}=await import('../src/monitoring.js');
  const {state,config}=setup(t);
  const p='root:x:0:0::/root:/bin/bash\nold:x:1000:1000::/home/old:/bin/bash';
  compareAccounts(config,state,accountSnapshot(p,'root:x:0:\nsudo:x:27:',{'/etc/sudoers':'a'}));
  assert.equal(state.data.outbox.length,0);
  compareAccounts(config,state,accountSnapshot('root:x:0:0::/root:/bin/bash\nnew:x:1001:1001::/home/new:/bin/bash','root:x:0:\nsudo:x:27:root',{'/etc/sudoers':'b'}));
  assert.equal(state.data.outbox.length,4);
  assert.ok(state.data.outbox.some(x=>x.text.includes('Создан пользователь')));
  assert.ok(state.data.outbox.some(x=>x.text.includes('Удалён пользователь')));
  assert.ok(state.data.outbox.some(x=>x.text.includes('sudo:27')));
});
test('мониторинг: два превышения, восстановление, перезагрузка, агент и APT',async t=>{
  const {transition,checkBoot,monitorAgents,cpuPercent,securityPackages}=await import('../src/monitoring.js');
  const {config,state}=setup(t);
  transition(config,state,'cpu',true,'bad','good');
  assert.equal(state.data.outbox.length,0);
  transition(config,state,'cpu',true,'bad','good');transition(config,state,'cpu',true,'bad','good');
  transition(config,state,'cpu',false,'bad','good');
  assert.deepEqual(state.data.outbox.map(x=>x.text),['bad','good']);
  checkBoot(config,state,'old');checkBoot(config,state,'new');checkBoot(config,state,'new');
  assert.equal(state.data.outbox.length,3);
  assert.equal(cpuPercent({idle:100,total:200},{idle:120,total:300}),80);
  const hub={...config,mode:'hub',agentSecrets:'agent1:'+('x'.repeat(40))};
  monitorAgents(hub,state,1000);monitorAgents(hub,state,1000+config.agentTimeout+1);
  state.data.remote.agent1={lastSeen:1000+config.agentTimeout+2};
  monitorAgents(hub,state,1000+config.agentTimeout+2);
  assert.equal(state.data.outbox.length,5);
  assert.deepEqual(securityPackages('Inst openssl [1] (2 Ubuntu:22.04/jammy-security [amd64])\nInst ssh (2 Debian-Security:12/oldstable-security [amd64])\nInst other (2 Ubuntu/jammy-updates [amd64])'),['openssl','ssh']);
});
test('статистика по серверу, график, безопасный CSV и очистка',async t=>{
  const {selectAuth,statsText,statsCSV}=await import('../src/analytics.js');
  const {state}=setup(t);const now=Date.now();
  state.data.history.push({type:'success',time:now,server:'local',ip:'8.8.8.8',country:'US',provider:'=formula'},{type:'failure',time:now,agentId:'a',server:'remote',ip:'1.1.1.1'},{type:'success',time:now-40*86400000,server:'local'});
  const selected=selectAuth(state.data.history,7,'all',now);
  assert.equal(selected.length,2);assert.equal(selectAuth(selected,7,'agent:a',now).length,1);
  assert.match(statsText(selected,7,now),/█/);assert.match(statsCSV(selected),/"'=formula"/);
  state.data.loginSeen.old=now-40*86400000;state.remember('old',now-40*86400000);state.cleanup(30);
  assert.equal(state.data.history.length,2);assert.equal(state.data.loginSeen.old,undefined);assert.equal(state.data.seen.old,undefined);
});
test('агент синхронизирует все авторизации независимо от группировки, хаб не считает повторы',async t=>{
  const {startHub,publish,syncAuth}=await import('../src/remote.js');
  const {once}=await import('node:events');
  const {config,state}=setup(t),agentState=setup(t).state,secret='z'.repeat(48);
  const hub=startHub({...config,hubHost:'127.0.0.1',hubPort:0,agentSecrets:'agent1:'+secret},state);t.after(()=>hub.close());
  await once(hub,'listening');
  const agent={...config,mode:'agent',hubUrl:'http://127.0.0.1:'+hub.address().port,agentId:'agent1',agentSecret:secret,server:'Remote'};
  for(let i=0;i<3;i++)await handleEntry(agent,agentState,row('Failed password for root from 8.8.8.8 port 1234 ssh2'));
  assert.equal(agentState.data.outbox.length,1);
  await syncAuth(agent,agentState);assert.equal(state.data.history.length,3);
  for(const e of agentState.data.history)e.syncPending=true;
  await syncAuth(agent,agentState);assert.equal(state.data.history.length,3);
  await publish(agent,{type:'event',id:crypto.randomUUID(),kind:'failure',text:'alert',structuredAuth:true});
  assert.equal(state.data.history.length,3);assert.equal(state.data.history[0].agentId,'agent1');
});

test('интервал автообновления: 60 секунд по умолчанию, старые часы и приоритет секунд',async t=>{
  const {updateIntervalSeconds}=await import('../src/update-interval.js');
  const {execFileSync}=await import('node:child_process');
  const {config,dir}=setup(t);
  assert.equal(config.autoUpdateIntervalSeconds,60);
  assert.equal(updateIntervalSeconds(),60);
  assert.equal(updateIntervalSeconds({AUTO_UPDATE_INTERVAL_HOURS:'24'}),86400);
  assert.equal(updateIntervalSeconds({AUTO_UPDATE_INTERVAL_HOURS:'24',AUTO_UPDATE_INTERVAL_SECONDS:'60'}),60);
  assert.throws(()=>updateIntervalSeconds({AUTO_UPDATE_INTERVAL_SECONDS:'59'}),/60/);
  assert.throws(()=>updateIntervalSeconds({AUTO_UPDATE_INTERVAL_SECONDS:'604801'}),/604800/);
  const file=path.join(dir,'.env');
  fs.writeFileSync(file,'AUTO_UPDATE_INTERVAL_HOURS=2\n');
  const cmd=(script,args,env=process.env)=>execFileSync(process.execPath,[script,...args],{env,encoding:'utf8'}).trim();
  assert.equal(cmd('scripts/updater-settings.js',[file]).split(' ')[1],'7200');
  assert.equal(cmd('scripts/setup-env.js',['get',file,'AUTO_UPDATE_INTERVAL_SECONDS']),'7200');
  cmd('scripts/setup-env.js',['configure',file],{...process.env,SETUP_AUTO_INTERVAL:'60'});
  assert.equal(cmd('scripts/updater-settings.js',[file]).split(' ')[1],'60');
  assert.doesNotMatch(fs.readFileSync(file,'utf8'),/AUTO_UPDATE_INTERVAL_HOURS=/);
});

test('полный профиль включает мониторинг и не активирует рискованные функции без согласия', async()=>{
  const {fullProfile}=await import('../src/full-profile.js');
  const result=fullProfile({ALERT_CPU_PERCENT:'0',ALERT_DISK_PERCENT:'75',IPINFO_TOKEN:'old-token'},{
    blocking:'false',autoBlock:'true',disconnect:'true',twoFA:'false',ipinfoToken:''
  });
  for (const key of ['ENABLE_SYSTEM_ADMIN','MONITOR_SUDO','MONITOR_SFTP','MONITOR_SSH_FILES','MONITOR_SSH_CONFIG','MONITOR_ACCOUNTS','DAILY_REPORT_ENABLED','ALERT_NEW_IP','ALERT_NEW_COUNTRY','ALERT_NEW_KEY','ALERT_REBOOT','ALERT_AGENT_OFFLINE','ALERT_SECURITY_UPDATES'])assert.equal(result[key],'true',key);
  assert.equal(result.ALERT_CPU_PERCENT,'90');
  assert.equal(result.ALERT_DISK_PERCENT,'75');
  assert.equal(result.ENABLE_BLOCKING,'false');
  assert.equal(result.AUTO_BLOCK,'false');
  assert.equal(result.DISCONNECT_ON_BLOCK,'false');
  assert.equal(result['2FA_ENABLED'],'false');
  assert.equal(result.IPINFO_TOKEN,'');
  assert.throws(()=>fullProfile({MODE:'agent'},{}),/Агент|агент|хаб/);
  assert.throws(()=>fullProfile({}, {blocking:'true',autoBlock:'true'}),/доверенный IP/);
  assert.throws(()=>fullProfile({}, {managedUsers:'root'}),/root/);
});
test('мастер полного профиля сохраняет БД и токены, проверяет разрешения и записывает параметры',async t=>{
  const {execFileSync}=await import('node:child_process');
  const {parseEnv}=await import('node:util');
  const {dir}=setup(t);
  const file=path.join(dir,'.env');
  fs.writeFileSync(file,'BOT_TOKEN=123:fake-token\nTELEGRAM_CHAT_ID=123\nDATABASE_TYPE=sqlite\nMODE=hub\nAGENT_SECRETS=agent1:existing\nIPINFO_TOKEN=existing-token\n');
  const env={...process.env,SETUP_FULL_BLOCKING:'true',SETUP_FULL_AUTO_BLOCK:'true',SETUP_FULL_DISCONNECT:'true',SETUP_FULL_2FA:'true',SETUP_FULL_WHITELIST:'203.0.113.8',SETUP_FULL_USERS:'deploy',SETUP_FULL_SERVICES:'ssh.service,fail2ban.service',SETUP_FULL_LOCATION:'false'};
  const output=execFileSync(process.execPath,['scripts/setup-env.js','full',file],{env,encoding:'utf8'});
  assert.equal(output,'');
  const values=parseEnv(fs.readFileSync(file,'utf8'));
  assert.equal(values.INSTALL_PROFILE,'full');
  assert.equal(values.AUTO_BLOCK,'true');
  assert.equal(values.DISCONNECT_ON_BLOCK,'true');
  assert.equal(values['2FA_ENABLED'],'true');
  assert.equal(values.WHITELIST_IPS,'203.0.113.8');
  assert.equal(values.IPINFO_TOKEN,'existing-token');
  assert.equal(values.IPINFO_SHOW_LOCATION,'false');
  assert.equal(values.DATABASE_TYPE,'sqlite');
  assert.equal(values.MODE,'hub');
  assert.equal(values.BOT_TOKEN,'123:fake-token');
  assert.equal(fs.statSync(file).mode&0o777,0o600);
  execFileSync(process.execPath,['scripts/setup-env.js','manual-profile',file],{encoding:'utf8'});
  assert.equal(parseEnv(fs.readFileSync(file,'utf8')).INSTALL_PROFILE,'manual');
});
