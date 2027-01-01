import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openPostgres } from './postgres.js';

export function prepareStateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) {
    throw new Error('STATE_DIR должен принадлежать пользователю процесса и иметь права 0700');
  }
}

// SQLite сохраняет записи транзакционно; PostgreSQL использует тот же формат строк.
function sqliteStorage(dir) {
  const file=path.join(dir,'state.sqlite');
  if(fs.existsSync(file)&&!fs.lstatSync(file).isFile())throw new Error('Недопустимый файл SQLite');
  const db=new DatabaseSync(file);
  fs.chmodSync(file,0o600);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS records (section TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(section,id));');
  const put=db.prepare('INSERT INTO records(section,id,value) VALUES(?,?,?) ON CONFLICT(section,id) DO UPDATE SET value=excluded.value');
  const remove=db.prepare('DELETE FROM records WHERE section=? AND id=?');
  return {read:()=>db.prepare('SELECT section,id,value FROM records ORDER BY section,id').all(),write(upserts,deletes){
    db.exec('BEGIN IMMEDIATE');
    try{for(const r of upserts)put.run(r.section,r.id,r.value);for(const r of deletes)remove.run(r.section,r.id);db.exec('COMMIT');}
    catch(error){db.exec('ROLLBACK');throw error;}
  },close:()=>db.close()};
}
function readLocalRows(dir) {
  const file=path.join(dir,'state.sqlite');
  if(!fs.existsSync(file))return [];
  if(!fs.lstatSync(file).isFile())throw new Error('Недопустимый файл SQLite');
  const db=new DatabaseSync(file,{readOnly:true});
  try{return db.prepare('SELECT section,id,value FROM records ORDER BY section,id').all();}finally{db.close();}
}
export function createState(dir,config={},onFatal=()=>{}) {
  prepareStateDir(dir);
  if(config.databaseType==='postgres')return createRemoteState(dir,config,onFatal);
  const storage=sqliteStorage(dir);
  return buildState(dir,storage,storage.read());
}
async function createRemoteState(dir,config,onFatal) {
  const storage=await openPostgres(config,onFatal);
  try {
    const rows=await storage.read();
    // Импортируем локальную SQLite только в совершенно пустое пространство БД.
    const source=rows.length?rows:readLocalRows(dir);
    const state=buildState(dir,storage,source,rows.length===0);
    await state.save();return state;
  }catch(error){await storage.close();throw error;}
}
function buildState(dir,storage,rows,importing=false) {
  const legacy=path.join(dir,'state.json');
  const defaults = {
    cursor: null, since: null, stats: { success: 0, failure: 0, session: 0, sudo: 0, sftp: 0, security: 0 },
    history: [], sessions: {}, attempts: {}, topics: {}, outbox: [], settings: {}, managedUsers: [], blocks: {},
    updateId: 0, dropped: 0, seen: {}, deadLetters: [], audit: [], incidents: {}, remote: {}, health: {}, lastReport: null, securityFiles: {}, pendingBans:{}, loginSeen:{}, loginBaseline:false, accounts:null
  };
  const collections = new Set(['history','sessions','attempts','topics','outbox','settings','blocks','seen','deadLetters','audit','incidents','remote','health','securityFiles','pendingBans','loginSeen']);
  const arrays = new Set(['history','outbox','deadLetters','audit']);
  const data = structuredClone(defaults);
  const previous = new Map();
  const dirtySeen=new Set();
  let sequence = 0;
  let lastTime = 0;
  const stamp = () => { const now=Math.max(Date.now(),lastTime); if(now!==lastTime){lastTime=now;sequence=0;} return String(now).padStart(16,'0')+':'+String(++sequence).padStart(10,'0')+':'+crypto.randomUUID(); };
  if (rows.length === 0 && fs.existsSync(legacy)) {
    const old = JSON.parse(fs.readFileSync(legacy, 'utf8'));
    for (const key of Object.keys(defaults)) if (Object.hasOwn(old,key)) data[key] = old[key];
    data.stats = { ...defaults.stats, ...data.stats };
  } else {
    for (const row of rows) {
      if (!Object.hasOwn(defaults,row.section)) continue;
      const value = JSON.parse(row.value);
      if (arrays.has(row.section)) data[row.section].push(value);
      else if (collections.has(row.section)) Object.defineProperty(data[row.section], row.id, { value, enumerable:true, writable:true, configurable:true });
      else data[row.section] = value;
      if(!importing&&row.section!=='seen')previous.set(JSON.stringify([row.section,row.id]), row.value);
    }
    data.stats = { ...defaults.stats, ...data.stats };
  }
  for(const name of arrays) for(const item of data[name]) if(item._order) { const [time,num]=item._order.split(':').map(Number); if(time>lastTime){lastTime=time;sequence=num;} else if(time===lastTime) sequence=Math.max(sequence,num); }
  let queue=Promise.resolve(),failure=null,closed=false;
  function collect() {
    const next=new Map(),upserts=[],deletes=[];
    for(const [section,value] of Object.entries(data)) {
      if(section==='seen')continue;
      const entries=arrays.has(section)?value.map(v=>{if(!v._order)v._order=stamp();return[v._order,v];}):collections.has(section)?Object.entries(value):[['',value]];
      for(const [id,item] of entries)next.set(JSON.stringify([section,id]),JSON.stringify(item));
    }
    for(const [key,value] of next)if(previous.get(key)!==value){const [section,id]=JSON.parse(key);upserts.push({section,id,value});}
    for(const key of previous.keys())if(!next.has(key)){const [section,id]=JSON.parse(key);deletes.push({section,id});}
    const seen=new Set(dirtySeen);
    for(const id of seen)if(Object.hasOwn(data.seen,id))upserts.push({section:'seen',id,value:JSON.stringify(data.seen[id])});else deletes.push({section:'seen',id});
    return {next,upserts,deletes,seen};
  }
  function commit(snapshot) {
    previous.clear();for(const [key,value] of snapshot.next)previous.set(key,value);
  }
  const save=()=>{
    if(closed)throw new Error('База данных закрыта');
    if(!storage.async){
      const snapshot=collect();
      if(snapshot.upserts.length||snapshot.deletes.length)storage.write(snapshot.upserts,snapshot.deletes);
      dirtySeen.clear();commit(snapshot);return;
    }
    // Для облака все транзакции выполняются последовательно. Ждём COMMIT до продвижения курсора.
    const result=queue.then(async()=>{
      if(failure)throw failure;
      const snapshot=collect();
      for(const id of snapshot.seen)dirtySeen.delete(id);
      try {
        if(snapshot.upserts.length||snapshot.deletes.length)await storage.write(snapshot.upserts,snapshot.deletes);
        commit(snapshot);
      }catch(error){for(const id of snapshot.seen)dirtySeen.add(id);failure=error;throw error;}
    });
    queue=result.catch(()=>{});
    return result;
  };
  const enqueue = (kind, text, buttons = null, ip = null, extra = {}) => {
    const priority = ['2fa','security','success','general'].includes(kind) ? 1 : 0;
    if (data.outbox.length >= 2000) {
      const victim = data.outbox.findIndex(item => !(item.priority ?? ['2fa','security','success','general'].includes(item.kind)));
      if(victim < 0 && !priority) { data.dropped++; return; }
      data.outbox.splice(victim < 0 ? 0 : victim,1); data.dropped++;
    }
    data.outbox.push({ id: crypto.randomUUID(), kind, text, buttons, ip, priority, createdAt:Date.now(), _order:stamp(), ...extra });
  };
  const remember = (cursor, time) => {
    if (!cursor) return;
    Object.defineProperty(data.seen,cursor,{value:time,enumerable:true,writable:true,configurable:true});dirtySeen.add(cursor);
    const keys=Object.keys(data.seen);
    if(keys.length>20000) for(const key of keys.sort((a,b)=>data.seen[a]-data.seen[b]).slice(0,keys.length-19000)) {delete data.seen[key];dirtySeen.add(key);}
  };
  const audit = (action, result, detail = '') => {
    data.audit.push({time:Date.now(), action, result, detail:String(detail).slice(0,400), _order:stamp()});
    if(data.audit.length>1000) data.audit.shift();
  };
  const cleanup = (retentionDays = 30) => {
    const cutoff=Date.now()-retentionDays*86400000;
    data.history=data.history.filter(e=>e.time>=cutoff).slice(-10000);
    data.audit=data.audit.filter(e=>e.time>=cutoff);
    data.deadLetters=data.deadLetters.filter(e=>e.failedAt>=cutoff).slice(-500);
    for(const [key,time] of Object.entries(data.loginSeen))if(time<cutoff)delete data.loginSeen[key];
    for(const [key,time] of Object.entries(data.seen))if(time<cutoff){delete data.seen[key];dirtySeen.add(key);}
  };
  if(!rows.length||importing)for(const id of Object.keys(data.seen))dirtySeen.add(id);
  if(!storage.async)save();
  return {data,save,enqueue,remember,audit,cleanup,backend:storage.async?'postgres':'sqlite',close:()=>{closed=true;return storage.async?queue.then(()=>storage.close()):storage.close();}};
}
