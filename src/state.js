import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function prepareStateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) {
    throw new Error('STATE_DIR должен принадлежать пользователю процесса и иметь права 0700');
  }
}

// Каждая запись хранится отдельно; старый JSON импортируется один раз без удаления.
export function createState(dir) {
  prepareStateDir(dir);
  const legacy = path.join(dir, 'state.json');
  const file = path.join(dir, 'state.sqlite');
  if (fs.existsSync(file) && !fs.lstatSync(file).isFile()) throw new Error('Недопустимый файл SQLite');
  const db = new DatabaseSync(file);
  fs.chmodSync(file, 0o600);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS records (section TEXT NOT NULL, id TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(section,id));');
  const defaults = {
    cursor: null, since: null, stats: { success: 0, failure: 0, session: 0, sudo: 0, sftp: 0, security: 0 },
    history: [], sessions: {}, attempts: {}, topics: {}, outbox: [], settings: {}, managedUsers: [], blocks: {},
    updateId: 0, dropped: 0, seen: {}, deadLetters: [], audit: [], incidents: {}, remote: {}, health: {}, lastReport: null, securityFiles: {}, pendingBans:{}
  };
  const collections = new Set(['history','sessions','attempts','topics','outbox','settings','blocks','seen','deadLetters','audit','incidents','remote','health','securityFiles','pendingBans']);
  const arrays = new Set(['history','outbox','deadLetters','audit']);
  const data = structuredClone(defaults);
  const previous = new Map();
  const dirtySeen=new Set();
  let sequence = 0;
  let lastTime = 0;
  const stamp = () => { const now=Math.max(Date.now(),lastTime); if(now!==lastTime){lastTime=now;sequence=0;} return String(now).padStart(16,'0')+':'+String(++sequence).padStart(10,'0')+':'+crypto.randomUUID(); };
  const rows = db.prepare('SELECT section,id,value FROM records ORDER BY section,id').all();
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
      if(row.section!=='seen')previous.set(JSON.stringify([row.section,row.id]), row.value);
    }
    data.stats = { ...defaults.stats, ...data.stats };
  }
  for(const name of arrays) for(const item of data[name]) if(item._order) { const [time,num]=item._order.split(':').map(Number); if(time>lastTime){lastTime=time;sequence=num;} else if(time===lastTime) sequence=Math.max(sequence,num); }
  const upsert = db.prepare('INSERT INTO records(section,id,value) VALUES(?,?,?) ON CONFLICT(section,id) DO UPDATE SET value=excluded.value');
  const remove = db.prepare('DELETE FROM records WHERE section=? AND id=?');
  const save = () => {
    const next = new Map();
    for (const [section,value] of Object.entries(data)) {
      if(section==='seen')continue;
      // Для массивов ключ сохраняет порядок; стабильный ID не меняется при удалении первой строки.
      const entries = arrays.has(section) ? value.map((v,i) => {
        if (!v._order) v._order = stamp();
        return [v._order,v];
      }) : collections.has(section) ? Object.entries(value) : [['',value]];
      // Сортировка очереди выполняется при доставке; порядок истории — по времени добавления.
      for (const [id,item] of entries) next.set(JSON.stringify([section,id]),JSON.stringify(item));
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const [key,value] of next) if (previous.get(key) !== value) upsert.run(...JSON.parse(key),value);
      for (const key of previous.keys()) if (!next.has(key)) remove.run(...JSON.parse(key));
      for(const id of dirtySeen)if(Object.hasOwn(data.seen,id))upsert.run('seen',id,JSON.stringify(data.seen[id]));else remove.run('seen',id);
      db.exec('COMMIT');dirtySeen.clear();
    } catch (error) { db.exec('ROLLBACK'); throw error; }
    previous.clear(); for (const [key,value] of next) previous.set(key,value);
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
  };
  if(!rows.length)for(const id of Object.keys(data.seen))dirtySeen.add(id);
  save();
  return { data, save, enqueue, remember, audit, cleanup, close:()=>db.close() };
}
