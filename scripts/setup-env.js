import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from 'node:util';
import { postgresOptions } from '../src/postgres.js';

const [action,file]=process.argv.slice(2);
if(!file)throw new Error('Укажите файл конфигурации');
const original=fs.existsSync(file)?fs.readFileSync(file,'utf8'):'';
const values=parseEnv(original);
if(action==='get'){
  const key=process.argv[4];
  if(!['DATABASE_TYPE','DATABASE_INSTANCE','AUTO_UPDATE_ENABLED','AUTO_UPDATE_INTERVAL_HOURS','AUTO_UPDATE_ALLOW_PAM','2FA_ENABLED'].includes(key))throw new Error('Недопустимый ключ');
  console.log(values[key]||'');process.exit(0);
}
if(action!=='configure')throw new Error('Неизвестная операция');
const type=process.env.SETUP_DB_TYPE||values.DATABASE_TYPE||'sqlite';
const databaseUrl=process.env.SETUP_DATABASE_URL||values.DATABASE_URL||'';
const databaseInstance=process.env.SETUP_DATABASE_INSTANCE||values.DATABASE_INSTANCE||'';
const databaseSSLCA=process.env.SETUP_DATABASE_CA||values.DATABASE_SSL_CA||'';
const auto=process.env.SETUP_AUTO_UPDATE||values.AUTO_UPDATE_ENABLED||'false';
const interval=process.env.SETUP_AUTO_INTERVAL||values.AUTO_UPDATE_INTERVAL_HOURS||'24';
const allowPam=process.env.SETUP_ALLOW_PAM||values.AUTO_UPDATE_ALLOW_PAM||'false';
if(!['sqlite','postgres'].includes(type)||!['true','false'].includes(auto)||!['true','false'].includes(allowPam)||!/^\d+$/.test(interval)||Number(interval)<1||Number(interval)>168)throw new Error('Некорректные настройки');
if(type==='postgres')postgresOptions({databaseUrl,databaseInstance:databaseInstance||'default',databaseSSLCA});
const updates={DATABASE_TYPE:type,DATABASE_URL:databaseUrl,DATABASE_INSTANCE:databaseInstance,DATABASE_SSL_CA:databaseSSLCA,AUTO_UPDATE_ENABLED:auto,AUTO_UPDATE_INTERVAL_HOURS:interval,AUTO_UPDATE_ALLOW_PAM:allowPam};
for(const value of Object.values(updates))if(/[\r\n\0']/.test(value))throw new Error('Используйте URI с percent-encoding и пути без апострофов/переводов строк');
let next=original;
for(const [key,value] of Object.entries(updates)){
  const line=key+"='"+value+"'";
  const re=new RegExp('^\\s*(?:export\\s+)?'+key+'\\s*=.*$','gm');
  next=next.replace(re,'');
  next=next.trimEnd()+'\n'+line+'\n';
}
const tmp=path.join(path.dirname(file),'.monitor-env-'+crypto.randomUUID()+'.tmp');
try{
  fs.writeFileSync(tmp,next,{mode:0o600,flag:'wx'});
  fs.renameSync(tmp,file);
}catch(error){try{fs.unlinkSync(tmp);}catch{}throw error;}
