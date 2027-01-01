import fs from 'node:fs';
import path from 'node:path';
import { parseEnv } from 'node:util';
import { postgresOptions } from '../src/postgres.js';
import { updateIntervalSeconds } from '../src/update-interval.js';
import { fullProfile } from '../src/full-profile.js';

const [action,file]=process.argv.slice(2);
if(!file)throw new Error('Укажите файл конфигурации');
const original=fs.existsSync(file)?fs.readFileSync(file,'utf8'):'';
const values=parseEnv(original);
if(action==='get'){
  const key=process.argv[4];
  if(key==='AUTO_UPDATE_INTERVAL_SECONDS'){console.log(updateIntervalSeconds(values));process.exit(0);}
  if(key==='IPINFO_HAS_TOKEN'){console.log(values.IPINFO_TOKEN?.trim()?'true':'false');process.exit(0);}
  if(key==='DATABASE_HAS_URL'){console.log(values.DATABASE_URL?.trim()?'true':'false');process.exit(0);}
  if(!['DATABASE_TYPE','DATABASE_LOCAL','DATABASE_INSTANCE','AUTO_UPDATE_ENABLED','AUTO_UPDATE_INTERVAL_HOURS','AUTO_UPDATE_ALLOW_PAM','2FA_ENABLED','MODE','ENABLE_BLOCKING','AUTO_BLOCK','DISCONNECT_ON_BLOCK','FAIL2BAN_JAIL','WHITELIST_IPS','MANAGED_USERS','MONITOR_SERVICES','IPINFO_MODE','IPINFO_SHOW_LOCATION'].includes(key))throw new Error('Недопустимый ключ');
  console.log(values[key]||'');process.exit(0);
}
if(action==='manual-profile'){
  if(values.INSTALL_PROFILE==='full')writeUpdates(original,{INSTALL_PROFILE:'manual'});
  process.exit(0);
}
if(action==='full'){
  const option=key=>process.env['SETUP_FULL_'+key];
  const updates=fullProfile(values,{
    blocking:option('BLOCKING'),autoBlock:option('AUTO_BLOCK'),disconnect:option('DISCONNECT'),
    twoFA:option('2FA'),whitelist:option('WHITELIST'),managedUsers:option('USERS'),services:option('SERVICES'),
    ipinfoToken:option('IPINFO_TOKEN'),ipinfoMode:option('IPINFO_MODE'),location:option('LOCATION')
  });
  writeUpdates(original,updates);
  process.exit(0);
}
if(action!=='configure')throw new Error('Неизвестная операция');
const type=process.env.SETUP_DB_TYPE||values.DATABASE_TYPE||'sqlite';
const databaseUrl=process.env.SETUP_DATABASE_URL||values.DATABASE_URL||'';
const localRaw=process.env.SETUP_DATABASE_LOCAL||values.DATABASE_LOCAL||'false';
if(!['true','false','1','0'].includes(localRaw))throw new Error('Некорректный DATABASE_LOCAL');
const databaseLocal=['true','1'].includes(localRaw);
const databaseInstance=process.env.SETUP_DATABASE_INSTANCE||values.DATABASE_INSTANCE||'';
const databaseSSLCA=databaseLocal?'':process.env.SETUP_DATABASE_CA||values.DATABASE_SSL_CA||'';
const bool=value=>value==='1'?'true':value==='0'?'false':value;
const auto=bool(process.env.SETUP_AUTO_UPDATE||values.AUTO_UPDATE_ENABLED||'false');
const interval=String(updateIntervalSeconds(process.env.SETUP_AUTO_INTERVAL?{AUTO_UPDATE_INTERVAL_SECONDS:process.env.SETUP_AUTO_INTERVAL}:values));
const allowPam=bool(process.env.SETUP_ALLOW_PAM||values.AUTO_UPDATE_ALLOW_PAM||'false');
if(!['sqlite','postgres'].includes(type)||!['true','false'].includes(auto)||!['true','false'].includes(allowPam))throw new Error('Некорректные настройки');
if(type==='postgres')postgresOptions({databaseUrl,databaseInstance:databaseInstance||'default',databaseSSLCA,databaseLocal});
const updates={DATABASE_TYPE:type,DATABASE_LOCAL:String(databaseLocal),DATABASE_URL:databaseUrl,DATABASE_INSTANCE:databaseInstance,DATABASE_SSL_CA:databaseSSLCA,AUTO_UPDATE_ENABLED:auto,AUTO_UPDATE_INTERVAL_SECONDS:interval,AUTO_UPDATE_ALLOW_PAM:allowPam};
writeUpdates(original.replace(/^\s*(?:export\s+)?AUTO_UPDATE_INTERVAL_HOURS\s*=.*$/gm,''),updates);

function writeUpdates(source,updates){
for(const value of Object.values(updates))if(/[\r\n\0']/.test(value))throw new Error('Используйте URI с percent-encoding и пути без апострофов/переводов строк');
let next=source;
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
}
