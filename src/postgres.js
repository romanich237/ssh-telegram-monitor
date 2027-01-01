import fs from 'node:fs';
import { createHash } from 'node:crypto';

// TLS обязателен для внешней БД; локальный явно выбранный сервер допускает loopback без TLS.
export function postgresOptions(config) {
  let url;
  try {url=new URL(config.databaseUrl);}catch{throw new Error('DATABASE_URL должен быть PostgreSQL URI');}
  if(!['postgres:','postgresql:'].includes(url.protocol)||!url.hostname||!url.username||!url.pathname.slice(1)||url.hash)throw new Error('Некорректный DATABASE_URL');
  const mode=url.searchParams.get('sslmode');
  const host=url.hostname.replace(/^\[|\]$/g,'');
  const local=config.databaseLocal===true;
  if(local) {
    if(!['127.0.0.1','::1'].includes(host))throw new Error('DATABASE_LOCAL разрешён только для 127.0.0.1 или ::1');
    if(mode&&mode!=='disable')throw new Error('Локальный PostgreSQL использует sslmode=disable');
    if(url.searchParams.get('channel_binding')==='require')throw new Error('channel_binding требует TLS');
    if(config.databaseSSLCA)throw new Error('Для DATABASE_LOCAL не требуется DATABASE_SSL_CA');
  } else if(mode&&!['require','verify-ca','verify-full'].includes(mode))throw new Error('Для PostgreSQL требуется защищённое TLS-подключение');
  // Не передаём URI напрямую драйверу: параметры sslmode URI могут заменить объект ssl.
  const allowed=new Set(['sslmode','channel_binding','application_name','connect_timeout','pgbouncer']);
  for(const key of url.searchParams.keys())if(!allowed.has(key))throw new Error('Неподдерживаемый параметр DATABASE_URL: '+key);
  if(url.searchParams.get('pgbouncer')==='true')throw new Error('Используйте прямое соединение или session pooler, а не transaction pooler');
  if(!/^[a-zA-Z0-9._-]{1,100}$/.test(config.databaseInstance))throw new Error('Некорректный DATABASE_INSTANCE');
  const ssl=local?false:{rejectUnauthorized:true};
  if(!local&&config.databaseSSLCA)ssl.ca=fs.readFileSync(config.databaseSSLCA,'utf8');
  return {
    host,port:Number(url.port)||5432,
    user:decodeURIComponent(url.username),password:decodeURIComponent(url.password),database:decodeURIComponent(url.pathname.slice(1)),
    ssl,enableChannelBinding:url.searchParams.get('channel_binding')==='require',
    connectionTimeoutMillis:10000,query_timeout:15000,statement_timeout:12000,keepAlive:true,
    application_name:'ssh-telegram-monitor'
  };
}
const table='ssh_telegram_monitor_records';
const sanitized=error=>new Error('PostgreSQL: операция не выполнена ('+String(error?.code||'connection').replace(/[^a-zA-Z0-9_]/g,'').slice(0,40)+')');

export async function openPostgres(config, onFatal=()=>{}, clientFactory) {
  let client,closed=false,failed=false;
  const fail=error=>{if(!failed&&!closed){failed=true;onFatal(sanitized(error));}};
  try {
    const options=postgresOptions(config);
    if(clientFactory)client=clientFactory(options);
    else {
      let Client;try{({Client}=await import('pg'));}catch{throw new Error('Для PostgreSQL установите pg: npm ci --include=optional');}
      client=new Client(options);
    }
    client.on?.('error',fail);
    await client.connect();
    // Отдельная сессия и advisory lock не позволяют двум процессам писать один namespace.
    const lock=createHash('sha256').update('ssh-telegram-monitor:'+config.databaseInstance).digest().readBigInt64BE().toString();
    const result=await client.query('SELECT pg_try_advisory_lock($1::bigint) AS locked',[lock]);
    if(!result.rows[0]?.locked)throw new Error('DATABASE_INSTANCE уже используется другим монитором');
    await client.query('CREATE TABLE IF NOT EXISTS '+table+' (instance text NOT NULL, section text NOT NULL, id text NOT NULL, value text NOT NULL, PRIMARY KEY(instance,section,id))');
    const read=()=>client.query('SELECT section,id,value FROM '+table+' WHERE instance=$1 ORDER BY section,id',[config.databaseInstance]).then(r=>r.rows);
    async function write(upserts,deletes) {
      if(failed||closed)throw new Error('Подключение PostgreSQL закрыто');
      try {
        await client.query('BEGIN');
        // Записи передаём параметрами, группами; не вставляем значения в SQL-строку.
        for(let i=0;i<upserts.length;i+=1000)await client.query(
          'INSERT INTO '+table+' (instance,section,id,value) SELECT $1,r.section,r.id,r.value FROM jsonb_to_recordset($2::jsonb) AS r(section text,id text,value text) ON CONFLICT(instance,section,id) DO UPDATE SET value=excluded.value',
          [config.databaseInstance,JSON.stringify(upserts.slice(i,i+1000))]
        );
        for(let i=0;i<deletes.length;i+=1000)await client.query(
          'DELETE FROM '+table+' a USING jsonb_to_recordset($2::jsonb) AS r(section text,id text) WHERE a.instance=$1 AND a.section=r.section AND a.id=r.id',
          [config.databaseInstance,JSON.stringify(deletes.slice(i,i+1000))]
        );
        await client.query('COMMIT');
      } catch(error) {
        try{await client.query('ROLLBACK');}catch{}
        fail(error);throw sanitized(error);
      }
    }
    return {read,write,async:true,close:async()=>{closed=true;await client.end().catch(()=>{});}};
  }catch(error){closed=true;await client?.end?.().catch(()=>{});if(error.message?.startsWith('DATABASE_INSTANCE')||error.message?.startsWith('Для PostgreSQL')||!client)throw error;throw sanitized(error);}
}
