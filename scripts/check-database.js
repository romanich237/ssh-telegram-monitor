import { loadConfig } from '../src/config.js';
import { postgresOptions } from '../src/postgres.js';
const config=loadConfig();
if(config.databaseType==='sqlite'){console.log('SQLite: локальное хранение');process.exit(0);}
let client;
try{
  const {Client}=await import('pg');
  client=new Client(postgresOptions(config));
  await client.connect();
  const result=await client.query('SELECT 1 AS ok');
  if(result.rows[0]?.ok!==1)throw new Error('Не удалось проверить соединение');
  console.log(config.databaseLocal?'PostgreSQL: локальное подключение успешно':'PostgreSQL: TLS-подключение успешно');
}catch(error){console.error('Не удалось подключиться к PostgreSQL. Проверьте DATABASE_URL, сеть, права БД и сертификат (для внешнего сервера). Код: '+(error.code||'connection'));process.exitCode=1;}
finally{await client?.end().catch(()=>{});}
