import fs from 'node:fs';
import { parseEnv } from 'node:util';
const file=process.argv[2]||process.env.ENV_FILE||'.env';
const d=fs.existsSync(file)?parseEnv(fs.readFileSync(file,'utf8')):{};
const enabled=['true','1'].includes(String(d.AUTO_UPDATE_ENABLED).toLowerCase());
const interval=Number(d.AUTO_UPDATE_INTERVAL_HOURS||24);
const allowPam=['true','1'].includes(String(d.AUTO_UPDATE_ALLOW_PAM).toLowerCase());
if(!Number.isSafeInteger(interval)||interval<1||interval>168)throw new Error('Некорректный AUTO_UPDATE_INTERVAL_HOURS');
console.log([enabled?'true':'false',String(interval),allowPam?'true':'false',String(d.DATABASE_TYPE||'sqlite')].join(' '));
