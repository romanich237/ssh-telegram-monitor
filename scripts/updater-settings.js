import fs from 'node:fs';
import { parseEnv } from 'node:util';
import { updateIntervalSeconds } from '../src/update-interval.js';
const file=process.argv[2]||process.env.ENV_FILE||'.env';
const d=fs.existsSync(file)?parseEnv(fs.readFileSync(file,'utf8')):{};
const enabled=['true','1'].includes(String(d.AUTO_UPDATE_ENABLED).toLowerCase());
const interval=updateIntervalSeconds(d);
const allowPam=['true','1'].includes(String(d.AUTO_UPDATE_ALLOW_PAM).toLowerCase());
console.log([enabled?'true':'false',String(interval),allowPam?'true':'false',String(d.DATABASE_TYPE||'sqlite')].join(' '));
