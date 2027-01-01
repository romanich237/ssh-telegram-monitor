import fs from 'node:fs';
import { parseEnv } from 'node:util';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sleep } from './telegram.js';
import { DEFAULT_UPDATE_INTERVAL_SECONDS, updateIntervalSeconds } from './update-interval.js';
import { VERSION } from './version.js';
const root=fileURLToPath(new URL('../',import.meta.url));
let stop=false,child;
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{stop=true;child?.kill();process.exit(0);});
while(!stop){
  let interval=DEFAULT_UPDATE_INTERVAL_SECONDS;
  try {
    const env=parseEnv(fs.readFileSync(root+'.env','utf8'));
    interval=updateIntervalSeconds(env);
    if(['true','1'].includes(String(env.AUTO_UPDATE_ENABLED).toLowerCase())){
      await new Promise(resolve=>{
        child=spawn('bash',[root+'update.sh','--pm2','--auto'],{cwd:root,env:{...process.env,SSH_MONITOR_NODE:process.execPath},stdio:'inherit'});
        child.once('error',()=>resolve());child.once('close',()=>resolve());
      });
      child=null;
      // PM2 перезапустит обновившийся процесс с новым кодом.
      const installed=JSON.parse(fs.readFileSync(root+'package.json','utf8')).version;
      if(installed!==VERSION)process.exit(0);
    }
  } catch{console.error('Не удалось проверить автообновление');}
  await sleep(interval*1000);
}
