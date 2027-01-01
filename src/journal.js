import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isIP } from 'node:net';
import { createInterface } from 'node:readline';
import fs from 'node:fs';
import { normalizeIP } from './ip.js';

const exec = promisify(execFile);
const login = /^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)(?:\s|$)/;
const disconnected = /^(?:Disconnected from|Connection closed by) (?:authenticating |invalid )?user (\S+) (\S+) port (\d+)(?:\s|$)/;
const pamClosed = /^pam_unix\(sshd:session\): session closed for user (\S+)/;
const pamFailed = /^error: PAM: Authentication failure for (?:illegal user )?(\S+) from (\S+)/;

export function parseEvent(entry, config = {}) {
  const identity=entry.SYSLOG_IDENTIFIER ?? entry._COMM;
  const message=entry.MESSAGE;
  const common = { time: Number(entry.__REALTIME_TIMESTAMP) / 1000 || Date.now(), pid: String(entry._PID || ''), boot: String(entry._BOOT_ID || ''), cursor: entry.__CURSOR };
  // Не передаём аргументы sudo: они могут содержать пароли, токены и другие данные.
  if(config.watchSudo && identity==='sudo' && /\/sudo$/.test(entry._EXE||'') && typeof message==='string') {
    const m=message.match(/^\s*(\S+)\s*:\s*.*?USER=(\S+)\s*;\s*COMMAND=/);
    if(m) return {...common,type:'sudo',user:m[1],target:m[2]};
  }
  if(config.watchSftp && ['sshd','sshd-session','sftp-server','internal-sftp'].includes(identity) && typeof message==='string' && (String(entry._UID)==='0'||/\/(?:sshd(?:-session)?|sftp-server)$/.test(entry._EXE||''))) {
    const m=message.match(/^session opened for local user (\S+) from \[([^\]]+)\]/);
    if(m&&isIP(m[2])) return {...common,type:'sftp',user:m[1],ip:normalizeIP(m[2])};
  }
  if (typeof entry.MESSAGE !== 'string' || !['sshd', 'sshd-session'].includes(entry.SYSLOG_IDENTIFIER ?? entry._COMM)) return null;
  // SYSLOG_IDENTIFIER задаётся отправителем; не доверяем имитации sshd обычным logger.
  if (String(entry._UID) !== '0' && !/^\/(?:usr\/)?(?:sbin\/sshd|lib(?:exec)?\/openssh\/sshd(?:-session)?|libexec\/sshd(?:-session)?)$/.test(entry._EXE || '')) return null;
  let match = message.match(login);
  if (match && isIP(match[4])) {
    const fingerprint=match[1]==='Accepted'&&match[2]==='publickey'?message.match(/(?:SHA256:[A-Za-z0-9+/]{20,88}={0,2}|MD5:(?:[a-fA-F0-9]{2}:){15}[a-fA-F0-9]{2})/)?.[0]:undefined;
    return { ...common, type: match[1] === 'Accepted' ? 'success' : 'failure', method: match[2], user: match[3], ip: normalizeIP(match[4]), port: match[5], ...(fingerprint?{fingerprint}:{}) };
  }
  match = message.match(pamFailed);
  if (match && isIP(match[2]) && !/\[preauth\]/.test(message)) return { ...common, type: 'failure', method: 'PAM', user: match[1], ip: normalizeIP(match[2]) };
  match = message.match(disconnected);
  if (match && isIP(match[2]) && !message.includes('[preauth]')) return { ...common, type: 'session', user: match[1], ip: normalizeIP(match[2]), port: match[3] };
  match = message.match(pamClosed);
  if (match) return { ...common, type: 'session', user: match[1] };
  return null;
}

export function processStart(pid) {
  if (!/^\d+$/.test(String(pid)) || Number(pid) < 2) return null;
  try {
    const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8');
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19];
  } catch { return null; }
}

export async function followJournal(state, onEntry, stopping, registerChild, config={}, health={}) {
  const baseArgs=['--no-pager','-t','sshd','-t','sshd-session','-o','json'];
  if(config.watchSudo)baseArgs.push('-t','sudo');
  if(config.watchSftp)baseArgs.push('-t','sftp-server','-t','internal-sftp');
  // При первом запуске обрабатываем только новые записи; при перезапуске — с сохранённого курсора.
  if (!state.data.cursor && !state.data.since) {
    let stdout='';try{({stdout}=await exec('journalctl',[...baseArgs,'-n','1'],{timeout:10000}));}catch(error){console.warn('Журнал временно недоступен:',error.code||error.message);}
    const row = stdout.trim().split('\n').at(-1);
    if (row && row.startsWith('{')) {
      const entry = JSON.parse(row);
      state.data.cursor = entry.__CURSOR;
      state.data.since = Number(entry.__REALTIME_TIMESTAMP) / 1000;
    } else state.data.since = Date.now();
    await state.save();
  }
  while (!stopping()) {
    const resume = state.data.cursor ? ['--after-cursor', state.data.cursor] : ['--since', '@' + (state.data.since / 1000)];
    const child = spawn('journalctl', [...baseArgs, '--follow', '-n', 'all', ...resume], { stdio: ['ignore', 'pipe', 'pipe'] });
    registerChild(child);
    health.journalRunning=true;
    let stderr = '';
    child.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-2000); });
    const exit = new Promise(resolve => {
      child.once('error', error => resolve({ code: 1, error }));
      child.once('close', code => resolve({ code }));
    });
    try {
      for await (const line of createInterface({ input: child.stdout, crlfDelay: Infinity })) {
        if (stopping()) break;
        let entry;
        try { entry = JSON.parse(line); } catch { continue; }
        if (!entry.__CURSOR || entry.__CURSOR === state.data.cursor) continue;
        health.lastJournalEvent=Date.now();
        await onEntry(entry);
      }
    } catch (error) {
      child.kill();
      throw error;
    }
    const result = await exit;
    registerChild(null);
    health.journalRunning=false;
    if (stopping()) break;
    console.error('journalctl завершился:', result.error?.code || result.code, stderr.trim());
    if (/cursor|seek/i.test(stderr) && state.data.cursor) {
      console.warn('Курсор недоступен; возобновляем по времени последней записи.');
      state.data.cursor = null;
      await state.save();
    }
    await new Promise(resolve => setTimeout(resolve, 3000));
  }
}
