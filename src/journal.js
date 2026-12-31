import { spawn, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isIP } from 'node:net';
import { createInterface } from 'node:readline';
import fs from 'node:fs';

const exec = promisify(execFile);
const login = /^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port (\d+)(?:\s|$)/;
const disconnected = /^(?:Disconnected from|Connection closed by) (?:authenticating |invalid )?user (\S+) (\S+) port (\d+)(?:\s|$)/;
const pamClosed = /^pam_unix\(sshd:session\): session closed for user (\S+)/;
const pamFailed = /^error: PAM: Authentication failure for (?:illegal user )?(\S+) from (\S+)/;

export function parseEvent(entry) {
  if (typeof entry.MESSAGE !== 'string' || !['sshd', 'sshd-session'].includes(entry.SYSLOG_IDENTIFIER ?? entry._COMM)) return null;
  // SYSLOG_IDENTIFIER задаётся отправителем; не доверяем имитации sshd обычным logger.
  if (String(entry._UID) !== '0' && !/^\/(?:usr\/)?(?:sbin\/sshd|lib(?:exec)?\/openssh\/sshd(?:-session)?|libexec\/sshd(?:-session)?)$/.test(entry._EXE || '')) return null;
  const message = entry.MESSAGE;
  const common = { time: Number(entry.__REALTIME_TIMESTAMP) / 1000 || Date.now(), pid: String(entry._PID || ''), boot: String(entry._BOOT_ID || ''), cursor: entry.__CURSOR };
  let match = message.match(login);
  if (match && isIP(match[4])) return { ...common, type: match[1] === 'Accepted' ? 'success' : 'failure', method: match[2], user: match[3], ip: match[4], port: match[5] };
  match = message.match(pamFailed);
  if (match && isIP(match[2]) && !/\[preauth\]/.test(message)) return { ...common, type: 'failure', method: 'PAM', user: match[1], ip: match[2] };
  match = message.match(disconnected);
  if (match && isIP(match[2]) && !message.includes('[preauth]')) return { ...common, type: 'session', user: match[1], ip: match[2], port: match[3] };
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

const baseArgs = ['--no-pager', '-t', 'sshd', '-t', 'sshd-session', '-o', 'json'];
export async function followJournal(state, onEntry, stopping, registerChild) {
  // При первом запуске обрабатываем только новые записи; при перезапуске — с сохранённого курсора.
  if (!state.data.cursor && !state.data.since) {
    const { stdout } = await exec('journalctl', [...baseArgs, '-n', '1'], { timeout: 10000 });
    const row = stdout.trim().split('\n').at(-1);
    if (row && row.startsWith('{')) {
      const entry = JSON.parse(row);
      state.data.cursor = entry.__CURSOR;
      state.data.since = Number(entry.__REALTIME_TIMESTAMP) / 1000;
    } else state.data.since = Date.now();
    state.save();
  }
  while (!stopping()) {
    const resume = state.data.cursor ? ['--after-cursor', state.data.cursor] : ['--since', '@' + (state.data.since / 1000)];
    const child = spawn('journalctl', [...baseArgs, '--follow', '-n', 'all', ...resume], { stdio: ['ignore', 'pipe', 'pipe'] });
    registerChild(child);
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
        await onEntry(entry);
      }
    } catch (error) {
      child.kill();
      throw error;
    }
    const result = await exit;
    registerChild(null);
    if (stopping()) break;
    console.error('journalctl завершился:', result.error?.code || result.code, stderr.trim());
    if (/cursor|seek/i.test(stderr) && state.data.cursor) {
      console.warn('Курсор недоступен; возобновляем по времени последней записи.');
      state.data.cursor = null;
      state.save();
    }
    await new Promise(resolve => setTimeout(resolve, 3000));
  }
}
