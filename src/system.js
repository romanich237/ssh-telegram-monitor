import fs from 'node:fs';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
import { processStart } from './journal.js';

const exec = promisify(execFile);
const helper = fileURLToPath(new URL('./keys.js', import.meta.url));
const options = { timeout: 10000, maxBuffer: 1024 * 1024, env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C' } };
export const validUsername = name => /^[a-z_][a-z0-9_-]{0,30}$/.test(name) && name !== 'root';
export function users() {
  return fs.readFileSync('/etc/passwd', 'utf8').trim().split('\n').map(line => {
    const [name, , uid, gid, , home, shell] = line.split(':');
    return { name, uid: Number(uid), gid: Number(gid), home, shell };
  }).filter(user => user.uid === 0 || (user.uid >= 1000 && user.uid < 65534 && !/(nologin|false)$/.test(user.shell)));
}
export function manageable(config, state, name) {
  if (!config.systemAdmin) throw new Error('Управление пользователями отключено');
  if (!validUsername(name)) throw new Error('Недопустимое имя пользователя');
  const user = users().find(item => item.name === name && item.uid !== 0);
  if (!user || ![...config.managedUsers, ...state.data.managedUsers].includes(name)) {
    throw new Error('Пользователь не найден или не входит в MANAGED_USERS');
  }
  return user;
}
export async function createUser(config, state, name) {
  if (!config.systemAdmin) throw new Error('Управление пользователями отключено');
  if (!validUsername(name)) throw new Error('Недопустимое имя пользователя');
  // Пароль не передаётся через Telegram; пользователь создаётся с заблокированным паролем.
  await exec('useradd', ['-m', '-s', '/bin/bash', '--', name], options);
  state.data.managedUsers.push(name);
  state.save();
}
export async function deleteUser(config, state, name) {
  manageable(config, state, name);
  // Домашний каталог сохраняется; удаление активного пользователя не форсируется.
  await exec('userdel', ['--', name], options);
  state.data.managedUsers = state.data.managedUsers.filter(item => item !== name);
  state.save();
}
export async function lockPassword(config, state, name) {
  manageable(config, state, name);
  await exec('passwd', ['-l', '--', name], options);
}
export function validateKey(key) {
  const match = key.trim().match(/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]+={0,2})(?: ([^\r\n]*))?$/);
  if (!match || key.length > 12000) throw new Error('Требуется открытый SSH-ключ без параметров');
  const blob = Buffer.from(match[2], 'base64');
  if (blob.length < 8 || blob.length > 8192) throw new Error('Некорректный SSH-ключ');
  const size = blob.readUInt32BE(0);
  if (size > blob.length - 4 || blob.subarray(4, 4 + size).toString() !== match[1]) throw new Error('Некорректный тип SSH-ключа');
  return key.trim();
}
export async function keys(config, state, name, action, value = '') {
  const user = manageable(config, state, name);
  if (action === 'add') value = validateKey(value);
  const { stdout } = await exec(process.execPath, [helper, user.home, action, value], { ...options, uid: user.uid, gid: user.gid });
  return JSON.parse(stdout);
}

export async function fail2ban(config, operation, ip = '') {
  if (!config.blocking) throw new Error('Управление Fail2Ban отключено');
  if (operation === 'bantime') return Number((await exec('fail2ban-client', ['get', config.jail, 'bantime'], options)).stdout.trim());
  if (operation === 'status') return (await exec('fail2ban-client', ['status', config.jail], options)).stdout.trim();
  if (!isIP(ip)) throw new Error('Некорректный IP-адрес');
  if (operation === 'ban' && config.whitelist.includes(ip)) throw new Error('IP находится в белом списке');
  if (!['ban', 'unban'].includes(operation)) throw new Error('Неизвестная операция');
  await exec('fail2ban-client', ['set', config.jail, operation === 'ban' ? 'banip' : 'unbanip', ip], options);
}

export function terminateSession(session) {
  const pid = Number(session.pid);
  if (!Number.isSafeInteger(pid) || pid <= 1 || !session.processStart || processStart(pid) !== session.processStart) return false;
  try {
    const proc = fs.readFileSync('/proc/' + pid + '/cmdline', 'utf8').replace(/\0/g, ' ').trim();
    // Не завершаем слушающий sshd или другой процесс, даже если PID был переиспользован.
    if (!/^(?:sshd|sshd-session): /.test(proc) || !proc.startsWith('sshd: ' + session.user + ' ') && !proc.startsWith('sshd: ' + session.user + '@') && !proc.startsWith('sshd-session: ' + session.user + ' ') && !proc.startsWith('sshd-session: ' + session.user + '@')) return false;
    process.kill(pid, 'SIGTERM');
    return true;
  } catch { return false; }
}

export function dashboard(config, state) {
  const d = state.data;
  const total = os.totalmem(), free = os.freemem();
  return [
    '🖥 ' + config.server,
    'Версия: 4.0.1',
    'Система: ' + os.platform() + ' ' + os.release(),
    'Аптайм: ' + Math.floor(os.uptime() / 3600) + ' ч.',
    'Нагрузка: ' + os.loadavg().map(n => n.toFixed(2)).join(' / '),
    'Память: ' + Math.round((total - free) / 1024 ** 2) + ' / ' + Math.round(total / 1024 ** 2) + ' МБ',
    '✅ Успешные: ' + d.stats.success,
    '❌ Неудачные: ' + d.stats.failure,
    '🚪 Завершённые: ' + d.stats.session,
    'Активные отслеживаемые сессии: ' + Object.keys(d.sessions).length,
    'Очередь: ' + d.outbox.length + ', переполнение: ' + d.dropped
  ].join('\n');
}

export async function reloadService(config, service) {
  if (!config.systemAdmin) throw new Error('Управление системой отключено');
  if (service === 'fail2ban') {
    await exec('fail2ban-client', ['reload'], options);
    return;
  }
  if (service !== 'ssh') throw new Error('Неизвестная служба');
  await exec('sshd', ['-t'], options);
  for (const unit of ['ssh.service', 'sshd.service']) {
    try { await exec('systemctl', ['is-active', '--quiet', unit], options); }
    catch { continue; }
    await exec('systemctl', ['reload', unit], options);
    return;
  }
  throw new Error('Не найдена активная служба SSH');
}
