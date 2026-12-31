import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { createState } from './state.js';
import { followJournal, parseEvent, processStart } from './journal.js';
import { Telegram, sleep } from './telegram.js';
import { createControl } from './control.js';

const formatTime = time => new Date(time).toLocaleString('ru-RU', { timeZoneName: 'short' });
const shortDuration = ms => {
  const secs = Math.max(0, Math.floor(ms / 1000));
  return Math.floor(secs / 3600) + ' ч. ' + Math.floor(secs / 60) % 60 + ' мин. ' + secs % 60 + ' с.';
};

export function handleEntry(config, state, entry) {
  const d = state.data;
  if (!entry.__CURSOR || entry.__CURSOR === d.cursor) return null;
  const event = parseEvent(entry);
  let autoBan = null;
  if (event) {
    const { user, ip, time, type, pid, port, boot, method } = event;
    const sessionId = Object.keys(d.sessions).find(key => {
      const session = d.sessions[key];
      return session.boot === boot && session.user === user && (session.pid === pid || ip && port && session.ip === ip && session.port === port);
    });
    let text, buttons;
    const base = '\nСервер: ' + config.server + '\nПользователь: ' + user;
    if (type === 'success') {
      if (!sessionId) d.sessions[crypto.randomUUID()] = { user, ip, time, pid, port, boot, processStart: processStart(pid) };
      text = '🟢 Успешная SSH-авторизация' + base + '\nIP: ' + ip + '\nМетод: ' + method;
    } else if (type === 'failure') {
      const now = Date.now();
      // Учитываем только актуальные попытки, даже если journalctl воспроизводит старые записи.
      let count = 1;
      if (time >= now - config.attemptWindow) {
        const previous = d.attempts[ip];
        count = previous && time - previous.first < config.attemptWindow ? previous.count + 1 : 1;
        d.attempts[ip] = { first: count === 1 ? time : previous.first, last: time, count };
      }
      const limit = d.settings.maxAttempts ?? config.maxAttempts;
      text = '🔴 Неудачная SSH-авторизация' + base + '\nIP: ' + ip + '\nМетод: ' + method + '\nПопыток за интервал: ' + count;
      if (config.autoBlock && d.settings.autoBlock !== false && d.settings.users?.[user]?.fail2ban !== false
        && count >= limit && time >= now - config.attemptWindow && !config.whitelist.includes(ip) && !(d.blocks[ip]?.until > now)) autoBan = ip;
    } else if (type === 'session' && sessionId) {
      const session = d.sessions[sessionId];
      event.ip = session.ip;
      text = '🔵 SSH-сессия завершена' + base + '\nIP: ' + session.ip + '\nПродолжительность: ' + shortDuration(time - session.time);
      delete d.sessions[sessionId];
    }
    if (text) {
      d.stats[type]++;
      d.history.push(event);
      if (d.history.length > 500) d.history.shift();
      if (config.blocking && (type === 'success' || type === 'failure') && !config.whitelist.includes(ip)) {
        buttons = { inline_keyboard: [[{ text: '🚫 Заблокировать IP', callback_data: 'block:' + ip }]] };
      }
      state.enqueue(type, text + '\nВремя: ' + formatTime(time), buttons, event.ip);
    }
  }
  d.cursor = entry.__CURSOR;
  d.since = Number(entry.__REALTIME_TIMESTAMP) / 1000 || Date.now();
  state.save();
  return autoBan;
}

const cache = new Map();
async function geoInfo(ip) {
  if (cache.has(ip)) return cache.get(ip);
  if (!ip || /^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1$|::ffff:|f[cd]|fe[89ab])/i.test(ip)) return '';
  try {
    const result = await fetch('https://ipwho.is/' + encodeURIComponent(ip), { signal: AbortSignal.timeout(3000) }).then(res => res.json());
    const location = result.success ? [result.country, result.city, result.connection?.isp].filter(Boolean).join(', ').slice(0, 250) : '';
    if (cache.size >= 1000) cache.delete(cache.keys().next().value);
    cache.set(ip, location);
    return location;
  } catch { return ''; }
}
export async function deliverOne(config, state, telegram) {
  const item = state.data.outbox[0];
  if (!item) return false;
  const target = config.group || config.owner;
  const topics = state.data.topics.group === config.group ? state.data.topics : {};
  const topic = config.topics[item.kind] || topics[item.kind];
  const info = config.geoIP ? await geoInfo(item.ip) : '';
  const text = item.text + (info ? '\nГеолокация: ' + info : '');
  const extra = {};
  if (config.group && topic) extra.message_thread_id = topic;
  if (!config.group && item.buttons) extra.reply_markup = item.buttons;
  try {
    await telegram.send(target, text, extra);
  } catch (error) {
    if (!config.group || ![400, 403].includes(error.code)) throw error;
    // Если группу или тему удалили, пробуем доставить уведомление владельцу.
    await telegram.send(config.owner, text, item.buttons ? { reply_markup: item.buttons } : {});
  }
  const index = state.data.outbox.findIndex(row => row.id === item.id);
  if (index >= 0) state.data.outbox.splice(index, 1);
  state.save();
  return true;
}

function acquireLock(dir) {
  const file = path.join(dir, 'monitor.lock');
  const start = processStart(process.pid);
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const fd = fs.openSync(file, 'wx', 0o600);
      fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, start }));
      fs.closeSync(fd);
      process.once('exit', () => { try { fs.unlinkSync(file); } catch {} });
      return;
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      let old;
      try { old = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { throw new Error('Проверьте файл monitor.lock: уже запущен или аварийно завершился другой экземпляр'); }
      if (!old.start || processStart(old.pid) === old.start) throw new Error('Монитор уже запущен');
      if (attempt === 0) fs.unlinkSync(file);
    }
  }
  throw new Error('Не удалось получить блокировку');
}

async function main() {
  const config = loadConfig();
  const state = createState(config.stateDir);
  acquireLock(config.stateDir);
  const telegram = new Telegram(config.token);
  let stop = false, journalChild, exitTimer;
  const finish = code => {
    if (stop) return;
    stop = true;
    journalChild?.kill();
    control.closePam();
    exitTimer = setTimeout(() => process.exit(code), 1000);
  };
  const control = createControl(config, state, telegram, () => finish(1));
  process.once('SIGINT', () => finish(0));
  process.once('SIGTERM', () => finish(0));
  const bootId = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim().replaceAll('-', '');
  for (const [id, session] of Object.entries(state.data.sessions)) if (session.boot !== bootId) delete state.data.sessions[id];
  state.save();

  try {
    await telegram.call('getMe');
    // Один процесс владеет long polling. При старом webhook необходимо отключить его вручную.
    const webhook = await telegram.call('getWebhookInfo');
    if (webhook.url) throw new Error('У бота активен webhook. Используйте отдельного бота или отключите webhook.');
    await telegram.call('setMyCommands', { commands: [
      { command: 'menu', description: 'Панель управления' }, { command: 'status', description: 'Статус сервера' },
      { command: 'sessions', description: 'SSH-сессии' }, { command: 'history', description: 'История авторизаций' },
      { command: 'users', description: 'Пользователи' }, { command: 'blocks', description: 'Блокировки' }, { command: 'security', description: 'Безопасность' }
    ] }).catch(() => {});
    control.startPam();
    console.log('SSH Telegram Monitor 4.0.0 запущен:', config.server);
    const cleanup = setInterval(() => {
      const now = Date.now();
      for (const [ip, item] of Object.entries(state.data.attempts)) if (now - item.last > config.attemptWindow) delete state.data.attempts[ip];
      for (const [ip, item] of Object.entries(state.data.blocks)) if (item.until < now) delete state.data.blocks[ip];
      for (const [id, session] of Object.entries(state.data.sessions)) if (session.processStart && processStart(session.pid) !== session.processStart && now - session.time > 60000) delete state.data.sessions[id];
      state.save();
    }, 60000);
    cleanup.unref();
    const outbox = async () => {
      while (!stop) {
        try {
          const sent = await deliverOne(config, state, telegram);
          await sleep(sent ? 1100 : 500);
        } catch (error) {
          console.error('Уведомление остаётся в очереди:', error.message);
          await sleep(Math.max(5000, (error.retryAfter || 0) * 1000));
        }
      }
    };
    const inFlight = new Set();
    const journal = followJournal(state, entry => {
      const ip = handleEntry(config, state, entry);
      if (ip) {
        // Не блокируем чтение журнала при вызове Fail2Ban; повторные события не создают параллельных блокировок.
        if (inFlight.has(ip)) return;
        inFlight.add(ip);
        control.applyBlock(ip, 'ban').then(() => {
          state.enqueue('failure', '🚫 Автоматически заблокирован IP: ' + ip + '\nСервер: ' + config.server, { inline_keyboard: [[{ text: '🔓 Разблокировать', callback_data: 'unblock:' + ip }]] }, ip);
          state.save();
        }).catch(() => console.error('Fail2Ban: не удалось заблокировать IP', ip)).finally(() => inFlight.delete(ip));
      }
    }, () => stop, child => { journalChild = child; });
    await Promise.all([journal, control.run(() => stop), outbox()]);
  } catch (error) {
    console.error('Ошибка мониторинга:', error.message);
    finish(1);
  }
  if (!exitTimer) finish(0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
