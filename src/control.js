import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { dashboard, users, createUser, deleteUser, lockPassword, keys, fail2ban, terminateSession, reloadService } from './system.js';
import { sleep } from './telegram.js';

const labels = { success: '✅ Успешные входы', failure: '❌ Неудачные входы', session: '🚪 Завершение сессий', '2fa': '🔐 Подтверждения входа', general: '📢 Общие уведомления' };
const button = (text, callback_data) => ({ text, callback_data });
const keyboard = (...rows) => ({ inline_keyboard: rows });
const menu = keyboard(
  [button('🖥 Статус', 'status'), button('📊 Статистика', 'history')],
  [button('🔌 Сессии', 'sessions'), button('🚫 Блокировки', 'blocks')],
  [button('👥 Пользователи', 'users'), button('🔐 Безопасность', 'security')],
  [button('⚙️ Сервис', 'service')]
);

export function createControl(config, state, telegram, stop) {
  const d = state.data;
  const pending = new Map(), confirmations = new Map();
  let server;
  const isOwner = user => String(user?.id) === config.owner;
  const privateChat = chat => chat?.type === 'private' && String(chat.id) === config.owner;
  const global2fa = () => config.twoFA && (d.settings.twoFA ?? true);
  const twoFARequired = user => global2fa() && ((Object.hasOwn(d.settings.users || {}, user) ? d.settings.users[user].twoFA : undefined) ?? true);
  const userSettings = user => {
    d.settings.users ||= Object.create(null);
    if (!Object.hasOwn(d.settings.users, user)) Object.defineProperty(d.settings.users, user, { value: {}, writable: true, enumerable: true, configurable: true });
    return d.settings.users[user];
  };
  const chatSend = (text, markup) => telegram.send(config.owner, text, markup ? { reply_markup: markup } : {});
  const confirm = async (label, action) => {
    const id = crypto.randomUUID();
    confirmations.set(id, { expires: Date.now() + 60000, action });
    await chatSend(label, keyboard([button('Подтвердить', 'confirm:' + id), button('Отмена', 'cancel:' + id)]));
  };
  async function initTopics() {
    if (!config.group) throw new Error('В .env не задан GROUP_ID');
    for (const [kind, name] of Object.entries(labels)) {
      if (config.topics[kind] || (d.topics.group === config.group && d.topics[kind])) continue;
      const topic = await telegram.call('createForumTopic', { chat_id: config.group, name });
      if (d.topics.group !== config.group) d.topics = { group: config.group };
      d.topics[kind] = topic.message_thread_id;
      state.save();
    }
    await chatSend('✅ Темы настроены.');
  }
  async function applyBlock(ip, operation) {
    await fail2ban(config, operation, ip);
    if (operation === 'ban') {
      const seconds = await fail2ban(config, 'bantime').catch(() => config.blockSeconds);
      d.blocks[ip] = { since: Date.now(), until: seconds === -1 ? Number.MAX_SAFE_INTEGER : Date.now() + (Number.isFinite(seconds) ? seconds : config.blockSeconds) * 1000 };
      if (config.disconnectOnBlock) for (const session of Object.values(d.sessions)) if (session.ip === ip) terminateSession(session);
    } else delete d.blocks[ip];
    state.save();
  }
  const commands = {
    start: async () => chatSend('SSH Telegram Monitor • 4.0.1\nУправление сервером: ' + config.server, menu),
    menu: async () => commands.start(),
    status: async () => chatSend(dashboard(config, state), menu),
    history: async () => chatSend('📊 Последние события\n' + (d.history.slice(-15).reverse().map(e => new Date(e.time).toLocaleString('ru-RU') + ' | ' + labels[e.type] + ' | ' + e.user + ' | ' + (e.ip || '—')).join('\n') || 'Пока нет событий'), menu),
    sessions: async () => {
      const sessions = Object.entries(d.sessions);
      const rows = sessions.slice(0, 20).map(([id, s]) => [button('Завершить: ' + s.user + ' ' + s.ip, 'disconnect:' + id)]);
      await chatSend('🔌 Сессии, замеченные монитором\n' + (sessions.slice(0, 20).map(([,s]) => s.user + ' • ' + s.ip + ' • ' + Math.floor((Date.now() - s.time) / 60000) + ' мин.').join('\n') || 'Нет отслеживаемых сессий') + (sessions.length > 20 ? '\nПоказаны первые 20.' : ''), keyboard(...(config.systemAdmin ? rows : []), [button('Назад', 'menu')]));
    },
    users: async () => {
      const list = users();
      await chatSend('👥 Системные пользователи\n' + list.slice(0, 40).map(u => u.name + ' (UID ' + u.uid + ')' + ((config.managedUsers.includes(u.name) || d.managedUsers.includes(u.name)) ? ' • управляемый' : '')).join('\n') + '\n\n/adduser имя — создать\n/deluser имя — удалить\n/keys имя — ключи\n/addkey имя ключ — добавить\n/delkey имя номер — удалить\n/lockpassword имя — заблокировать пароль', menu);
    },
    blocks: async () => {
      if (!config.blocking) return chatSend('Управление Fail2Ban отключено в .env.', menu);
      await chatSend('🚫 Fail2Ban\n' + await fail2ban(config, 'status') + '\n\n/block IP\n/unblock IP', menu);
    },
    security: async () => chatSend('🔐 Безопасность\nTelegram 2FA: ' + (global2fa() ? 'включена' : 'выключена') + '\nАвтоблокировка: ' + (config.autoBlock && (d.settings.autoBlock ?? true) ? 'включена' : 'выключена') + '\nЛимит: ' + (d.settings.maxAttempts ?? config.maxAttempts) + '\n\n/user2fa имя on|off\n/userf2b имя on|off\n/attempts число', keyboard(
      [button('Переключить 2FA', 'toggle2fa'), button('Переключить автоблок', 'toggleblock')], [button('Назад', 'menu')]
    )),
    service: async () => chatSend('⚙️ Перезапуск доступен при использовании systemd или PM2 с автоперезапуском.', keyboard([button('Перезапустить монитор', 'restart')], ...(config.systemAdmin ? [[button('Обновить SSH', 'reload:ssh'), button('Обновить Fail2Ban', 'reload:fail2ban')]] : []), [button('Назад', 'menu')])),
    init: initTopics,
    adduser: async name => { await createUser(config, state, name); await chatSend('✅ Создан пользователь ' + name + '. Пароль заблокирован; добавьте SSH-ключ.'); },
    deluser: async name => confirm('Удалить пользователя ' + name + '? Домашний каталог сохранится.', async () => { await deleteUser(config, state, name); await chatSend('✅ Пользователь удалён.'); }),
    keys: async name => {
      const list = await keys(config, state, name, 'list');
      await chatSend('🔑 Ключи ' + name + '\n' + (list.slice(0, 20).map(item => item.index + '. ' + item.line.slice(0, 180)).join('\n') || 'Нет ключей') + '\n/delkey ' + name + ' номер');
    },
    addkey: async (name, ...key) => { const result = await keys(config, state, name, 'add', key.join(' ')); await chatSend(result.changed ? '✅ Ключ добавлен.' : 'Ключ уже существует.'); },
    delkey: async (name, number) => {
      const list = await keys(config, state, name, 'list');
      const key = list.find(item => item.index === Number(number));
      if (!key) throw new Error('Ключ не найден');
      await confirm('Удалить SSH-ключ ' + name + ' №' + number + '?\n' + key.line.slice(0, 180), async () => { await keys(config, state, name, 'delete', key.line); await chatSend('✅ Ключ удалён.'); });
    },
    lockpassword: async name => confirm('Заблокировать пароль пользователя ' + name + '?', async () => { await lockPassword(config, state, name); await chatSend('✅ Пароль заблокирован.'); }),
    block: async ip => confirm('Заблокировать IP ' + ip + '?', async () => { await applyBlock(ip, 'ban'); await chatSend('🚫 IP заблокирован: ' + ip); }),
    unblock: async ip => { await applyBlock(ip, 'unban'); await chatSend('🔓 IP разблокирован: ' + ip); },
    enable2fa: async () => { if (!config.twoFA) throw new Error('Сначала включите 2FA_ENABLED и настройте PAM'); d.settings.twoFA = true; state.save(); await chatSend('✅ 2FA включена.'); },
    disable2fa: async () => confirm('Отключить подтверждение входов в Telegram?', async () => { d.settings.twoFA = false; state.save(); await chatSend('2FA отключена.'); }),
    user2fa: async (name, mode) => setUser(name, mode, 'twoFA'),
    userf2b: async (name, mode) => setUser(name, mode, 'fail2ban'),
    attempts: async value => {
      const n = Number(value);
      if (!Number.isSafeInteger(n) || n < 1 || n > 1000) throw new Error('Укажите число от 1 до 1000');
      d.settings.maxAttempts = n;
      state.save();
      await chatSend('✅ Лимит неудачных попыток: ' + n);
    }
  };
  async function setUser(name, mode, setting) {
    if (!users().some(user => user.name === name) || !['on', 'off'].includes(mode)) throw new Error('Укажите существующего пользователя и on либо off');
    if (setting === 'twoFA' && !config.twoFA || setting === 'fail2ban' && !config.blocking) throw new Error('Функция отключена в .env');
    const action = async () => { userSettings(name)[setting] = mode === 'on'; state.save(); await chatSend('✅ Настройка сохранена для ' + name); };
    if (mode === 'off') await confirm('Выключить защиту ' + setting + ' для ' + name + '?', action);
    else await action();
  }
  async function callback(query) {
    if (!isOwner(query.from) || !privateChat(query.message?.chat)) {
      await telegram.call('answerCallbackQuery', { callback_query_id: query.id, text: 'Нет доступа', show_alert: true });
      return;
    }
    telegram.call('answerCallbackQuery', { callback_query_id: query.id }, 1).catch(() => {});
    const [action, ...parts] = String(query.data || '').split(':');
    const id = parts.join(':');
    if (['approve', 'deny'].includes(action)) {
      const item = pending.get(id);
      if (!item) return chatSend('Запрос уже завершён или истёк.');
      item.finish(action === 'approve');
      return;
    }
    if (action === 'confirm' || action === 'cancel') {
      const item = confirmations.get(id);
      confirmations.delete(id);
      if (!item || item.expires < Date.now()) return chatSend('Подтверждение устарело.');
      if (action === 'confirm') await item.action();
      return;
    }
    if (action === 'disconnect') {
      if (!config.systemAdmin) throw new Error('Управление системой отключено');
      const session = d.sessions[id];
      if (!session) throw new Error('Сессия уже завершена');
      return confirm('Завершить сессию ' + session.user + ' с IP ' + session.ip + '?', async () => {
        if (!terminateSession(session)) throw new Error('Не удалось безопасно идентифицировать процесс сессии');
        await chatSend('✅ Сигнал завершения отправлен.');
      });
    }
    if (action === 'block' || action === 'unblock') return commands[action](id);
    if (action === 'toggle2fa') return global2fa() ? commands.disable2fa() : commands.enable2fa();
    if (action === 'toggleblock') {
      if (!config.autoBlock) throw new Error('AUTO_BLOCK отключён в .env');
      const change = async () => { d.settings.autoBlock = !(d.settings.autoBlock ?? true); state.save(); await commands.security(); };
      return d.settings.autoBlock !== false ? confirm('Отключить автоблокировку?', change) : change();
    }
    if (action === 'reload' && ['ssh', 'fail2ban'].includes(id)) return confirm('Перечитать конфигурацию ' + id + '?', async () => { await reloadService(config, id); await chatSend('✅ Конфигурация перечитана.'); });
    if (action === 'restart') return confirm('Перезапустить монитор?', async () => { await chatSend('Перезапуск…'); stop(); });
    if (['menu', 'status', 'history', 'sessions', 'users', 'blocks', 'security', 'service'].includes(action)) await commands[action]();
  }
  async function update(item) {
    if (item.callback_query) return callback(item.callback_query);
    const msg = item.message;
    if (!msg || !isOwner(msg.from) || typeof msg.text !== 'string' || Date.now() / 1000 - msg.date > 180) return;
    const [raw, ...args] = msg.text.trim().split(/\s+/);
    const command = raw.slice(1).split('@')[0];
    if (!raw.startsWith('/') || !Object.hasOwn(commands, command)) return;
    if (!privateChat(msg.chat) && !(command === 'init' && String(msg.chat.id) === config.group)) return;
    await commands[command](...args);
  }
  async function run(stopping) {
    while (!stopping()) {
      try {
        const batch = await telegram.call('getUpdates', { offset: d.updateId, timeout: 20, allowed_updates: ['message', 'callback_query'] }, 1);
        for (const item of batch) {
          if (stopping()) break;
          // Команды с побочными эффектами не воспроизводятся после аварийного перезапуска.
          d.updateId = item.update_id + 1;
          state.save();
          try { await update(item); }
          catch (error) {
            const message = error.cmd || error.code && !Number.isInteger(error.code) ? 'Системная операция не выполнена. Проверьте права и настройки.' : error.message;
            await chatSend('⚠️ ' + message).catch(() => {});
          }
        }
      } catch (error) {
        console.error('Получение команд:', error.message);
        await sleep(Math.max(3000, (error.retryAfter || 0) * 1000));
      }
      for (const [id, item] of confirmations) if (item.expires < Date.now()) confirmations.delete(id);
    }
  }
  function startPam() {
    if (process.getuid() !== 0) return;
    const socket = path.join(config.stateDir, 'pam.sock');
    try {
      if (!fs.lstatSync(socket).isSocket()) throw new Error('pam.sock не является сокетом');
      fs.unlinkSync(socket);
    } catch (error) { if (error.code !== 'ENOENT') throw error; }
    server = net.createServer(client => {
      client.on('error', () => {});
      client.setTimeout((config.twoFATimeout + 5) * 1000, () => client.destroy());
      let data = '', received = false, finish;
      client.on('data', chunk => {
        if (received) return;
        data += chunk;
        if (data.length > 2048) return client.destroy();
        if (!data.includes('\n')) return;
        received = true;
        let req;
        try { req = JSON.parse(data); } catch { return client.end('deny\n'); }
        if (!req || typeof req.user !== 'string' || req.user.length > 128 || !net.isIP(req.ip)) return client.end('deny\n');
        if (!twoFARequired(req.user) || config.twoFAWhitelist.includes(req.ip)) return client.end('ok\n');
        if (pending.size >= 50) return client.end('deny\n');
        const id = crypto.randomUUID();
        const timer = setTimeout(() => finish(false), config.twoFATimeout * 1000);
        finish = allowed => {
          if (!pending.delete(id)) return;
          clearTimeout(timer);
          if (!client.destroyed) client.end(allowed ? 'ok\n' : 'deny\n');
          state.enqueue('2fa', (allowed ? '✅ Вход разрешён' : '❌ Вход не разрешён') + '\nСервер: ' + config.server + '\nПользователь: ' + req.user + '\nIP: ' + req.ip);
          state.save();
        };
        pending.set(id, { finish });
        chatSend('🔐 Подтверждение SSH-входа\nСервер: ' + config.server + '\nПользователь: ' + req.user + '\nIP: ' + req.ip + '\nВремя на решение: ' + config.twoFATimeout + ' с.', keyboard([button('✅ Разрешить', 'approve:' + id), button('❌ Отклонить', 'deny:' + id)]))
          .catch(() => finish(false));
      });
      client.on('close', () => { if (finish) finish(false); });
    });
    server.on('error', error => { console.error('PAM:', error.code); stop(); });
    server.listen(socket, () => fs.chmodSync(socket, 0o600));
  }
  function closePam() {
    for (const p of pending.values()) p.finish(false);
    server?.close();
  }
  return { run, startPam, closePam, applyBlock };
}
