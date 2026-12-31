import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseEvent } from '../src/journal.js';
import { loadConfig } from '../src/config.js';
import { createState } from '../src/state.js';
import { handleEntry, deliverOne } from '../src/index.js';
import { Telegram } from '../src/telegram.js';
import { validUsername, validateKey } from '../src/system.js';

const row = (msg, cursor = crypto.randomUUID(), time = Date.now()) => ({
  MESSAGE: msg, SYSLOG_IDENTIFIER: 'sshd', _UID: '0', _PID: '12345', _BOOT_ID: 'test-boot',
  __REALTIME_TIMESTAMP: String(time * 1000), __CURSOR: cursor
});
function setup(t, overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-monitor-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const config = loadConfig({ ENV_FILE: path.join(dir, 'none'), BOT_TOKEN: '123:fake-token', TELEGRAM_CHAT_ID: '123456', ...overrides });
  return { dir, config, state: createState(dir) };
}

test('успешная авторизация по ключу и IPv6', () => {
  const e = parseEvent(row('Accepted publickey for root from 2001:db8::1 port 4567 ssh2: ED25519 SHA256:key'));
  assert.equal(e.type, 'success'); assert.equal(e.user, 'root'); assert.equal(e.method, 'publickey'); assert.equal(e.ip, '2001:db8::1');
});
test('ошибка авторизации с несуществующим пользователем', () => {
  const e = parseEvent(row('Failed password for invalid user admin from 198.51.100.10 port 22 ssh2'));
  assert.equal(e.type, 'failure'); assert.equal(e.user, 'admin');
});
test('не считает события до авторизации завершением сессии', () => {
  assert.equal(parseEvent(row('Connection closed by invalid user admin 198.51.100.10 port 4567 [preauth]')), null);
  assert.equal(parseEvent({ ...row('Accepted password for root from 198.51.100.10 port 22 ssh2'), SYSLOG_IDENTIFIER: 'sudo' }), null);
  assert.equal(parseEvent({ ...row('Accepted password for root from 198.51.100.10 port 22 ssh2'), _UID: '1001', _EXE: '/usr/bin/logger' }), null);
});
test('сессия, завершение, дедупликация и сохранение курсора', t => {
  const { config, state, dir } = setup(t);
  const event = row('Accepted password for root from 198.51.100.10 port 5555 ssh2', '1');
  handleEntry(config, state, event); handleEntry(config, state, event);
  assert.equal(state.data.stats.success, 1);
  assert.equal(Object.keys(state.data.sessions).length, 1);
  handleEntry(config, state, row('Disconnected from user root 198.51.100.10 port 5555', '2'));
  handleEntry(config, state, row('pam_unix(sshd:session): session closed for user root', '3'));
  assert.equal(state.data.stats.session, 1);
  assert.equal(Object.keys(state.data.sessions).length, 0);
  const reopened = createState(dir);
  assert.equal(reopened.data.cursor, '3'); assert.equal(reopened.data.outbox.length, 2);
});
test('порог блокировки, белый список и отключение для пользователя', t => {
  const { config, state } = setup(t);
  Object.assign(config, { autoBlock: true, blocking: true, maxAttempts: 2, whitelist: ['203.0.113.1'] });
  assert.equal(handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2')), null);
  assert.equal(handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2')), '198.51.100.10');
  state.data.settings.users = { admin: { fail2ban: false } };
  for (let i = 0; i < 3; i++) {
    assert.equal(handleEntry(config, state, row('Failed password for admin from 198.51.100.20 port 2222 ssh2')), null);
    assert.equal(handleEntry(config, state, row('Failed password for root from 203.0.113.1 port 1111 ssh2')), null);
  }
  assert.equal(handleEntry(config, state, row('Failed password for root from 198.51.100.10 port 1111 ssh2', 'old', Date.now() - 86400000)), null);
});
test('не удаляет уведомление при сетевой ошибке; доставляет при повторе', async t => {
  const { config, state } = setup(t);
  state.enqueue('success', 'test'); state.save();
  await assert.rejects(deliverOne(config, state, { send: async () => { throw new Error('offline'); } }));
  assert.equal(state.data.outbox.length, 1);
  const sent = [];
  await deliverOne(config, state, { send: async (...args) => sent.push(args) });
  assert.equal(sent[0][0], config.owner);
  assert.equal(state.data.outbox.length, 0);
});
test('отправка в тему группы и резервная доставка владельцу', async t => {
  const { config, state } = setup(t, { GROUP_ID: '-100123', TOPIC_FAILURE: '51' });
  state.enqueue('failure', 'test');
  const sent = [];
  await deliverOne(config, state, { send: async (...args) => {
    sent.push(args);
    if (args[0] === config.group) throw Object.assign(new Error('missing topic'), { code: 400 });
  } });
  assert.equal(sent[0][0], '-100123'); assert.equal(sent[0][2].message_thread_id, 51);
  assert.equal(sent[1][0], config.owner);
});
test('обработка Telegram 429 с retry_after', async () => {
  let calls = 0;
  const tg = new Telegram('fake', async () => ({
    status: ++calls === 1 ? 429 : 200,
    json: async () => calls === 1 ? { ok: false, error_code: 429, parameters: { retry_after: 1 } } : { ok: true, result: 42 }
  }));
  assert.equal(await tg.call('sendMessage'), 42); assert.equal(calls, 2);
});
test('валидация опасных имён, ключей и параметров', t => {
  assert.equal(validUsername('root'), false); assert.equal(validUsername('-x'), false); assert.equal(validUsername('admin;id'), false); assert.equal(validUsername('developer'), true);
  assert.throws(() => validateKey('command="bad" ssh-rsa AAAA'));
  const { dir } = setup(t);
  const env = { ENV_FILE: path.join(dir, 'none'), BOT_TOKEN: '123:fake-token', TELEGRAM_CHAT_ID: '-123' };
  assert.throws(() => loadConfig(env), /личным/);
  assert.throws(() => loadConfig({ ...env, TELEGRAM_CHAT_ID: '123', AUTO_BLOCK: 'true' }), /ENABLE_BLOCKING/);
});
