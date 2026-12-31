import fs from 'node:fs';
import { parseEnv } from 'node:util';
import { Telegram } from '../src/telegram.js';

const file = process.env.ENV_FILE || '.env';
const env = { ...(fs.existsSync(file) ? parseEnv(fs.readFileSync(file, 'utf8')) : {}), ...process.env };
const token = env.BOT_TOKEN || env.TELEGRAM_BOT_TOKEN;
if (!/^\d+:[A-Za-z0-9_-]+$/.test(token || '')) {
  console.error('Укажите BOT_TOKEN в .env или переменной окружения.');
  process.exit(1);
}
try {
  const telegram = new Telegram(token);
  const bot = await telegram.call('getMe');
  console.log('Отправьте /start боту @' + bot.username + ' в личном чате или сообщение в нужной группе.');
  console.log('Ожидание обновлений (не запускайте одновременно основной сервис)...');
  const batch = await telegram.call('getUpdates', { timeout: 20, allowed_updates: ['message'] }, 1);
  const chats = new Map();
  for (const { message } of batch) if (message?.chat) chats.set(message.chat.id, { type: message.chat.type, title: message.chat.title || message.chat.username || '', from: message.from?.id });
  for (const [id, chat] of chats) console.log(chat.type + ' | ID: ' + id + ' | ' + chat.title + ' | отправитель: ' + (chat.from || '—'));
  if (!chats.size) console.log('Сообщений нет. Повторите после отправки /start.');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
