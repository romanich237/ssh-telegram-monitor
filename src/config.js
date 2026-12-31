import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { isIP } from 'node:net';
import { parseEnv } from 'node:util';

export function loadConfig(env = process.env) {
  const file = env.ENV_FILE || '.env';
  const values = { ...(fs.existsSync(file) ? parseEnv(fs.readFileSync(file, 'utf8')) : {}), ...env };
  const read = (key, fallback = '') => String(values[key] ?? fallback).trim();
  const flag = (key, fallback = false) => {
    const value = read(key, String(fallback)).toLowerCase();
    if (!['true', 'false', '1', '0'].includes(value)) throw new Error('Некорректный параметр: ' + key);
    return value === 'true' || value === '1';
  };
  const number = (key, fallback, min, max) => {
    const value = Number(read(key, String(fallback)));
    if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error('Некорректный параметр: ' + key);
    return value;
  };
  const list = key => read(key).split(/[\s,]+/).filter(Boolean);
  const ipList = key => list(key).map(ip => {
    if (!isIP(ip)) throw new Error('Некорректный IP в ' + key);
    return ip;
  });
  const token = read('BOT_TOKEN') || read('TELEGRAM_BOT_TOKEN');
  const owner = read('TELEGRAM_CHAT_ID');
  const group = read('GROUP_ID') || read('TELEGRAM_GROUP_ID');
  if (!/^\d+:[A-Za-z0-9_-]+$/.test(token)) throw new Error('Укажите BOT_TOKEN в .env');
  if (!/^[1-9]\d{0,15}$/.test(owner)) throw new Error('TELEGRAM_CHAT_ID должен быть личным положительным ID владельца');
  if (group && !/^-\d+$/.test(group)) throw new Error('GROUP_ID должен быть отрицательным ID группы');
  const jail = read('FAIL2BAN_JAIL', 'sshd');
  if (!/^[A-Za-z0-9_-]+$/.test(jail)) throw new Error('Некорректный FAIL2BAN_JAIL');
  const topics = Object.fromEntries(['success', 'failure', 'session', '2fa', 'general'].map(key => {
    const value = read('TOPIC_' + key.toUpperCase());
    if (value && (!/^[1-9]\d*$/.test(value) || !Number.isSafeInteger(Number(value)))) throw new Error('Некорректный TOPIC_' + key);
    return [key, Number(value) || null];
  }));
  const config = {
    token, owner, group, topics, jail,
    stateDir: path.resolve(read('STATE_DIR', './data')),
    server: read('SERVER_NAME') || os.hostname(),
    geoIP: flag('GEOIP_ENABLED'),
    systemAdmin: flag('ENABLE_SYSTEM_ADMIN'),
    managedUsers: list('MANAGED_USERS'),
    blocking: flag('ENABLE_BLOCKING'),
    autoBlock: flag('AUTO_BLOCK'),
    disconnectOnBlock: flag('DISCONNECT_ON_BLOCK'),
    maxAttempts: number('MAX_ATTEMPTS', 3, 1, 1000),
    attemptWindow: number('ATTEMPT_WINDOW_SECONDS', 600, 10, 86400) * 1000,
    blockSeconds: number('BLOCK_DURATION_HOURS', 24, 1, 8760) * 3600,
    whitelist: ipList('WHITELIST_IPS'),
    twoFA: flag('2FA_ENABLED'),
    twoFATimeout: number('2FA_TIMEOUT', 30, 10, 120),
    twoFAWhitelist: ipList('2FA_WHITELIST_IPS')
  };
  if (config.autoBlock && !config.blocking) throw new Error('AUTO_BLOCK требует ENABLE_BLOCKING=true');
  if (config.disconnectOnBlock && !config.blocking) throw new Error('DISCONNECT_ON_BLOCK требует ENABLE_BLOCKING=true');
  if ((config.systemAdmin || config.blocking || config.twoFA) && process.getuid?.() !== 0) throw new Error('Для управления системой, Fail2Ban и PAM нужен root');
  return config;
}
