import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { parseRule } from './ip.js';
import { parseEnv } from 'node:util';
import { updateIntervalSeconds } from './update-interval.js';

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
  const list = (key,fallback='') => read(key,fallback).split(/[\s,]+/).filter(Boolean);
  const ipList = key => list(key).map(ip => {
    if (!parseRule(ip)) throw new Error('Некорректный IP в ' + key);
    return ip;
  });
  const mode=read('MODE','standalone');
  if(!['standalone','hub','agent'].includes(mode)) throw new Error('Некорректный MODE');
  const token = read('BOT_TOKEN') || read('TELEGRAM_BOT_TOKEN');
  const owner = read('TELEGRAM_CHAT_ID');
  const group = read('GROUP_ID') || read('TELEGRAM_GROUP_ID');
  if (mode!=='agent' && !/^\d+:[A-Za-z0-9_-]+$/.test(token)) throw new Error('Укажите BOT_TOKEN в .env');
  if (mode!=='agent' && !/^[1-9]\d{0,15}$/.test(owner)) throw new Error('TELEGRAM_CHAT_ID должен быть личным положительным ID владельца');
  if (group && !/^-\d+$/.test(group)) throw new Error('GROUP_ID должен быть отрицательным ID группы');
  const jail = read('FAIL2BAN_JAIL', 'sshd');
  if (!/^[A-Za-z0-9_-]+$/.test(jail)) throw new Error('Некорректный FAIL2BAN_JAIL');
  const topics = Object.fromEntries(['success', 'failure', 'session', '2fa', 'general'].map(key => {
    const value = read('TOPIC_' + key.toUpperCase());
    if (value && (!/^[1-9]\d*$/.test(value) || !Number.isSafeInteger(Number(value)))) throw new Error('Некорректный TOPIC_' + key);
    return [key, Number(value) || null];
  }));
  const config = {
    token, owner, group, topics, jail, mode,
    databaseType:read('DATABASE_TYPE','sqlite').toLowerCase(),
    databaseLocal:flag('DATABASE_LOCAL'),
    databaseUrl:read('DATABASE_URL'),
    databaseInstance:read('DATABASE_INSTANCE')||os.hostname(),
    databaseSSLCA:read('DATABASE_SSL_CA'),
    autoUpdate:flag('AUTO_UPDATE_ENABLED'),
    autoUpdateIntervalSeconds:updateIntervalSeconds(values),
    helper:flag('USE_PRIVILEGED_HELPER'), helperSocket:read('HELPER_SOCKET','/run/ssh-telegram-privileged/control.sock'),
    adminIds: list('ADMIN_IDS').map(id=>{if(!/^[1-9]\d{0,15}$/.test(id))throw new Error('Некорректный ADMIN_IDS');return id;}),
    viewerIds: list('VIEWER_IDS').map(id=>{if(!/^[1-9]\d{0,15}$/.test(id))throw new Error('Некорректный VIEWER_IDS');return id;}),
    hubUrl:read('HUB_URL'), agentId:read('AGENT_ID'), agentSecret:read('AGENT_SECRET'),
    agentSecrets:read('AGENT_SECRETS'), hubHost:read('HUB_HOST','127.0.0.1'), hubPort:number('HUB_PORT',8188,1,65535),
    tlsCert:read('HUB_TLS_CERT'),tlsKey:read('HUB_TLS_KEY'),
    retentionDays:number('RETENTION_DAYS',30,1,365),
    failureSummarySeconds:number('FAILURE_SUMMARY_SECONDS',60,0,3600),
    reportHour:number('DAILY_REPORT_HOUR',9,0,23), dailyReport:flag('DAILY_REPORT_ENABLED'),
    watchSudo:flag('MONITOR_SUDO'), watchSftp:flag('MONITOR_SFTP'),
    watchFiles:flag('MONITOR_SSH_FILES'), diskPath:read('DISK_PATH','/'),
    watchSSHConfig:flag('MONITOR_SSH_CONFIG',true), watchAccounts:flag('MONITOR_ACCOUNTS',true),
    alertNewIP:flag('ALERT_NEW_IP',true), alertNewCountry:flag('ALERT_NEW_COUNTRY',true), alertNewKey:flag('ALERT_NEW_KEY',true),
    cpuAlert:number('ALERT_CPU_PERCENT',90,0,100), memoryAlert:number('ALERT_MEMORY_PERCENT',90,0,100),
    diskAlert:number('ALERT_DISK_PERCENT',90,0,100), alertReboot:flag('ALERT_REBOOT',true),
    monitoredServices:list('MONITOR_SERVICES','ssh.service'), agentTimeout:number('AGENT_OFFLINE_SECONDS',180,120,86400)*1000,
    alertAgentOffline:flag('ALERT_AGENT_OFFLINE',true), securityUpdates:flag('ALERT_SECURITY_UPDATES',true),
    securityUpdateHours:number('SECURITY_CHECK_HOURS',6,1,168),
    blacklist:ipList('BLACKLIST_IPS'),
    stateDir: path.resolve(read('STATE_DIR', './data')),
    server: read('SERVER_NAME') || os.hostname(),
    geoIP: flag('GEOIP_ENABLED'),
    ipinfoToken:read('IPINFO_TOKEN'),
    ipinfoMode:read('IPINFO_MODE','lite').toLowerCase(),
    ipinfoShowLocation:read('IPINFO_TOKEN')?flag('IPINFO_SHOW_LOCATION',true):true,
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
  if(config.monitoredServices.some(unit=>! /^(?!-)[a-zA-Z0-9_.@:-]{1,100}$/.test(unit)))throw new Error('Некорректный MONITOR_SERVICES');
  if(config.ipinfoToken&&!['lite','core','legacy'].includes(config.ipinfoMode))throw new Error('IPINFO_MODE должен быть lite, core или legacy');
  if(!['sqlite','postgres'].includes(config.databaseType))throw new Error('DATABASE_TYPE должен быть sqlite или postgres');
  if(config.databaseType==='postgres'&&!config.databaseUrl)throw new Error('Укажите DATABASE_URL для PostgreSQL');
  if(config.databaseType==='postgres'&&!/^[a-zA-Z0-9._-]{1,100}$/.test(config.databaseInstance))throw new Error('Некорректный DATABASE_INSTANCE');
  if (config.autoBlock && !config.blocking) throw new Error('AUTO_BLOCK требует ENABLE_BLOCKING=true');
  if (config.disconnectOnBlock && !config.blocking) throw new Error('DISCONNECT_ON_BLOCK требует ENABLE_BLOCKING=true');
  if(mode==='agent') {
    let url; try { url=new URL(config.hubUrl); } catch {throw new Error('Укажите HUB_URL');}
    if(url.protocol!=='https:' && !(url.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(url.hostname))) throw new Error('HUB_URL должен использовать HTTPS');
    if(!/^[a-zA-Z0-9_-]{1,48}$/.test(config.agentId)||config.agentSecret.length<32) throw new Error('Укажите AGENT_ID и AGENT_SECRET (минимум 32 символа)');
    if(config.twoFA||config.systemAdmin) throw new Error('На агенте недоступны Telegram 2FA и удалённое управление пользователями');
  }
  if(config.server.length>150||/[\r\n]/.test(config.server))throw new Error('Некорректный SERVER_NAME');
  if(mode==='hub' && (!config.agentSecrets || (!config.tlsCert!==!config.tlsKey) || (!config.tlsCert && !['127.0.0.1','::1','localhost'].includes(config.hubHost)))) throw new Error('Настройте AGENT_SECRETS и TLS либо локальный reverse proxy');
  if ((config.twoFA || ((config.systemAdmin || config.blocking)&&!config.helper)) && process.getuid?.() !== 0) throw new Error('Для управления системой, Fail2Ban и PAM нужен root');
  if(config.helper&&config.twoFA)throw new Error('Изолированный режим пока не поддерживает PAM 2FA: используйте --privileged');
  return config;
}
