import { parseRule } from './ip.js';

export function fullProfile(values, choices) {
  if (values.MODE === 'agent') {
    throw new Error('Режим «Все функции» доступен только на самостоятельном сервере или хабе');
  }

  const enabled = value => ['true','1'].includes(String(value));
  const flag = (key, fallback = 'false') => ['1', 'true'].includes(String(values[key] ?? fallback));
  const blocking = enabled(choices.blocking);
  const autoBlock = blocking && enabled(choices.autoBlock);
  const whitelist = String(choices.whitelist ?? values.WHITELIST_IPS ?? '').trim();
  const managedUsers = String(choices.managedUsers ?? values.MANAGED_USERS ?? '').trim();
  const rawServices = String(choices.services ?? values.MONITOR_SERVICES ?? 'ssh.service').trim();
  const services = [...new Set(rawServices.split(/[\s,]+/).filter(Boolean))].join(',') || 'ssh.service';
  const ipinfoToken = String(choices.ipinfoToken ?? values.IPINFO_TOKEN ?? '').trim();
  const ipinfoMode = choices.ipinfoMode || values.IPINFO_MODE || 'lite';
  if (ipinfoToken && !['lite','core','legacy'].includes(ipinfoMode)) throw new Error('Некорректный тариф IPinfo');

  const trusted = whitelist.split(/[\s,]+/).filter(Boolean);
  if (trusted.some(value => !parseRule(value))) {
    throw new Error('Некорректный доверенный IP/CIDR');
  }
  if (autoBlock && !trusted.length) {
    throw new Error('Для автоблокировки укажите хотя бы один доверенный IP/CIDR');
  }
  if (managedUsers.split(/[\s,]+/).filter(Boolean).some(name => !/^(?!root$)[a-z_][a-z0-9_-]{0,30}$/.test(name))) {
    throw new Error('Некорректное имя управляемого пользователя; root запрещён');
  }
  if (services.split(/[\s,]+/).filter(Boolean).some(unit => !/^(?!-)[a-zA-Z0-9_.@:-]{1,100}$/.test(unit))) {
    throw new Error('Некорректное имя systemd-службы');
  }

  const threshold = key => {
    const value = Number(values[key]);
    return Number.isInteger(value) && value >= 1 && value <= 100 ? String(value) : '90';
  };
  return {
    INSTALL_PROFILE: 'full',
    ENABLE_SYSTEM_ADMIN: 'true',
    MANAGED_USERS: managedUsers,
    ENABLE_BLOCKING: String(blocking),
    AUTO_BLOCK: String(autoBlock),
    DISCONNECT_ON_BLOCK: String(blocking && enabled(choices.disconnect)),
    WHITELIST_IPS: whitelist,
    '2FA_ENABLED': String(enabled(choices.twoFA)),
    MONITOR_SUDO: 'true',
    MONITOR_SFTP: 'true',
    MONITOR_SSH_FILES: 'true',
    MONITOR_SSH_CONFIG: 'true',
    MONITOR_ACCOUNTS: 'true',
    ALERT_NEW_IP: 'true',
    ALERT_NEW_COUNTRY: 'true',
    ALERT_NEW_KEY: 'true',
    ALERT_CPU_PERCENT: threshold('ALERT_CPU_PERCENT'),
    ALERT_MEMORY_PERCENT: threshold('ALERT_MEMORY_PERCENT'),
    ALERT_DISK_PERCENT: threshold('ALERT_DISK_PERCENT'),
    ALERT_REBOOT: 'true',
    ALERT_AGENT_OFFLINE: 'true',
    ALERT_SECURITY_UPDATES: 'true',
    DAILY_REPORT_ENABLED: 'true',
    MONITOR_SERVICES: services,
    IPINFO_TOKEN: ipinfoToken,
    IPINFO_MODE: ipinfoMode,
    IPINFO_SHOW_LOCATION: String(choices.location === undefined ? flag('IPINFO_SHOW_LOCATION','true') : enabled(choices.location))
  };
}
