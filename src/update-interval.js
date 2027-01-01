export const DEFAULT_UPDATE_INTERVAL_SECONDS = 60;

// Старый параметр в часах используется только при отсутствии нового.
export function updateIntervalSeconds(values = {}) {
  const seconds = String(values.AUTO_UPDATE_INTERVAL_SECONDS ?? '').trim();
  const hours = String(values.AUTO_UPDATE_INTERVAL_HOURS ?? '').trim();
  if (seconds) {
    if (!/^\d+$/.test(seconds) || Number(seconds) < 60 || Number(seconds) > 604800) {
      throw new Error('AUTO_UPDATE_INTERVAL_SECONDS: укажите от 60 до 604800 секунд');
    }
    return Number(seconds);
  }
  if (hours) {
    if (!/^\d+$/.test(hours) || Number(hours) < 1 || Number(hours) > 168) {
      throw new Error('AUTO_UPDATE_INTERVAL_HOURS: укажите от 1 до 168 часов');
    }
    return Number(hours) * 3600;
  }
  return DEFAULT_UPDATE_INTERVAL_SECONDS;
}
