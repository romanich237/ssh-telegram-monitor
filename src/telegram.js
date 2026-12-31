export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
export class Telegram {
  constructor(token, request = fetch) {
    this.token = token;
    this.request = request;
  }
  async call(method, body = {}, attempts = 4) {
    for (let i = 0; i < attempts; i++) {
      let response, result;
      try {
        response = await this.request('https://api.telegram.org/bot' + this.token + '/' + method, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body), signal: AbortSignal.timeout(method === 'getUpdates' ? 35000 : 10000)
        });
        result = await response.json();
      } catch {
        if (i === attempts - 1) throw new Error('Telegram: ошибка сети или ответа');
        await sleep(1000 * (i + 1));
        continue;
      }
      if (result.ok) return result.result;
      const code = result.error_code || response.status;
      if (i < attempts - 1 && (code === 429 || code >= 500)) {
        const retry = Math.max(1, Number(result.parameters?.retry_after) || (i + 1));
        await sleep(retry * 1000);
        continue;
      }
      const error = new Error('Telegram API: ' + code + ' (' + method + ')');
      error.code = code;
      error.retryAfter = Number(result.parameters?.retry_after) || 0;
      throw error;
    }
  }
  send(chat, text, extra = {}) {
    return this.call('sendMessage', { chat_id: chat, text: String(text).slice(0, 4000), ...extra });
  }
}
