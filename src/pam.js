// PAM вызывает этот файл только при включённой администратором интеграции.
import net from 'node:net';
import { isIP } from 'node:net';

const socket = process.argv[2] || '/var/lib/ssh-telegram-monitor/pam.sock';
const { PAM_USER: user, PAM_RHOST: ip, PAM_TYPE: type, PAM_SERVICE: service } = process.env;
if (process.getuid() !== 0 || service !== 'sshd' || type !== 'auth' || !user || !isIP(ip || '')) process.exit(1);
const result = await new Promise(resolve => {
  let answer = '';
  const client = net.createConnection(socket);
  const finish = allowed => { client.destroy(); resolve(allowed); };
  client.setTimeout(135000, () => finish(false));
  client.on('connect', () => client.write(JSON.stringify({ user, ip }) + '\n'));
  client.on('data', chunk => {
    answer += chunk;
    if (answer.length > 128) return finish(false);
    if (answer.includes('\n')) finish(answer.trim() === 'ok');
  });
  client.on('error', () => finish(false));
  client.on('end', () => finish(false));
});
process.exit(result ? 0 : 1);
