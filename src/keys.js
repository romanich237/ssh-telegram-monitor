// Этот вспомогательный процесс запускается с UID/GID владельца ключей, а не от root.
import fs from 'node:fs';
import path from 'node:path';
import { constants as C } from 'node:fs';

const [home, action, value] = process.argv.slice(2);
if (process.getuid() === 0 || !path.isAbsolute(home || '')) throw new Error('Недопустимый контекст');
const dir = path.join(home, '.ssh');
const file = path.join(dir, 'authorized_keys');
let lines = [];
try {
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || stat.mode & 0o022) throw new Error('Небезопасный каталог .ssh');
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
  if (action === 'list') { console.log('[]'); process.exit(0); }
  fs.mkdirSync(dir, { mode: 0o700 });
}
try {
  const fd = fs.openSync(file, C.O_RDONLY | C.O_NOFOLLOW | C.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o022 || stat.size > 1024 * 1024) throw new Error('Небезопасный authorized_keys');
    lines = fs.readFileSync(fd, 'utf8').split(/\r?\n/);
    if (lines.at(-1) === '') lines.pop();
  } finally { fs.closeSync(fd); }
} catch (error) { if (error.code !== 'ENOENT') throw error; }
if (action === 'list') {
  console.log(JSON.stringify(lines.map((line, i) => ({ index: i + 1, line })).filter(item => item.line.trim() && !item.line.trim().startsWith('#'))));
  process.exit(0);
}
if (action === 'add') {
  if (lines.includes(value)) { console.log(JSON.stringify({ changed: false })); process.exit(0); }
  lines.push(value);
} else if (action === 'delete') {
  const index = lines.indexOf(value);
  if (index < 0 || index >= lines.length || !lines[index].trim() || lines[index].trim().startsWith('#')) throw new Error('Ключ не найден');
  lines.splice(index, 1);
} else throw new Error('Неизвестное действие');
const temporary = file + '.' + crypto.randomUUID() + '.tmp';
const fd = fs.openSync(temporary, C.O_WRONLY | C.O_CREAT | C.O_EXCL | C.O_NOFOLLOW, 0o600);
try {
  fs.writeFileSync(fd, lines.length ? lines.join('\n') + '\n' : '');
  fs.closeSync(fd);
  fs.renameSync(temporary, file);
} catch (error) {
  try { fs.closeSync(fd); } catch {}
  try { fs.unlinkSync(temporary); } catch {}
  throw error;
}
console.log(JSON.stringify({ changed: true }));
