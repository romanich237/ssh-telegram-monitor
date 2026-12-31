import fs from 'node:fs';
import path from 'node:path';

export function createState(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) {
    throw new Error('STATE_DIR должен принадлежать пользователю процесса и иметь права 0700');
  }
  const file = path.join(dir, 'state.json');
  const defaults = {
    cursor: null, since: null, stats: { success: 0, failure: 0, session: 0 },
    history: [], sessions: {}, attempts: {}, topics: {}, outbox: [], settings: {},
    managedUsers: [], blocks: {}, updateId: 0, dropped: 0
  };
  let data = defaults;
  if (fs.existsSync(file)) data = { ...defaults, ...JSON.parse(fs.readFileSync(file, 'utf8')) };
  const save = () => {
    const temporary = file + '.tmp';
    const fd = fs.openSync(temporary, 'w', 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(data));
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.renameSync(temporary, file);
  };
  // Если очередь заполнена, сохраняем последние события, а потерю отражаем в статистике.
  const enqueue = (kind, text, buttons = null, ip = null) => {
    if (data.outbox.length >= 2000) { data.outbox.shift(); data.dropped++; }
    data.outbox.push({ id: crypto.randomUUID(), kind, text, buttons, ip });
  };
  return { data, save, enqueue };
}
