const fs = require('node:fs/promises');
const path = require('node:path');
const root = path.join(__dirname, '..', '..', 'data', 'operations');
const idPattern = /^[a-z0-9-]{1,90}$/;
function folder(kind, id) {
  if (!['ingestion', 'backup'].includes(kind) || !idPattern.test(id)) throw new Error('Invalid operation reference.');
  return path.join(root, kind, id);
}
async function create(kind, id) {
  const dir = folder(kind, id);
  await fs.mkdir(path.dirname(dir), { recursive: true });
  await fs.mkdir(dir);
  return dir;
}
async function read(kind, id) {
  return JSON.parse(await fs.readFile(path.join(folder(kind, id), 'result.json'), 'utf8'));
}
async function write(dir, value) {
  const temp = path.join(dir, 'result.tmp');
  await fs.writeFile(temp, JSON.stringify(value, null, 2), { mode: 0o600 });
  await fs.rename(temp, path.join(dir, 'result.json'));
}
async function history(kind) {
  const dir = path.dirname(folder(kind, 'x'));
  const entries = await fs.readdir(dir, { withFileTypes: true }).catch(error => {
    if (error.code === 'ENOENT') return [];
    throw error;
  });
  const items = await Promise.all(entries.filter(entry => entry.isDirectory() && idPattern.test(entry.name))
    .map(entry => read(kind, entry.name).catch(error => {
      if (error.code === 'ENOENT') return null;
      throw error;
    })));
  return items.filter(Boolean).sort((a, b) => b.created.localeCompare(a.created));
}
module.exports = { root, folder, create, read, write, history, idPattern };
