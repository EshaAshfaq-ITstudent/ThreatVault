const fs = require('fs');
const path = require('path');
const names = new Intl.DisplayNames(['en'], { type: 'region' });
const key = (value) => value.trim().toLowerCase();
const flags = new Map();

for (const file of fs.readdirSync(path.join(__dirname, '..', 'node_modules', 'flag-icons', 'flags', '4x3'))) {
  if (!/^[a-z]{2}\.svg$/.test(file) || file === 'xx.svg') continue;
  const code = file.slice(0, 2);
  const name = names.of(code.toUpperCase());
  if (name === code.toUpperCase() || name === 'Unknown Region') continue;
  const country = { code, name };
  flags.set(code, country);
  flags.set(key(name), country);
}
flags.set('russian federation', flags.get('ru'));
flags.set('uk', flags.get('gb'));

module.exports = (value) => flags.get(typeof value === 'string' ? key(value) : '') ||
  { code: null, name: typeof value === 'string' && value.trim() && !/^(unknown|xx|zz|n\/a)$/i.test(value.trim())
    ? value.trim() : 'Unknown country' };
