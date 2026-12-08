require('dotenv').config();
const db = require('../web/db');
const { createInterface } = require('node:readline/promises');
const { REGIONS } = require('../web/sites');
const pump = require('../web/services/backups');

async function main() {
  let [operation, value] = process.argv.slice(2);
  if (operation === 'restore' && !value && process.stdin.isTTY) {
    const prompt = createInterface({ input: process.stdin, output: process.stdout });
    try { value = (await prompt.question('Backup filename: ')).trim(); }
    finally { prompt.close(); }
  }
  if (operation === 'backup') {
    const sites = value ? [value] : REGIONS;
    if (sites.some(site => !REGIONS.includes(site))) throw new Error('Choose KHI, LHR, or ISB.');
    for (const site of sites) {
      const result = await pump.backup(site, 'cli');
      console.log(`${site}: ${result.status} · ${result.dump}`);
      if (result.status !== 'Completed') throw new Error('Backup failed. Review its operation log.');
    }
  } else if (operation === 'restore' && value) {
    const result = await pump.restore(value, 'cli');
    console.log(`${result.target}: ${result.status} · ${result.restored ?? 'unknown'} restored rows`);
    if (result.status !== 'Completed') throw new Error('Restore test needs review. Open its operation log.');
  } else throw new Error('Usage: node tools/data-pump.js backup [KHI|LHR|ISB] or restore <backup filename>');
}
main().catch(error => { console.error(db.cleanError(error)); process.exitCode = 1; }).finally(() => db.close());
