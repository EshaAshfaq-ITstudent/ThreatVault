require('dotenv').config();
const path = require('node:path');
const fs = require('node:fs/promises');
const db = require('../web/db');
const { REGIONS } = require('../web/sites');
const { stage, load } = require('../web/services/ingestion');

async function main() {
  const requested = process.argv.slice(2);
  const sites = requested.length ? requested : REGIONS;
  if (sites.some(site => !REGIONS.includes(site))) throw new Error('Choose KHI, LHR, or ISB.');
  for (const site of sites) {
    const pathToCsv = path.join(__dirname, '..', 'data', `logs_${site}.csv`);
    const { job } = await stage(await fs.readFile(pathToCsv), site, 'cli');
    const result = await load(job.id, 'cli');
    console.log(`${site}: ${result.status} (${result.loaded ?? 0} loaded, ${result.rejected ?? 0} rejected)`);
    if (result.status !== 'Loaded') throw new Error('Processing stopped. Review the ingestion operation log before continuing.');
  }
  console.log('All requested sites loaded. Refresh the Daily Threat Summary and run Threat Detection from the application when ready.');
}
main().catch(error => { console.error(db.cleanError(error)); process.exitCode = 1; }).finally(() => db.close());
