const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const db = require('../web/db');
const { reconcile } = require('../web/services/ingestion');

async function main() {
  const [id, confirmation, ...extra] = process.argv.slice(2);
  if (!id || confirmation !== '--confirm-loaders-stopped' || extra.length) {
    throw new Error('Usage: npm run ingestion:reconcile -- <job-id> --confirm-loaders-stopped');
  }
  const job = await reconcile(id, 'ingestion-reconciliation');
  console.log(`${job.id} · ${job.status} · ${job.reconciliation.matches} of ${job.reconciliation.total} staged rows match Oracle`);
}

main().catch(error => {
  console.error(db.cleanError(error));
  process.exitCode = 1;
}).finally(() => db.close());
