const fs = require('node:fs/promises');
const path = require('node:path');
require('dotenv').config({ path: path.join(__dirname, '..', '.env') });
const db = require('../web/db');
const { REGIONS, SITES, atSite, rows } = require('../web/sites');
const { validate } = require('../web/services/ingestion');
const { inspect, countSql, previewSql } = require('../web/services/external-tables');

async function preflight(site) {
  return atSite(site, 'external-setup', async conn => {
    const filename = `logs_${site}.csv`;
    const [directory] = await rows(conn, "SELECT directory_path FROM all_directories WHERE directory_name = 'TV_DIR'");
    if (!directory) throw new Error(`${site}: TV_DIR is missing or inaccessible.`);
    const file = path.join(directory.directory_path, filename);
    let input;
    try {
      input = await fs.readFile(file);
    } catch (error) {
      throw new Error(`${site}: Cannot read ${file} (${error.code}).`);
    }
    if (input.includes(13) || input.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf]))) {
      throw new Error(`${site}: ${filename} must use LF endings and UTF-8 without a BOM.`);
    }
    const count = validate(input, site).records.length;
    const result = await conn.execute(`BEGIN
      :found := DBMS_LOB.FILEEXISTS(BFILENAME('TV_DIR', :filename));
    END;`, { found: { dir: db.oracledb.BIND_OUT, type: db.oracledb.NUMBER }, filename });
    if (result.outBinds.found !== 1) throw new Error(`${site}: Oracle cannot find ${filename} in TV_DIR.`);
    return { site, filename, count };
  });
}

async function setup({ site, filename, count }, ddl) {
  await atSite(site, 'external-setup', async conn => {
    const { table, locations } = await inspect(conn);
    if (table && (table.type_name !== 'ORACLE_LOADER' || locations.length !== 1 ||
      locations[0].filename !== filename || locations[0].directory_name !== 'TV_DIR')) {
      throw new Error(`${site}: Existing external table uses a different source or driver.`);
    }
    if (!table) {
      if (!ddl) throw new Error(`${site}: External table is missing.`);
      await conn.execute(ddl.replace('&region.', site));
    }

    const [{ total }] = await rows(conn, countSql);
    const sample = await rows(conn, previewSql, { page_offset: 0, page_size: 1 });
    const [check] = await rows(conn, `SELECT COUNT(*) AS matching
      FROM log_event_ext
      WHERE site_code = :site AND VALIDATE_CONVERSION(event_time AS DATE, 'FXYYYY-MM-DD HH24:MI:SS') = 1
      AND event_time IS NOT NULL AND asset_id IS NOT NULL`, { site });
    if (total !== count || check.matching !== count || !sample.length) {
      throw new Error(`${site}: CSV contains ${count} records, Oracle returned ${total} (${check.matching} with matching site and valid time).`);
    }
    console.log(`${SITES[site].schema}.LOG_EVENT_EXT: ${table ? 'existing table verified' : 'created and verified'}; CSV ${count}; Oracle ${total}; sample ${sample[0].event_time}`);
  });
}

async function main() {
  const args = process.argv.slice(2);
  const sites = args.filter(arg => arg !== '--verify');
  if (sites.some(site => !REGIONS.includes(site))) throw new Error('Usage: npm run external:setup -- [KHI LHR ISB] [--verify]');
  const inputs = [];
  for (const site of new Set(sites.length ? sites : REGIONS)) inputs.push(await preflight(site));
  const ddl = args.includes('--verify') ? null : (await fs.readFile(
    path.join(__dirname, '..', 'sql', 'extras', '13_external_table.sql'), 'utf8')).trim();
  for (const input of inputs) await setup(input, ddl);
}

main().catch(error => {
  console.error(db.cleanError(error));
  process.exitCode = 1;
});

