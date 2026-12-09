const fs = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const net = require('node:net');
const { execFile } = require('node:child_process');
const { parse } = require('csv-parse/sync');
const { csvFor, header } = require('../../tools/generate-logs');
const { REGIONS, SITES, atSite, rows } = require('../sites');
const { date } = require('../query');
const jobs = require('./jobs');
const db = require('../db');

const EVENT_TYPES = ['LOGIN_OK', 'LOGIN_FAIL', 'HTTP_REQ', 'FW_BLOCK', 'PORT_SCAN', 'MALWARE_ALERT', 'PHISH_CLICK'];
const root = path.join(__dirname, '..', '..');
const maxBytes = 12 * 1024 * 1024;
const bytes = value => Buffer.byteLength(value, 'utf8');
function validate(input, site) {
  if (!REGIONS.includes(site)) throw new Error('Select a regional site.');
  if (!Buffer.isBuffer(input) || !input.length || input.length > maxBytes) throw new Error('Upload a CSV file up to 12 MiB.');
  const source = new TextDecoder('utf-8', { fatal: true }).decode(input).replace(/\r\n/g, '\n');
  let records;
  try {
    records = parse(source, { skip_empty_lines: true, max_record_size: 2048, bom: true });
  } catch (error) {
    throw new Error(`CSV structure is invalid near line ${error.lines || 1}. Check the header, field count and quotes.`);
  }
  if (records.shift()?.join(',') !== header || !records.length) throw new Error('The CSV header must match the Security Events template and include data.');
  const seen = new Set();
  let duplicateCount = 0;
  for (const [index, row] of records.entries()) {
    const [code, time, asset, ip, country, port, type, action, username, detail] = row;
    const validTime = /^(?!0000)\d{4}-\d{2}-\d{2} (?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d$/.test(time) && date(time.slice(0, 10));
    if (code !== site || !validTime || !/^\d{1,8}$/.test(asset) || !Number(asset) ||
      !net.isIPv4(ip) || bytes(country) > 40 || (port && (!/^\d{1,5}$/.test(port) || Number(port) > 65535)) ||
      !EVENT_TYPES.includes(type) || bytes(action) > 10 || bytes(username) > 40 || bytes(detail) > 200 ||
      row.some(value => /[\x00-\x1f\x7f]/.test(value))) throw new Error(`CSV row ${index + 2} has invalid event data or belongs to another site.`);
    const key = JSON.stringify([code, time, Number(asset), ip, country, port ? Number(port) : null, type, action, username, detail]);
    if (seen.has(key)) duplicateCount++;
    seen.add(key);
  }
  const fingerprint = crypto.createHash('sha256').update(JSON.stringify(records)).digest('hex');
  return { source, records, fingerprint, duplicateCount };
}
async function stage(input, site, user, demo = false) {
  const data = validate(input, site);
  const id = site.toLowerCase() + '-' + data.fingerprint;
  let dir;
  try { dir = await jobs.create('ingestion', id); } catch (error) {
    if (error.code === 'EEXIST') throw new Error('This exact dataset has already been registered. Check ingestion history.');
    throw error;
  }
  const job = { id, site, actor: user, demo, created: new Date().toISOString(), count: data.records.length,
    duplicateCount: data.duplicateCount, status: 'Validated' };
  await fs.writeFile(path.join(dir, 'events.csv'), data.source, { mode: 0o600 });
  await jobs.write(dir, job);
  return { job, preview: data.records.slice(0, 5) };
}
function oracleCommand(args, options) {
  return new Promise(resolve => {
    execFile('sqlldr', args, { ...options, windowsHide: true, timeout: 10 * 60 * 1000 }, (error, stdout, stderr) => {
      resolve({ code: error?.code ?? 0, output: String(stdout || '') + String(stderr || '') });
    });
  });
}
async function loadTool(site, dir) {
  const password = process.env['SITE_PASSWORD_' + site] || process.env.SITE_PASSWORD;
  const connect = process.env.DB_CONNECT;
  if (!password || !connect || /["\r\n]/.test(password) || /["\r\n]/.test(connect)) throw new Error('SQL*Loader requires parfile-compatible regional credentials.');
  const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'threatvault-loader-'));
  const params = path.join(temp, 'loader.par');
  const network = path.join(temp, 'sqlnet.ora');
  try {
    await fs.writeFile(network, 'SQLNET.AUTHENTICATION_SERVICES = (NONE)\n', { mode: 0o600, flag: 'wx' });
    await fs.writeFile(params, `USERID=${SITES[site].schema}/"${password}"@${connect}\n`, { mode: 0o600, flag: 'wx' });
    const log = path.join(dir, 'loader.log');
    const result = await oracleCommand(['parfile=' + params, 'control=' + path.join(root, 'sql', 'loader', 'log_event.ctl'),
      'data=' + path.join(dir, 'events.csv'), 'log=' + log, 'bad=' + path.join(dir, 'rejected.bad')],
    { cwd: root, env: { ...process.env, TNS_ADMIN: temp, NLS_LANG: 'AMERICAN_AMERICA.AL32UTF8' } });
    const fileLog = await fs.readFile(log, 'utf8').catch(() => '');
    const redact = input => input.replaceAll(password, '[redacted]').replaceAll(connect, '[connection]');
    return { code: result.code, log: redact(fileLog || result.output).slice(-12000) };
  } finally {
    await fs.unlink(params).catch(() => {});
    await fs.unlink(network).catch(() => {});
    await fs.rmdir(temp).catch(() => {});
  }
}
const eventCount = async (site, user) => atSite(site, user, async conn => (await rows(conn, 'SELECT COUNT(*) AS total FROM log_event'))[0].total);

const overlapSql = `SELECT 1 AS found
  FROM JSON_TABLE(:csv_rows, '$[*]' ERROR ON ERROR COLUMNS (
    code VARCHAR2(3) PATH '$[0]', event_time VARCHAR2(19) PATH '$[1]',
    asset_id NUMBER PATH '$[2]', ip VARCHAR2(15) PATH '$[3]', country VARCHAR2(40) PATH '$[4]',
    port VARCHAR2(5) PATH '$[5]', event_type VARCHAR2(20) PATH '$[6]', action VARCHAR2(10) PATH '$[7]',
    username VARCHAR2(40) PATH '$[8]', detail VARCHAR2(200) PATH '$[9]'
  )) r WHERE EXISTS (SELECT 1 FROM log_event e
    WHERE e.src_ip = r.ip AND e.event_time = TO_DATE(r.event_time, 'YYYY-MM-DD HH24:MI:SS')
    AND e.asset_id = r.asset_id AND e.site_code = r.code AND e.event_type = r.event_type
    AND DECODE(e.src_country, r.country, 1, 0) = 1 AND DECODE(e.dst_port, TO_NUMBER(r.port), 1, 0) = 1
    AND DECODE(e.action, r.action, 1, 0) = 1 AND DECODE(e.username, r.username, 1, 0) = 1
    AND DECODE(e.detail, r.detail, 1, 0) = 1)`;

async function matchingRows(site, user, records, stopAtFirst = false) {
  return atSite(site, user, async conn => {
    let matches = 0;
    const sql = stopAtFirst ? overlapSql + ' FETCH FIRST 1 ROW ONLY' : 'SELECT COUNT(*) AS matches FROM (' + overlapSql + ')';
    for (let start = 0; start < records.length; start += 2000) {
      const csv_rows = { type: db.oracledb.CLOB, val: JSON.stringify(records.slice(start, start + 2000)) };
      const result = await rows(conn, sql, { csv_rows });
      if (stopAtFirst && result.length) return 1;
      if (!stopAtFirst) matches += result[0].matches;
    }
    return matches;
  });
}

function siteLock(dir, site) {
  if (!REGIONS.includes(site)) throw new Error('Invalid regional site in manifest.');
  return path.join(path.dirname(dir), site.toLowerCase() + '.lock');
}

async function stagedRecords(dir, job) {
  const { records, fingerprint } = validate(await fs.readFile(path.join(dir, 'events.csv')), job.site);
  if (job.id !== job.site.toLowerCase() + '-' + fingerprint || path.basename(dir) !== job.id) {
    throw new Error('The staged file changed after validation.');
  }
  return records;
}

// The caller has confirmed that the web app and all loaders for this site are stopped.
async function reconcile(id, user) {
  const dir = jobs.folder('ingestion', id);
  const initial = await jobs.read('ingestion', id);
  const lock = siteLock(dir, initial.site);
  const gate = lock + '.recovery';
  const recovery = await fs.open(gate, 'wx');
  try {
    const job = await jobs.read('ingestion', id);
    const running = (await jobs.history('ingestion')).filter(entry => entry.site === job.site && entry.status === 'Running');
    if (running.some(entry => entry.id !== id)) throw new Error('Reconcile the running job for this site first.');
    if (!['Validated', 'Running', 'Partial load', 'Load failed', 'Outcome requires verification'].includes(job.status)) {
      throw new Error('This job does not require reconciliation.');
    }
    // Keep the site's lock until the read-only reconciliation and manifest write have finished.
    const handle = await fs.open(lock, 'ax').catch(error => {
      if (error.code === 'EEXIST') return fs.open(lock, 'r');
      throw error;
    });
    await handle.close();
    const records = await stagedRecords(dir, job);
    const matches = await matchingRows(job.site, user, records);
    const retry = matches === 0 && !(job.loaded > 0);
    job.reconciliation = { at: new Date().toISOString(), matches, total: records.length, priorStatus: job.status };
    job.status = retry ? 'Validated' : 'Reconciled: review required';
    await jobs.write(dir, job);
    await fs.unlink(lock);
    return job;
  } finally {
    await recovery.close();
    await fs.unlink(gate);
  }
}

async function load(id, user) {
  const dir = jobs.folder('ingestion', id);
  const job = await jobs.read('ingestion', id);
  if (job.status !== 'Validated') throw new Error('Only newly validated files can be loaded.');
  const lock = siteLock(dir, job.site);
  const handle = await fs.open(lock, 'wx').catch(error => {
    if (error.code === 'EEXIST') throw new Error('This site has an active or interrupted ingestion. Review its history before continuing.');
    throw error;
  });
  try {
    const latest = await jobs.read('ingestion', id);
    if (latest.status !== 'Validated') throw new Error('This file has already been processed.');
    const records = await stagedRecords(dir, latest);
    if (await matchingRows(job.site, user, records, true)) {
      job.status = 'Duplicate suspected';
      job.log = 'At least one complete CSV record already exists. Review overlapping data before submitting a new file.';
      await jobs.write(dir, job);
      return job;
    }
    job.before = await eventCount(job.site, user);
    job.status = 'Running';
    await jobs.write(dir, job);
    try {
      const result = await loadTool(job.site, dir);
      job.exitCode = result.code;
      job.log = result.log;
      job.after = await eventCount(job.site, user);
      job.loaded = Number(/(\d+) Rows? successfully loaded\./i.exec(job.log)?.[1] || 0);
      job.rejected = Number(/Total logical records rejected:\s+(\d+)/i.exec(job.log)?.[1] || 0);
      job.status = result.code === 0 && job.loaded === job.count && job.after - job.before === job.count ? 'Loaded'
        : job.loaded ? 'Partial load' : job.after !== job.before ? 'Outcome requires verification' : 'Load failed';
    } catch (error) {
      job.status = 'Outcome requires verification';
      job.log = db.cleanError(error);
      job.after = await eventCount(job.site, user).catch(() => null);
    }
    await jobs.write(dir, job);
    return job;
  } finally {
    await handle.close();
    await fs.unlink(lock);
  }
}

async function generate(site, user) {
  const { csv } = csvFor(site);
  return stage(Buffer.from(csv), site, user, true);
}
module.exports = { validate, stage, load, reconcile, generate, EVENT_TYPES, maxBytes };
