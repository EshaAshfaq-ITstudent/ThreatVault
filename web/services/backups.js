const fs = require('node:fs/promises');
const path = require('node:path');
const crypto = require('node:crypto');
const db = require('../db');
const { atSite, REGIONS, rows } = require('../sites');
const jobs = require('./jobs');

const dumpPattern = /^(KHI|LHR|ISB)_LOGS(?:_[0-9]{14}_[A-F0-9]{8})?\.DMP$/i;
const dirObject = 'TV_DIR';
const open = `handle := DBMS_DATAPUMP.OPEN(operation => :operation, job_mode => 'TABLE', job_name => :job_name);
  DBMS_DATAPUMP.ADD_FILE(handle, :dump, 'TV_DIR', filetype => DBMS_DATAPUMP.KU$_FILE_TYPE_DUMP_FILE);
  DBMS_DATAPUMP.ADD_FILE(handle, :logfile, 'TV_DIR', filetype => DBMS_DATAPUMP.KU$_FILE_TYPE_LOG_FILE);
  DBMS_DATAPUMP.METADATA_FILTER(handle, 'NAME_EXPR', 'IN (''LOG_EVENT'')', 'TABLE');`;
const start = `DBMS_DATAPUMP.START_JOB(handle);
  DBMS_DATAPUMP.WAIT_FOR_JOB(handle, operation_state);
  :state := operation_state;
EXCEPTION WHEN OTHERS THEN
  IF handle IS NOT NULL THEN
    BEGIN DBMS_DATAPUMP.DETACH(handle); EXCEPTION WHEN OTHERS THEN NULL; END;
  END IF;
  RAISE;
END;`;
const pump = `DECLARE handle NUMBER; operation_state VARCHAR2(30); BEGIN
  ${open}
  IF :operation = 'EXPORT' THEN
    DBMS_DATAPUMP.SET_PARAMETER(handle, 'FLASHBACK_TIME', :snapshot);
  ELSE
    DBMS_DATAPUMP.METADATA_REMAP(handle, 'REMAP_TABLE', 'LOG_EVENT', :target);
    DBMS_DATAPUMP.SET_PARAMETER(handle, 'INCLUDE_METADATA', 0);
    DBMS_DATAPUMP.SET_PARAMETER(handle, 'TABLE_EXISTS_ACTION', 'APPEND');
  END IF;
  ${start}`;

async function directory(user) {
  const result = await db.one("SELECT directory_path FROM all_directories WHERE directory_name = :name", { name: dirObject }, user);
  if (!result) throw new Error('Oracle directory TV_DIR is not visible to the application account.');
  return result.directory_path;
}
async function readLog(dir, name) {
  if (!/^[A-Z0-9_]+\.LOG$/i.test(name)) throw new Error('Invalid operation log name.');
  const filename = path.join(dir, name);
  const stat = await fs.lstat(filename).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
  if (!stat?.isFile()) return '';
  const file = await fs.open(filename, 'r');
  try {
    const { size } = await file.stat();
    const buffer = Buffer.alloc(Math.min(size, 20000));
    const { bytesRead } = await file.read(buffer, 0, buffer.length, size - buffer.length);
    return buffer.subarray(0, bytesRead).toString();
  } finally { await file.close(); }
}
async function list(user) {
  const dir = await directory(user);
  const files = await fs.readdir(dir, { withFileTypes: true });
  const operations = await jobs.history('backup');
  const backups = await Promise.all(files.filter(file => file.isFile() && dumpPattern.test(file.name)).map(async file => {
    const stat = await fs.stat(path.join(dir, file.name));
    const operation = operations.find(job => job.action === 'Backup' && job.dump === file.name);
    const site = file.name.slice(0, 3).toUpperCase();
    const legacy = new RegExp('^' + site + '_LOGS\\.DMP$', 'i').test(file.name);
    const log = operation?.log || (legacy ? await readLog(dir, site + '_export.log') : '');
    const legacyComplete = legacy && /successfully completed/i.test(log) && !/\bORA-\d{5}\b/.test(log);
    const exported = legacyComplete ? [...log.matchAll(/exported .*?\s(\d+) rows/g)].map(match => Number(match[1])) : [];
    return { filename: file.name, site, bytes: stat.size, created: operation?.created || stat.birthtime.toISOString(),
      status: operation?.status || (legacyComplete ? 'Existing backup' : 'Unverified file'),
      sourceCount: operation?.sourceCount ?? (exported.length ? exported.reduce((sum, value) => sum + value, 0) : undefined),
      log, restoreReady: operation?.status === 'Completed' || legacyComplete };
  }));
  for (const operation of operations.filter(job => job.action === 'Backup' && !backups.some(file => file.filename === job.dump))) {
    backups.push({ filename: operation.dump, site: operation.site, created: operation.created, status: operation.status,
      sourceCount: operation.sourceCount, log: operation.log, restoreReady: false });
  }
  return { backups: backups.sort((a, b) => b.created.localeCompare(a.created)), operations };
}
async function runPump(conn, options) {
  const result = await conn.execute(pump, {
    operation: options.operation, job_name: options.name, dump: options.dump, logfile: options.logfile,
    target: options.target || null, snapshot: options.snapshot || null,
    state: { dir: db.oracledb.BIND_OUT, type: db.oracledb.STRING, maxSize: 30 },
  });
  return result.outBinds.state;
}
function token() { return crypto.randomBytes(4).toString('hex').toUpperCase(); }
function stamp() { return new Date().toISOString().replace(/\D/g, '').slice(0, 14); }
function succeeded(state, log) {
  return state === 'COMPLETED' && /successfully completed/i.test(log) && !/\bORA-\d{5}\b/.test(log);
}
async function backup(site, actor) {
  if (!REGIONS.includes(site)) throw new Error('Select a regional site.');
  const key = token();
  const dump = `${site}_LOGS_${stamp()}_${key}.DMP`;
  const logfile = dump.replace(/\.DMP$/, '.LOG');
  const dir = await directory(actor);
  const id = 'backup-' + key.toLowerCase();
  const jobDir = await jobs.create('backup', id);
  const job = { id, action: 'Backup', site, actor, created: new Date().toISOString(), dump, status: 'Running' };
  await jobs.write(jobDir, job);
  try {
    await atSite(site, actor, async conn => {
      const [{ stamp }] = await rows(conn, "SELECT TO_CHAR(SYSTIMESTAMP - INTERVAL '5' SECOND, 'YYYY-MM-DD HH24:MI:SS.FF3') AS stamp FROM dual");
      const [{ total }] = await rows(conn, "SELECT COUNT(*) AS total FROM log_event AS OF TIMESTAMP TO_TIMESTAMP(:stamp, 'YYYY-MM-DD HH24:MI:SS.FF3')", { stamp });
      job.sourceCount = total;
      const snapshot = `TO_TIMESTAMP('${stamp}', 'YYYY-MM-DD HH24:MI:SS.FF3')`;
      job.state = await runPump(conn, { operation: 'EXPORT', name: 'TV_E_' + key, dump, logfile, snapshot });
    });
    job.log = await readLog(dir, logfile);
    job.status = succeeded(job.state, job.log) ? 'Completed' : 'Needs review';
  } catch (error) {
    job.status = 'Failed';
    job.log = [db.cleanError(error), await readLog(dir, logfile).catch(() => '')].filter(Boolean).join('\n');
  }
  await jobs.write(jobDir, job);
  return job;
}
async function restore(filename, actor) {
  if (typeof filename !== 'string' || !dumpPattern.test(filename)) throw new Error('Select a recognized event backup.');
  const { backups } = await list(actor);
  const source = backups.find(item => item.filename === filename && item.restoreReady);
  if (!source) throw new Error('The backup is unavailable or has not completed successfully.');
  const key = token();
  const target = 'TV_RESTORE_' + key;
  const logfile = target + '.LOG';
  const id = 'restore-' + key.toLowerCase();
  const dir = await directory(actor);
  const jobDir = await jobs.create('backup', id);
  const job = { id, action: 'Restore test', site: source.site, actor, dump: filename, target, created: new Date().toISOString(), status: 'Running', sourceCount: source.sourceCount };
  await jobs.write(jobDir, job);
  try {
    await atSite(source.site, actor, async conn => {
      const [{ total }] = await rows(conn, 'SELECT COUNT(*) AS total FROM log_event');
      job.liveCount = total;
      await conn.execute(`CREATE TABLE ${target} (
        event_id NUMBER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        site_code VARCHAR2(3) NOT NULL CHECK (site_code = '${source.site}'),
        event_time DATE NOT NULL, asset_id NUMBER NOT NULL, src_ip VARCHAR2(15) NOT NULL,
        src_country VARCHAR2(40), dst_port NUMBER(5), event_type VARCHAR2(20) NOT NULL
          CHECK (event_type IN ('LOGIN_OK','LOGIN_FAIL','HTTP_REQ','FW_BLOCK','PORT_SCAN','MALWARE_ALERT','PHISH_CLICK')),
        action VARCHAR2(10), username VARCHAR2(40), detail VARCHAR2(200)
      )`);
      await conn.execute(`CREATE INDEX ${target}_IP ON ${target} (src_ip, event_time)`);
      await conn.execute(`CREATE INDEX ${target}_TYPE ON ${target} (event_type, event_time)`);
      job.state = await runPump(conn, { operation: 'IMPORT', name: 'TV_I_' + key, dump: filename, logfile, target });
      const [{ total: restored }] = await rows(conn, `SELECT COUNT(*) AS total FROM ${target}`);
      const [{ constraints, indexes }] = await rows(conn, `SELECT
        (SELECT COUNT(*) FROM user_constraints WHERE table_name = :target AND status = 'ENABLED') AS constraints,
        (SELECT COUNT(*) FROM user_indexes WHERE table_name = :target AND status = 'VALID') AS indexes FROM dual`, { target });
      Object.assign(job, { restored, constraints, indexes });
    });
    job.log = await readLog(dir, logfile);
    job.status = succeeded(job.state, job.log) && Number.isInteger(job.restored) &&
      (job.sourceCount === undefined || job.sourceCount === job.restored) ? 'Completed' : 'Needs review';
  } catch (error) {
    job.status = 'Failed';
    job.log = [db.cleanError(error), await readLog(dir, logfile).catch(() => '')].filter(Boolean).join('\n');
  }
  await jobs.write(jobDir, job);
  return job;
}
module.exports = { list, backup, restore };
