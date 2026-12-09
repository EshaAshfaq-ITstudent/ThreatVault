const express = require('express');
const db = require('../db');
const { atSite, REGIONS, rows } = require('../sites');
const { text, choice, date, paginate } = require('../query');
const { wrap, requireAdmin, flash } = require('./middleware');

const router = express.Router();
const titles = { activity: 'Activity', evidence: 'Evidence Auditing', unified: 'Oracle Unified Audit', users: 'Users & Permissions' };
const datasets = {
  activity: {
    sql: `SELECT l.log_id, l.table_name, l.action, l.record_id, l.old_value, l.new_value, l.db_user, l.app_user,
      a.full_name, CAST(l.log_time AS DATE) AS occurred_at
      FROM audit_log l LEFT JOIN app_user u ON u.username = l.app_user
      LEFT JOIN analyst a ON a.analyst_id = u.analyst_id`,
    search: ['record_id', 'app_user', 'table_name', 'action'], order: 'log_id DESC',
  },
  evidence: {
    sql: `SELECT site_code, event_id, src_ip, event_time, change_type, db_user, os_user,
      CAST(changed_at AS DATE) AS occurred_at FROM all_log_change_audit`,
    search: ['site_code', 'src_ip', 'db_user', 'change_type'], order: 'occurred_at DESC, site_code, event_id DESC',
  },
  unified: {
    sql: `SELECT CAST(event_timestamp AS DATE) AS occurred_at, dbusername, action_name,
      object_schema, object_name, unified_audit_policies, return_code, entry_id
      FROM unified_audit_trail WHERE object_schema IN ('TV_KHI','TV_LHR','TV_ISB','TV_CENTRAL')`,
    search: ['dbusername', 'action_name', 'object_schema', 'object_name'], order: 'occurred_at DESC, entry_id DESC',
  },
  users: {
    sql: `SELECT u.username, u.role, a.full_name, u.created_at FROM app_user u
      LEFT JOIN analyst a ON a.analyst_id = u.analyst_id`,
    search: ['username', 'role', 'full_name'], order: 'username',
  },
};
function actionLabel(row) {
  if (row.table_name === 'INCIDENTS') {
    if (row.action === 'INSERT') return 'Incident opened';
    if (row.action === 'UPDATE') {
      const prior = /^status=([^,]+), analyst=(.*)$/.exec(row.old_value || '');
      const next = /^status=([^,]+), analyst=(.*)$/.exec(row.new_value || '');
      if (next?.[1] === 'CLOSED' && prior?.[1] !== 'CLOSED') return 'Incident resolved';
      if (next && prior && next[2] !== prior[2]) return 'Analyst assignment changed';
      return 'Incident updated';
    }
  }
  if (row.table_name === 'BLOCKLIST') return row.action === 'INSERT' ? 'IP added to blocklist' : 'IP removed from blocklist';
  if (row.table_name === 'DETECTION_RULE') return 'Detection rule updated';
  return null;
}
router.get('/audit', wrap(async (req, res) => {
  const admin = req.session.user.role === 'ADMIN';
  const tabs = admin ? titles : { activity: titles.activity, evidence: titles.evidence };
  if (!admin && ['unified', 'users'].includes(req.query.tab)) return res.sendStatus(403);
  const tab = choice(req.query.tab, Object.keys(tabs), 'activity');
  const q = text(req.query.q, 80);
  const day = date(req.query.day);
  const { sql, search, order } = datasets[tab];
  const conditions = [];
  const binds = {};
  if (q) {
    conditions.push('(' + search.map(column => `INSTR(UPPER(${column}), :search_text) > 0`).join(' OR ') + ')');
    binds.search_text = q.toUpperCase();
  }
  if (day) {
    const timestamp = tab === 'users' ? 'created_at' : 'occurred_at';
    conditions.push(`${timestamp} >= TO_DATE(:audit_day, 'YYYY-MM-DD') AND ${timestamp} < TO_DATE(:audit_day, 'YYYY-MM-DD') + 1`);
    binds.audit_day = day;
  }
  const where = conditions.length ? ' WHERE ' + conditions.join(' AND ') : '';
  let model = { rows: [], pager: null, error: null, grants: [], analysts: [], tested: null };
  const user = req.session.user.username;
  try {
    Object.assign(model, await paginate(`SELECT * FROM (${sql})${where}`, 'ORDER BY ' + order, binds, req));
    if (tab === 'users') {
      model.analysts = await db.query("SELECT analyst_id, full_name FROM analyst WHERE active = 'Y' ORDER BY full_name", {}, user);
      model.grants = await db.query(`SELECT 'Direct role' AS source, granted_role AS permission FROM user_role_privs
        UNION ALL SELECT 'Direct system privilege', privilege FROM user_sys_privs
        UNION ALL SELECT 'Direct object privilege', privilege || ' ON ' || owner || '.' || table_name FROM user_tab_privs_recd
        ORDER BY 1, 2`, {}, user);
    }
  } catch (error) { model.error = db.cleanError(error); }
  if (tab === 'evidence' && req.query.test === 'latest') {
    model.tested = req.session.auditTest;
    delete req.session.auditTest;
  }
  res.render('audit', { title: 'Audit & Access', tabs, tab, q, day, admin, sites: REGIONS, actionLabel, ...model });
}));

async function testEvidence(site, user) {
  return atSite(site, user, async conn => {
    const [sample] = await rows(conn,
      'SELECT event_time, asset_id FROM log_event ORDER BY event_time DESC FETCH FIRST 1 ROW ONLY');
    if (!sample) throw new Error('No existing event partition is available for the audit test.');
    let eventId, before, changes, touched, removed;
    const audit = 'SELECT change_type FROM log_change_audit WHERE event_id = :event_id ORDER BY audit_id';
    try {
      const result = await conn.execute(`INSERT INTO log_event (site_code, event_time, asset_id, src_ip, event_type, detail)
        VALUES (:site, :event_time, :asset_id, '192.0.2.77', 'LOGIN_FAIL', 'Controlled evidence test')
        RETURNING event_id INTO :event_id`, { site, ...sample,
        event_id: { dir: db.oracledb.BIND_OUT, type: db.oracledb.NUMBER } });
      eventId = result.outBinds.event_id[0];
      const binds = { event_id: eventId };
      before = (await rows(conn, audit, binds)).length;
      touched = (await conn.execute("UPDATE log_event SET detail = 'Controlled UPDATE' WHERE event_id = :event_id", binds)).rowsAffected;
      removed = (await conn.execute('DELETE FROM log_event WHERE event_id = :event_id', binds)).rowsAffected;
      changes = (await rows(conn, audit, binds)).map(row => row.change_type);
    } finally { await conn.rollback(); }
    const binds = { event_id: eventId };
    const after = (await rows(conn, audit, binds)).length;
    const remaining = await rows(conn, 'SELECT event_id FROM log_event WHERE event_id = :event_id', binds);
    return { site, eventId, before, changes, after, passed: touched === 1 && removed === 1 &&
      before === 0 && changes.join(',') === 'UPDATE,DELETE' && after === 0 && remaining.length === 0 };
  });
}
router.post('/audit/evidence-test', requireAdmin, wrap(async (req, res) => {
  const site = choice(req.body.site, REGIONS);
  if (!site) return res.sendStatus(400);
  try {
    const result = await testEvidence(site, req.session.user.username);
    req.session.auditTest = result;
    flash(req, result.passed ? 'ok' : 'error', result.passed ? 'Update and delete evidence observed and rolled back.' : 'Audit test requires review.');
  } catch (error) { flash(req, 'error', db.cleanError(error)); }
  res.redirect('/audit?tab=evidence&test=latest');
}));
module.exports = router;
