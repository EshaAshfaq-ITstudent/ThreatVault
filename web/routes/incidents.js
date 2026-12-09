const express = require('express');
const db = require('../db');
const { text, date, choice, paginate } = require('../query');
const { wrap, requireAdmin, flash } = require('./middleware');

const router = express.Router();
const TYPES = ['BRUTEFORCE', 'DDOS', 'MALWARE', 'PHISHING'];
const STATUSES = ['OPEN', 'ASSIGNED', 'CLOSED'];
const SITES = ['KHI', 'LHR', 'ISB'];
const SITE_SOURCE = { KHI: 'khi_logs', LHR: 'lhr_logs', ISB: 'isb_logs' };
const IP_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const validId = value => Number.isSafeInteger(value) && value > 0;

function canInvestigate(user, incident) {
  return user.role === 'ADMIN' || (user.analystId != null &&
    (incident.analyst_id == null || incident.analyst_id === user.analystId));
}

function updateIncident(req, id, sql, binds) {
  const user = req.session.user;
  return db.withConn(user.username, async conn => {
    const { rows: [incident] } = await conn.execute(
      'SELECT analyst_id AS "analyst_id", status AS "status" FROM incidents WHERE incident_id = :id FOR UPDATE', { id });
    if (!incident || incident.status === 'CLOSED' || !canInvestigate(user, incident)) return false;
    await conn.execute(sql, { id, ...binds });
    return true;
  });
}

router.get('/incidents', wrap(async (req, res) => {
  const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const sorts = { newest: 'opened_at DESC, incident_id DESC', oldest: 'opened_at, incident_id', risk: 'risk DESC, opened_at DESC, incident_id DESC' };
  const f = {
    status: choice(req.query.status, [...STATUSES, 'ALL', 'ACTIVE'], 'ACTIVE'),
    type: choice(req.query.type, TYPES), site: choice(req.query.site, SITES), severity: choice(req.query.severity, severities),
    q: text(req.query.q, 40), day: date(req.query.day), sort: choice(req.query.sort, Object.keys(sorts), 'newest'),
  };
  const binds = {};
  const where = ['1 = 1'];
  if (f.status === 'ACTIVE') where.push("i.status <> 'CLOSED'");
  else if (f.status !== 'ALL') { where.push('i.status = :status_value'); binds.status_value = f.status; }
  if (f.type) { where.push('i.type_name() = :type_value'); binds.type_value = f.type; }
  if (f.site) { where.push('i.site_code = :site_value'); binds.site_value = f.site; }
  if (f.severity) { where.push('i.severity = :severity_value'); binds.severity_value = f.severity; }
  if (f.day) { where.push("i.opened_at >= TO_DATE(:day_value, 'YYYY-MM-DD') AND i.opened_at < TO_DATE(:day_value, 'YYYY-MM-DD') + 1"); binds.day_value = f.day; }
  if (req.query.queue === 'unassigned') where.push('i.analyst_id IS NULL');
  if (req.query.queue === 'mine' && req.session.user.analystId != null) {
    where.push('i.analyst_id = :assigned_to');
    binds.assigned_to = req.session.user.analystId;
  }
  f.queue = choice(req.query.queue, ['mine', 'unassigned']);
  if (f.q) {
    where.push('(INSTR(i.src_ip, :search_text) > 0 OR INSTR(UPPER(i.ticket_no), :search_text) > 0 OR INSTR(UPPER(an.full_name), :search_text) > 0)');
    binds.search_text = f.q.toUpperCase();
  }
  const result = await paginate(`
    SELECT i.incident_id, i.ticket_no, i.type_name() AS type_name, i.site_code, i.src_ip,
           i.severity, i.status, i.risk_score(a.criticality) AS risk, i.is_overdue() AS overdue,
           an.full_name AS analyst, i.first_seen, i.opened_at
    FROM incidents i JOIN asset a ON a.asset_id = i.asset_id
    LEFT JOIN analyst an ON an.analyst_id = i.analyst_id WHERE ${where.join(' AND ')}`,
  'ORDER BY ' + sorts[f.sort], binds, req);
  res.render('incidents', { title: 'Incidents', ...result, f, TYPES, STATUSES, SITES, severities });
}));

// ---------------- Incident detail ----------------
router.get('/incidents/:id', wrap(async (req, res, next) => {
  const u = req.session.user.username;
  const id = Number(req.params.id);
  if (!validId(id)) return next();
  const inc = await db.one(`
    SELECT i.incident_id, i.ticket_no, i.type_name() AS type_name, i.details() AS details,
           i.site_code, i.asset_id, a.hostname, a.asset_type, a.criticality,
           i.src_ip, i.severity, i.status,
           i.risk_score() AS base_risk, i.risk_score(a.criticality) AS risk,
           i.sla_hours() AS sla_hours, i.is_overdue() AS overdue,
           i.first_seen, i.opened_at, i.closed_at, i.analyst_id, an.full_name AS analyst_name,
           r.rule_name, r.threshold, pkg_soc.is_blocked(i.src_ip) AS blocked
    FROM incidents i
    JOIN asset a ON a.asset_id = i.asset_id
    LEFT JOIN analyst an ON an.analyst_id = i.analyst_id
    LEFT JOIN detection_rule r ON r.rule_id = i.rule_id
    WHERE i.incident_id = :id`, { id }, u);
  if (!inc) return next();

  const tabs = { overview: 'Overview', evidence: 'Evidence', timeline: 'Activity Timeline', risk: 'Risk Assessment', technical: 'Technical Details' };
  const tab = choice(req.query.tab, Object.keys(tabs), 'overview');
  let evidence = [], actions = [], pager = null;
  const analysts = tab === 'overview' && inc.status !== 'CLOSED'
    ? await db.query("SELECT analyst_id, full_name, shift FROM analyst WHERE active = 'Y' ORDER BY full_name", {}, u) : [];
  if (tab === 'timeline') {
    const result = await paginate(`SELECT ra.action_id, ra.action_time, ra.action_text, an.full_name
      FROM response_action ra LEFT JOIN analyst an ON an.analyst_id = ra.analyst_id WHERE ra.incident_id = :id`,
    'ORDER BY action_id DESC', { id }, req);
    actions = result.rows;
    pager = result.pager;
  }
  if (tab === 'evidence') {
    const source = SITE_SOURCE[inc.site_code];
    if (!source) throw new Error('Incident has an unknown evidence site.');
    const result = await paginate(`SELECT event_id, event_time, event_type, action, dst_port, username, detail, src_country
      FROM ${source} WHERE src_ip = :ip AND event_time >= :fs AND event_time < :fs + 1/24`,
    'ORDER BY event_time, event_id', { ip: inc.src_ip, fs: inc.first_seen }, req);
    evidence = result.rows;
    pager = result.pager;
  }
  res.render('incident', { title: inc.ticket_no, inc, actions,
    analysts: req.session.user.role === 'ADMIN' ? analysts : analysts.filter(analyst => analyst.analyst_id === req.session.user.analystId),
    canUpdate: inc.status !== 'CLOSED' && canInvestigate(req.session.user, inc), evidence, tabs, tab, pager });
}));

router.post('/incidents/:id/assign', wrap(async (req, res) => {
  const id = Number(req.params.id);
  const analyst = Number(req.body.analyst_id);
  if (!validId(id) || !validId(analyst)) return res.sendStatus(400);
  if (req.session.user.role !== 'ADMIN' && analyst !== req.session.user.analystId) return res.sendStatus(403);
  try {
    if (!await updateIncident(req, id, 'BEGIN pkg_soc.assign_analyst(:id, :a); END;', { a: analyst })) return res.sendStatus(403);
    flash(req, 'ok', 'Analyst assigned.');
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect(`/incidents/${id}`);
}));

router.post('/incidents/:id/note', wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!validId(id)) return res.sendStatus(400);
  const note = text(req.body.text, 400);
  if (!note) { flash(req, 'error', 'Write a note first.'); return res.redirect(`/incidents/${id}`); }
  try {
    if (!await updateIncident(req, id, 'BEGIN pkg_soc.add_action(:id, :a, :t); END;',
      { a: req.session.user.analystId, t: note })) return res.sendStatus(403);
    flash(req, 'ok', 'Note added.');
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect(`/incidents/${id}`);
}));

async function rollbackTest(req, res) {
  const id = Number(req.params.id);
  if (!validId(id)) return res.sendStatus(400);
  try {
    if (!await updateIncident(req, id,
      "BEGIN pkg_soc.close_incident(:id, :analyst, 'Controlled rollback test', :block, 'Y'); END;",
      { analyst: req.session.user.analystId, block: req.body.block === 'Y' ? 'Y' : 'N' })) return res.sendStatus(403);
    flash(req, 'error', 'The configured procedure did not report the expected test rollback.');
  } catch (error) {
    const expected = error.errorNum === 20099;
    flash(req, expected ? 'ok' : 'error', expected ? 'Oracle confirmed the controlled rollback.' : db.cleanError(error));
  }
  res.redirect(`/incidents/${id}?tab=technical`);
}

router.post('/incidents/:id/close', wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!validId(id)) return res.sendStatus(400);
  if (req.body.simulate === 'Y') return rollbackTest(req, res);
  if (req.body.simulate != null && req.body.simulate !== 'N') return res.sendStatus(400);
  try {
    if (!await updateIncident(req, id, 'BEGIN pkg_soc.close_incident(:id, :a, :t, :b, :s); END;', {
      a: req.session.user.analystId,
      t: text(req.body.text, 400) || 'Incident closed',
      b: req.body.block === 'Y' ? 'Y' : 'N',
      s: 'N',
    })) return res.sendStatus(403);
    flash(req, 'ok', 'Incident closed in one transaction.');
  } catch (e) {
    flash(req, 'error', db.cleanError(e));
  }
  res.redirect(`/incidents/${id}`);
}));

router.post('/incidents/:id/rollback', wrap(rollbackTest));

// ---------------- Blocklist ----------------
router.get('/blocklist', wrap(async (req, res) => {
  const q = text(req.query.q, 40);
  const binds = q ? { search_text: q } : {};
  const filter = q ? ' WHERE INSTR(b.ip, :search_text) > 0' : '';
  const result = await paginate(`SELECT b.ip, b.reason, b.added_on, an.full_name AS added_by,
    (SELECT MAX(i.incident_id) KEEP (DENSE_RANK LAST ORDER BY i.opened_at, i.incident_id) FROM incidents i WHERE i.src_ip = b.ip) AS incident_id,
    (SELECT MAX(i.ticket_no) KEEP (DENSE_RANK LAST ORDER BY i.opened_at, i.incident_id) FROM incidents i WHERE i.src_ip = b.ip) AS ticket_no
    FROM blocklist b LEFT JOIN analyst an ON an.analyst_id = b.added_by${filter}`,
  'ORDER BY added_on DESC, ip', binds, req);
  const regional = await Promise.all(SITES.map(async site => {
    if (!result.rows.length) return [site, new Set()];
    const queryBinds = {};
    const ips = result.rows.map((row, index) => { queryBinds['ip' + index] = row.ip; return ':ip' + index; });
    try {
      const verified = await db.query(`SELECT b.ip FROM blocklist b WHERE b.ip IN (${ips.join(',')}) AND EXISTS
        (SELECT 1 FROM blocklist_copy@${site.toLowerCase()}_link b2 WHERE b2.ip = b.ip
         AND DECODE(b2.reason, b.reason, 1, 0) = 1 AND DECODE(b2.added_on, b.added_on, 1, 0) = 1)`, queryBinds, req.session.user.username);
      return [site, new Set(verified.map(row => row.ip))];
    } catch { return [site, null]; }
  }));
  res.render('blocklist', { title: 'Blocklist', ...result, regional, q, ipPrefill: text(req.query.ip, 15) });
}));

router.post('/blocklist', wrap(async (req, res) => {
  const ip = text(req.body.ip, 40);
  const m = ip.match(IP_RE);
  if (!m || m.slice(1).some((p) => Number(p) > 255)) {
    flash(req, 'error', 'Enter a valid IPv4 address, for example 45.12.8.9');
    return res.redirect('/blocklist');
  }
  try {
    await db.run(`BEGIN pkg_soc.block_ip(:ip, :r, :a); END;`,
      { ip, r: text(req.body.reason, 200) || 'Blocked manually', a: req.session.user.analystId },
      req.session.user.username);
    flash(req, 'ok', `${ip} blocked at central and replicated to all 3 sites.`);
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/blocklist');
}));

router.post('/blocklist/remove', requireAdmin, wrap(async (req, res) => {
  const ip = text(req.body.ip, 40);
  if (!IP_RE.test(ip) || ip.split('.').some(part => Number(part) > 255)) return res.sendStatus(400);
  try {
    await db.run(`BEGIN pkg_soc.unblock_ip(:ip); END;`, { ip }, req.session.user.username);
    flash(req, 'ok', `${ip} removed from all sites.`);
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/blocklist');
}));

module.exports = router;
