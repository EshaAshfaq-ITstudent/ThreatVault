const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('../db');
const { choice, text } = require('../query');
const { wrap, requireAdmin, flash } = require('./middleware');

const router = express.Router();
router.use('/admin', requireAdmin);

router.get('/admin', (req, res) => res.redirect('/database/ingestion?tab=detection'));

let detectionRunning = false;
router.post('/admin/detect', wrap(async (req, res) => {
  const next = '/database/ingestion?tab=detection';
  const days = Number(req.body.days ?? 30);
  if (!Number.isInteger(days) || days < 1 || days > 365) return res.sendStatus(400);
  if (detectionRunning) {
    flash(req, 'error', 'Threat detection is already running.');
    return res.redirect(next);
  }
  detectionRunning = true;
  try {
    const r = await db.run(
      `BEGIN :n := pkg_soc.run_detection(TRUNC(SYSDATE) - :d, TRUNC(SYSDATE) + 1); END;`,
      { n: { dir: db.oracledb.BIND_OUT, type: db.oracledb.NUMBER }, d: days },
      req.session.user.username);
    flash(req, 'ok', `Detection finished. New incidents: ${r.outBinds.n}`);
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  finally { detectionRunning = false; }
  res.redirect(next);
}));

router.post('/admin/refresh', wrap(async (req, res) => {
  try {
    await db.run(`BEGIN pkg_soc.refresh_summary; END;`, {}, req.session.user.username);
    flash(req, 'ok', 'Materialized view MV_DAILY_ATTACKS refreshed.');
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/database/performance?tab=views');
}));

router.post('/admin/sync', wrap(async (req, res) => {
  try {
    await db.run(`BEGIN pkg_soc.sync_rules; END;`, {}, req.session.user.username);
    flash(req, 'ok', 'Rules replicated to all three sites.');
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/infrastructure');
}));

router.post('/admin/rules/:id', wrap(async (req, res) => {
  const threshold = Number(req.body.threshold);
  const id = Number(req.params.id);
  const active = choice(req.body.active, ['Y', 'N']);
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100000 || !active || !Number.isSafeInteger(id) || id < 1) {
    return res.sendStatus(400);
  }
  try {
    await db.withConn(req.session.user.username, async conn => {
      const result = await conn.execute('UPDATE detection_rule SET threshold = :t, active = :a WHERE rule_id = :id',
        { t: threshold, a: active, id });
      if (result.rowsAffected !== 1) throw new Error('Detection rule no longer exists.');
      await conn.execute('BEGIN pkg_soc.sync_rules; END;');
    });
    flash(req, 'ok', 'Rule saved, audited and replicated to all sites.');
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/database/ingestion?tab=detection');
}));

router.post('/admin/tamper', (req, res) => res.sendStatus(410));

router.post('/admin/users/reset-password', wrap(async (req, res) => {
  const username = text(req.body.username, 30).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (password.length < 10 || Buffer.byteLength(password) > 72 || password !== req.body.confirm_password) {
    flash(req, 'error', 'Enter matching passwords with at least 10 characters and at most 72 UTF-8 bytes.');
    return res.redirect('/audit?tab=users');
  }
  const result = await db.run(
    "UPDATE app_user SET password_hash = :hash WHERE username = :username AND role = 'ANALYST'",
    { hash: await bcrypt.hash(password, 12), username }, req.session.user.username);
  flash(req, result.rowsAffected ? 'ok' : 'error', result.rowsAffected ? 'Analyst password updated.' : 'Analyst account not found.');
  res.redirect('/audit?tab=users');
}));

router.post('/admin/users', wrap(async (req, res) => {
  const username = text(req.body.username, 64).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const role = choice(req.body.role, ['ADMIN', 'ANALYST']);
  const analyst = req.body.analyst_id ? Number(req.body.analyst_id) : null;
  if (!/^[a-z0-9_.]{3,30}$/.test(username) || password.length < 10 || Buffer.byteLength(password) > 72 ||
      !role || (analyst !== null && (!Number.isSafeInteger(analyst) || analyst < 1))) {
    flash(req, 'error', 'Use a valid username and a password of at least 10 characters and at most 72 UTF-8 bytes.');
    return res.redirect('/audit?tab=users');
  }
  try {
    await db.run(`INSERT INTO app_user (username, password_hash, role, analyst_id) VALUES (:u, :p, :r, :a)`, {
      u: username, p: await bcrypt.hash(password, 12), r: role, a: analyst,
    }, req.session.user.username);
    flash(req, 'ok', `User ${username} created.`);
  } catch (e) { flash(req, 'error', db.cleanError(e)); }
  res.redirect('/audit?tab=users');
}));

module.exports = router;
