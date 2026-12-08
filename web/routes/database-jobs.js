const path = require('node:path');
const express = require('express');
const db = require('../db');
const { REGIONS, atSite, rows } = require('../sites');
const { text, choice, pageInfo } = require('../query');
const { wrap, requireAdmin, flash } = require('./middleware');
const ingestion = require('../services/ingestion');
const backups = require('../services/backups');
const jobs = require('../services/jobs');

const router = express.Router();
const tabs = { generate: 'Generate Logs', validate: 'Upload & Validate', load: 'SQL*Loader',
  external: 'External Table', history: 'Ingestion History', detection: 'Threat Detection' };
const base = '/database/ingestion';

router.get(base, wrap(async (req, res) => {
  const tab = choice(req.query.tab, Object.keys(tabs), 'history');
  const user = req.session.user.username;
  const admin = req.session.user.role === 'ADMIN';
  const site = choice(req.query.site, REGIONS, 'KHI');
  const model = { title: 'Data Ingestion', base, tabs, tab, site, regions: REGIONS, admin,
    jobs: [], pager: null, selected: null, preview: [], rules: [], externalError: null };
  if (['load', 'history', 'validate'].includes(tab) && admin) {
    const all = await jobs.history('ingestion');
    const list = tab === 'load' ? all.filter(job => job.status === 'Validated') : all;
    model.pager = pageInfo(req.query, list.length);
    model.jobs = list.slice(model.pager.offset, model.pager.offset + model.pager.size);
    model.selected = all.find(job => job.id === req.query.id);
    if (model.selected && tab === 'validate') {
      const input = await require('node:fs/promises').readFile(path.join(jobs.folder('ingestion', model.selected.id), 'events.csv'));
      model.preview = ingestion.validate(input, model.selected.site).records.slice(0, 5)
        .map(([site_code, event_time, asset_id, src_ip, src_country, dst_port, event_type, action]) =>
          ({ site_code, event_time, asset_id, src_ip, src_country, dst_port, event_type, action }));
    }
  }
  if (tab === 'external') {
    try {
      await atSite(site, user, async conn => {
        const [table] = await rows(conn, "SELECT table_name FROM user_external_tables WHERE table_name = 'LOG_EVENT_EXT'");
        if (!table) { model.externalError = 'No Security Events external table is configured at this site.'; return; }
        const [{ total }] = await rows(conn, 'SELECT COUNT(*) AS total FROM log_event_ext');
        model.pager = pageInfo(req.query, total);
        model.preview = await rows(conn, `SELECT site_code, event_time, src_ip, src_country, dst_port, event_type, action
          FROM log_event_ext ORDER BY event_time DESC, src_ip, event_type OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`,
        { page_offset: model.pager.offset, page_size: model.pager.size });
      });
    } catch (error) { model.externalError = db.cleanError(error); }
  }
  if (tab === 'detection') model.rules = await db.query('SELECT * FROM detection_rule ORDER BY rule_id', {}, user);
  res.render('database-ingestion', model);
}));

router.post(base + '/validate', requireAdmin, express.raw({ type: 'text/csv', limit: ingestion.maxBytes }), wrap(async (req, res) => {
  try {
    const { job } = await ingestion.stage(req.body, req.query.site, req.session.user.username);
    res.json({ next: base + '?tab=validate&id=' + job.id });
  } catch (error) { res.status(400).json({ error: db.cleanError(error) }); }
}));
router.post(base + '/generate', requireAdmin, wrap(async (req, res) => {
  try {
    const { job } = await ingestion.generate(req.body.site, req.session.user.username);
    flash(req, 'ok', `Generated and validated ${job.count} synthetic events.`);
    res.redirect(base + '?tab=validate&id=' + job.id);
  } catch (error) {
    flash(req, 'error', db.cleanError(error));
    res.redirect(base + '?tab=generate');
  }
}));
router.get(base + '/file/:id', requireAdmin, wrap(async (req, res, next) => {
  const id = text(req.params.id, 90);
  if (!jobs.idPattern.test(id)) return next();
  const job = await jobs.read('ingestion', id).catch(error => { if (error.code === 'ENOENT') return null; throw error; });
  if (!job) return next();
  res.download(path.join(jobs.folder('ingestion', id), 'events.csv'), `events_${job.site}.csv`);
}));
router.post(base + '/load', requireAdmin, wrap(async (req, res) => {
  try {
    const job = await ingestion.load(req.body.id, req.session.user.username);
    flash(req, job.status === 'Loaded' ? 'ok' : 'error', job.status === 'Loaded'
      ? `Loaded ${job.loaded} events. Refresh the Daily Threat Summary and run threat detection when ready.` : job.status + '. Review the operation log.');
    res.redirect(base + '?tab=history&id=' + job.id);
  } catch (error) {
    flash(req, 'error', db.cleanError(error));
    res.redirect(base + '?tab=load');
  }
}));

const backupBase = '/database/backups';
router.get(backupBase, requireAdmin, wrap(async (req, res) => {
  const tab = choice(req.query.tab, ['backups', 'restores'], 'backups');
  const result = await backups.list(req.session.user.username);
  const entries = tab === 'backups' ? result.backups : result.operations.filter(job => job.action === 'Restore test');
  const pager = pageInfo(req.query, entries.length);
  res.render('database-backups', { title: 'Backup & Recovery', base: backupBase, tab, entries: entries.slice(pager.offset, pager.offset + pager.size),
    pager, regions: REGIONS, result: result.operations.find(job => job.id === req.query.job) });
}));
router.post(backupBase, requireAdmin, wrap(async (req, res) => {
  try {
    const job = await backups.backup(req.body.site, req.session.user.username);
    flash(req, job.status === 'Completed' ? 'ok' : 'error', 'Backup status: ' + job.status);
    res.redirect(backupBase + '?job=' + job.id);
  } catch (error) {
    flash(req, 'error', db.cleanError(error));
    res.redirect(backupBase);
  }
}));
router.post(backupBase + '/restore', requireAdmin, wrap(async (req, res) => {
  try {
    const job = await backups.restore(req.body.filename, req.session.user.username);
    flash(req, job.status === 'Completed' ? 'ok' : 'error', 'Restore test status: ' + job.status);
    res.redirect(backupBase + '?tab=restores&job=' + job.id);
  } catch (error) {
    flash(req, 'error', db.cleanError(error));
    res.redirect(backupBase);
  }
}));
module.exports = router;
