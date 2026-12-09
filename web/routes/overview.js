const express = require('express');
const db = require('../db');
const { wrap } = require('./middleware');
const jobs = require('../services/jobs');

const router = express.Router();
const DAY = 86400000;
const WINDOWS = [7, 14, 30];
const SITES = [
  { code: 'KHI', city: 'Karachi', link: 'khi_link' },
  { code: 'LHR', city: 'Lahore', link: 'lhr_link' },
  { code: 'ISB', city: 'Islamabad', link: 'isb_link' },
];
const THREAT_EVENTS = "'LOGIN_FAIL', 'PORT_SCAN', 'FW_BLOCK', 'MALWARE_ALERT', 'PHISH_CLICK'";

async function infrastructure(user) {
  return Promise.all(SITES.map(async (site) => {
    try {
      await db.one(`SELECT 1 AS reachable FROM dual@${site.link}`, {}, user);
      return { ...site, reachable: true };
    } catch {
      return { ...site, reachable: false };
    }
  }));
}

router.get('/', wrap(async (req, res) => {
  const user = req.session.user.username;
  const admin = req.session.user.role === 'ADMIN';
  const requested = typeof req.query.days === 'string' ? Number(req.query.days) : 14;
  const selected = WINDOWS.includes(requested) ? requested : 14;
  const snapshot = await db.one(`
    SELECT (SELECT TO_CHAR(MAX(attack_day), 'YYYY-MM-DD') FROM mv_daily_attacks) AS latest_day,
           (SELECT last_refresh_date FROM user_mviews WHERE mview_name = 'MV_DAILY_ATTACKS') AS refreshed_at
    FROM dual`, {}, user);

  const end = snapshot.latest_day ? Date.parse(snapshot.latest_day + 'T00:00:00Z') : null;
  const days = end === null ? [] : Array.from({ length: selected }, (_, index) =>
    new Date(end - (selected - index - 1) * DAY).toISOString().slice(0, 10));
  const start = days[0];
  const series = days.length ? await db.query(`
    SELECT TO_CHAR(attack_day, 'YYYY-MM-DD') AS day_key, SUM(event_count) AS total,
           SUM(CASE WHEN event_type IN (${THREAT_EVENTS}) THEN event_count ELSE 0 END) AS threats
    FROM mv_daily_attacks
    WHERE attack_day >= TO_DATE(:start_day, 'YYYY-MM-DD')
      AND attack_day < TO_DATE(:end_day, 'YYYY-MM-DD') + 1
    GROUP BY attack_day`, { start_day: start, end_day: snapshot.latest_day }, user) : [];

  const [severityRows, recent, sites] = await Promise.all([
    db.query("SELECT severity, COUNT(*) AS total FROM incidents WHERE status <> 'CLOSED' GROUP BY severity", {}, user),
    db.query(`
      SELECT i.incident_id, i.ticket_no, i.type_name() AS type_name, i.site_code,
             i.severity, i.status, a.full_name AS analyst_name, s.city
      FROM incidents i LEFT JOIN analyst a ON a.analyst_id = i.analyst_id
      LEFT JOIN site s ON s.site_code = i.site_code
      ORDER BY i.opened_at DESC, i.incident_id DESC FETCH FIRST 5 ROWS ONLY`, {}, user),
    admin ? infrastructure(user) : [],
  ]);

  const byDay = new Map(series.map((row) => [row.day_key, row.threats]));
  const activity = days.map((day) => ({ day, count: byDay.get(day) || 0 }));
  const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((label) => ({
    label, count: severityRows.find((row) => row.severity === label)?.total || 0,
  }));
  let operations = null;
  let investigations = null;
  let recentEvents = [];
  if (admin) {
    const [health, ingestion, backups, audit] = await Promise.all([
      db.one(`SELECT (SELECT COUNT(*) FROM all_log_events) AS events,
        (SELECT COUNT(*) FROM all_objects WHERE owner IN ('TV_CENTRAL','TV_KHI','TV_LHR','TV_ISB')
          AND status = 'INVALID') AS visible_invalid,
        (SELECT staleness FROM user_mviews WHERE mview_name = 'MV_DAILY_ATTACKS') AS summary_status FROM dual`, {}, user),
      jobs.history('ingestion'), jobs.history('backup'),
      db.one('SELECT MAX(CAST(log_time AS DATE)) AS recent_activity FROM audit_log', {}, user),
    ]);
    operations = { ...health, ...audit, ingestion: ingestion[0], backup: backups[0] };
  } else {
    [investigations, recentEvents] = await Promise.all([db.one(`SELECT totals.*,
      (SELECT MAX(ra.action_time) FROM response_action ra WHERE ra.analyst_id = :analyst_id) AS latest_action
      FROM (SELECT
      COUNT(CASE WHEN i.analyst_id = :analyst_id AND i.status <> 'CLOSED' THEN 1 END) AS assigned,
      COUNT(CASE WHEN i.analyst_id IS NULL AND i.status <> 'CLOSED' THEN 1 END) AS unassigned,
      COUNT(CASE WHEN i.analyst_id = :analyst_id AND i.status = 'CLOSED' THEN 1 END) AS resolved
      FROM incidents i) totals`, { analyst_id: req.session.user.analystId }, user),
      snapshot.latest_day ? db.query(`SELECT event_time, site_code, event_type FROM all_log_events
        WHERE event_time >= TO_DATE(:day_key, 'YYYY-MM-DD')
        ORDER BY event_time DESC, site_code, event_id DESC FETCH FIRST 5 ROWS ONLY`,
      { day_key: snapshot.latest_day }, user) : []]);
  }
  res.render('dashboard', {
    title: admin ? 'Administrator Overview' : 'Analyst Overview', windows: WINDOWS, selected, snapshot, start, activity, severity, sites,
    admin, operations, investigations, recentEvents,
    monitored: series.reduce((total, row) => total + row.total, 0),
    active: severityRows.reduce((total, row) => total + row.total, 0),
    recent,
  });
}));

router.get('/concepts', (req, res) => res.redirect('/infrastructure'));
router.get('/settings', (req, res) => res.render('settings', { title: 'Settings' }));

module.exports = router;
