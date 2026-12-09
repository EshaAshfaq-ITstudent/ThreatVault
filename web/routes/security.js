const express = require('express');
const db = require('../db');
const { REGIONS } = require('../sites');
const { EVENT_TYPES } = require('../services/ingestion');
const { text, choice, date, paginate } = require('../query');
const { wrap } = require('./middleware');
const country = require('../country');
const countriesAtlas = require('world-atlas/countries-110m.json');
const { feature } = require('topojson-client');
const { geoNaturalEarth1, geoPath } = require('d3-geo');

const router = express.Router();
const aliases = {
  'United States of America': 'US', 'Dem. Rep. Korea': 'KP', 'South Korea': 'KR',
  'Dem. Rep. Congo': 'CD', 'Congo': 'CG', 'W. Sahara': 'EH', 'Czechia': 'CZ',
  'Dominican Rep.': 'DO', 'Central African Rep.': 'CF', 'Eq. Guinea': 'GQ',
  'Bosnia and Herz.': 'BA', 'Solomon Is.': 'SB', 'Falkland Is.': 'FK',
};
const width = 720;
const height = 300;
const geography = feature(countriesAtlas, countriesAtlas.objects.countries);
geography.features = geography.features.filter(item => item.properties.name !== 'Antarctica');
const project = geoPath(geoNaturalEarth1().fitExtent([[6, 6], [width - 6, height - 6]], geography));
const world = geography.features.map(item => {
  const source = item.properties.name;
  const entry = country(aliases[source] || source);
  return { name: entry.name, code: entry.code, path: project(item) };
});

router.get('/logs', wrap(async (req, res) => {
  const user = req.session.user.username;
  const { latest } = await db.one(`SELECT TO_CHAR(MAX(attack_day), 'YYYY-MM-DD') AS latest FROM mv_daily_attacks`, {}, user);
  const filters = { day: date(req.query.day) || latest || new Date().toISOString().slice(0, 10),
    end: date(req.query.end), country: text(req.query.country, 40),
    site: choice(req.query.site, REGIONS), type: choice(req.query.type, EVENT_TYPES), q: text(req.query.q || req.query.ip, 40) };
  if (filters.end && filters.end < filters.day) [filters.day, filters.end] = [filters.end, filters.day];
  const binds = { event_day: filters.day };
  const conditions = ["event_time >= TO_DATE(:event_day, 'YYYY-MM-DD')", "event_time < TO_DATE(:end_day, 'YYYY-MM-DD') + 1"];
  binds.end_day = filters.end || filters.day;
  if (filters.country) { conditions.push('UPPER(src_country) = :country'); binds.country = filters.country.toUpperCase(); }
  if (filters.site) { conditions.push('site_code = :site_code'); binds.site_code = filters.site; }
  if (filters.type) { conditions.push('event_type = :event_type'); binds.event_type = filters.type; }
  if (filters.q) {
    conditions.push('(INSTR(src_ip, :search_text) > 0 OR INSTR(LOWER(username), :search_text) > 0)');
    binds.search_text = filters.q.toLowerCase();
  }
  const source = filters.site ? filters.site.toLowerCase() + '_logs' : 'all_log_events';
  const sql = `SELECT event_id, site_code, event_time, asset_id, src_ip, src_country, dst_port,
    event_type, action, username, detail, CASE WHEN EXISTS (SELECT 1 FROM blocklist b WHERE b.ip = l.src_ip)
    THEN 'Y' ELSE 'N' END AS blocked FROM ${source} l WHERE ${conditions.join(' AND ')}`;
  const order = 'ORDER BY event_time DESC, site_code, event_id DESC';
  const result = await paginate(sql, order, binds, req);
  res.render('logs', { title: 'Event Logs', filters, events: EVENT_TYPES, sites: REGIONS,
    statement: `SELECT * FROM (\n${sql}\n) ${order} OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`, ...result });
}));

router.get('/intelligence', wrap(async (req, res) => {
  const user = req.session.user.username;
  const { latest } = await db.one("SELECT TO_CHAR(MAX(attack_day), 'YYYY-MM-DD') AS latest FROM mv_daily_attacks", {}, user);
  const filters = { site: choice(req.query.site, REGIONS), type: choice(req.query.type, EVENT_TYPES),
    days: choice(Number(req.query.days), [7, 14, 30, 60], 14), country: text(req.query.country, 2).toLowerCase() };
  const conditions = ["attack_day BETWEEN TO_DATE(:latest, 'YYYY-MM-DD') - :window_days + 1 AND TO_DATE(:latest, 'YYYY-MM-DD')"];
  const binds = { latest, window_days: filters.days };
  if (filters.site) { conditions.push('site_code = :site_code'); binds.site_code = filters.site; }
  if (filters.type) { conditions.push('event_type = :event_type'); binds.event_type = filters.type; }
  const counts = latest ? await db.query(`SELECT src_country, event_type, SUM(event_count) AS total
    FROM mv_daily_attacks WHERE ${conditions.join(' AND ')} GROUP BY src_country, event_type`, binds, user) : [];
  const byCountry = new Map();
  const byType = new Map();
  for (const record of counts) {
    const entry = country(record.src_country);
    const key = entry.code || 'zz';
    const item = byCountry.get(key) || { ...entry, code: key, type: entry.code ? entry.code : '', total: 0 };
    item.total += record.total;
    byCountry.set(key, item);
    if (!filters.country || filters.country === key) byType.set(record.event_type, (byType.get(record.event_type) || 0) + record.total);
  }
  const ranked = [...byCountry.values()].sort((a, b) => b.total - a.total);
  const categories = [...byType.entries()].map(([event_type, total]) => ({ event_type, total })).sort((a, b) => b.total - a.total);
  res.render('intelligence', { title: 'Threat Intelligence', sites: REGIONS, events: EVENT_TYPES,
    world, ranked, byCountry, categories, filters, selected: byCountry.get(filters.country), latest, width, height });
}));
module.exports = router;
