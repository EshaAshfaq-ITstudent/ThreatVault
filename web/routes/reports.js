const express = require('express');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const db = require('../db');
const reports = require('../reports');
const { wrap } = require('./middleware');
const { text, paginate } = require('../query');

const router = express.Router();
const configs = {
  intersect: ['Threat Intelligence', ['src_ip'], 'src_ip'],
  union: ['Threat Intelligence', ['src_ip', 'src_country'], 'src_country, src_ip', 'src_country', '1'],
  cube: ['Threat Intelligence', ['country', 'event_type'], 'events DESC, country, event_type', 'country', 'events'],
  minus: ['Incident Analysis', ['src_ip'], 'src_ip'],
  methods: ['Incident Analysis', ['ticket_no', 'type', 'severity'], 'asset_risk DESC, ticket_no', 'severity', 'asset_risk'],
  treat: ['Incident Analysis', ['ticket_no', 'src_ip', 'site_code'], 'failed_attempts DESC, ticket_no', 'site_code', 'failed_attempts'],
  rollup: ['Regional Comparison', ['site', 'severity'], 'site, severity', 'site', 'incidents'],
  grouping_sets: ['Regional Comparison', ['site_code'], 'site_code NULLS LAST, attack_day', 'site_code', 'events'],
  fragments: ['Database Analysis', ['site'], 'site', 'site', 'rows_in_fragment'],
};
const catalog = reports.map(report => ({ ...report, category: configs[report.key][0] }));
const sites = ['KHI', 'LHR', 'ISB'];
const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const dimensions = {
  methods: { column: 'severity', label: 'Severity', values: severities },
  treat: { column: 'site_code', label: 'Site', values: sites },
  rollup: { column: 'site', label: 'Site', values: sites },
  grouping_sets: { column: 'site_code', label: 'Site', values: sites },
  fragments: { column: 'site', label: 'Site', values: sites },
};
function csv(value) {
  if (value == null) return '';
  if (typeof value === 'number') return String(value);
  const raw = value instanceof Date ? value.toISOString() : String(value);
  const formula = /^[\s\u200B-\u200D]*[=+@-]|^[\t\r\n]/.test(raw.normalize('NFKC'));
  const safe = formula ? "'" + raw : raw;
  return '"' + safe.replaceAll('"', '""') + '"';
}
router.get('/reports', wrap(async (req, res) => {
  const report = catalog.find(item => item.key === req.query.r) || catalog[0];
  const [, searchable, sort, chartGroup, chartMetric] = configs[report.key];
  const search = text(req.query.q, 80);
  const dimension = dimensions[report.key];
  const filter = dimension?.values.includes(req.query.filter) ? req.query.filter : '';
  const conditions = [];
  const binds = {};
  if (search) {
    binds.search_text = search.toUpperCase();
    conditions.push('(' + searchable.map(column => `INSTR(UPPER(${column}), :search_text) > 0`).join(' OR ') + ')');
  }
  if (filter) {
    binds.report_filter = filter;
    conditions.push(dimension.column + ' = :report_filter');
  }
  const where = conditions.length ? ' WHERE ' + conditions.join(' AND ') : '';
  const sql = `SELECT * FROM (\n${report.sql}\n)${where}`;
  const exportSql = sql + ' ORDER BY ' + sort;
  const user = req.session.user.username;
  if (req.query.export === 'csv') {
    return db.withConn(user, async conn => {
      const result = await conn.execute(exportSql, binds, { resultSet: true });
      res.attachment(report.key + '.csv').type('text/csv');
      async function* exportRows() {
        yield result.metaData.map(column => csv(column.name)).join(',') + '\r\n';
        while (!res.destroyed) {
          const batch = await result.resultSet.getRows(500);
          if (!batch.length) return;
          yield batch.map(row => result.metaData.map(column => csv(row[column.name])).join(',')).join('\r\n') + '\r\n';
        }
      }
      try {
        await pipeline(Readable.from(exportRows()), res);
      } finally { await result.resultSet.close(); }
    });
  }
  let result = { rows: [], pager: null };
  let chart = [];
  let error = null;
  let chartError = null;
  try {
    result = await paginate(sql, 'ORDER BY ' + sort, binds, req);
  } catch (cause) { error = db.cleanError(cause); }
  if (chartGroup && !error) {
    const condition = { cube: " AND event_type = 'ALL'", rollup: " AND severity = 'ALL'" }[report.key] || '';
    const metric = report.key === 'methods' ? 'ROUND(AVG(asset_risk), 1)' : `SUM(${chartMetric})`;
    const chartSql = `SELECT ${chartGroup} AS label, ${metric} AS value FROM (${sql})
        WHERE ${chartGroup} IS NOT NULL AND ${chartGroup} <> 'ALL'${condition}
        GROUP BY ${chartGroup} ORDER BY value DESC, label FETCH FIRST 8 ROWS ONLY`;
    chart = await db.query(chartSql, binds, user).catch(cause => { chartError = db.cleanError(cause); return []; });
  }
  const statement = `SELECT * FROM (\n${sql}\n) ORDER BY ${sort} OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`;
  res.render('reports', { title: 'Reports', catalog, report, search, dimension, filter, chart, chartError, statement, error, ...result });
}));
module.exports = router;
