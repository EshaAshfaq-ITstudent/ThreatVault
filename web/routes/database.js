const crypto = require('crypto');
const express = require('express');
const db = require('../db');
const { SITES, REGIONS, atSite, rows } = require('../sites');
const { choice, date, text, pageInfo } = require('../query');
const { wrap } = require('./middleware');

const router = express.Router();
const keys = Object.keys(SITES);
const categories = ['TABLE', 'VIEW', 'INDEX', 'TABLE PARTITION', 'PACKAGE', 'TRIGGER',
  'TYPE', 'PROCEDURE', 'FUNCTION', 'DATABASE LINK', 'MATERIALIZED VIEW'];
const tabular = ['TABLE', 'VIEW', 'MATERIALIZED VIEW'];
const safePreviews = ['LOG_EVENT', 'LOG_EVENT_EXT', 'ALL_LOG_EVENTS', 'MV_DAILY_ATTACKS',
  'SITE', 'DETECTION_RULE', 'RULE_COPY', 'BLOCKLIST_COPY', 'LOG_CHANGE_AUDIT'];
const identifier = /^[A-Z][A-Z0-9_$#]{0,127}$/;
const countFor = (site) => site === 'CENTRAL' ? 'incidents' : 'log_event@' + SITES[site].link;
const replaceLink = (site) => site === 'CENTRAL' ? '' : '@' + SITES[site].link;

async function replication(site, user) {
  const link = replaceLink(site);
  const compare = (local, remote, columns) => `(
    SELECT COUNT(*) FROM (
      (SELECT ${columns} FROM ${local} MINUS SELECT ${columns} FROM ${remote}${link})
      UNION ALL
      (SELECT ${columns} FROM ${remote}${link} MINUS SELECT ${columns} FROM ${local})
    ))`;
  return db.one(`SELECT
    ${compare('detection_rule', 'rule_copy', 'rule_id, rule_name, event_type, threshold, severity, incident_type')} AS rule_delta,
    ${compare('blocklist', 'blocklist_copy', 'ip, reason, added_on')} AS block_delta,
    (SELECT MAX(synced_at) FROM rule_copy${link}) AS last_sync
    FROM dual`, {}, user);
}

router.get('/infrastructure', wrap(async (req, res) => {
  const user = req.session.user.username;
  const nodes = await Promise.all(keys.map(async code => {
    const link = replaceLink(code);
    try {
      const stats = await db.one(`SELECT
        (SELECT COUNT(*) FROM ${countFor(code)}) AS records,
        (SELECT COUNT(*) FROM user_tables${link}) AS tables,
        (SELECT COUNT(*) FROM user_tab_partitions${link} WHERE table_name = 'LOG_EVENT') AS partitions
        FROM dual`, {}, user);
      const replica = link ? await replication(code, user).catch(error => ({ error: db.cleanError(error) })) : null;
      return { ...SITES[code], stats, replica };
    } catch (error) {
      return { ...SITES[code], error: db.cleanError(error) };
    }
  }));
  res.render('infrastructure', { title: 'Infrastructure', nodes });
}));

const objectsSql = `SELECT object_name, object_type, status, subobject_name
  FROM user_objects WHERE object_type IN (${categories.map(type => "'" + type + "'").join(',')})
  UNION ALL SELECT db_link, 'DATABASE LINK', 'VALID', NULL FROM user_db_links`;
const previewSQL = name => name === 'LOG_EVENT' ? 'SELECT * FROM LOG_EVENT ORDER BY EVENT_ID'
  : name === 'ALL_LOG_EVENTS' ? 'SELECT * FROM ALL_LOG_EVENTS ORDER BY SITE_CODE, EVENT_ID'
    : 'SELECT * FROM "' + name + '" ORDER BY 1';
const meta = {
  columns: "SELECT column_id, column_name, data_type, data_length, nullable FROM user_tab_columns WHERE table_name = :name ORDER BY column_id",
  constraints: "SELECT constraint_name, constraint_type, status, validated, search_condition_vc FROM user_constraints WHERE table_name = :name ORDER BY constraint_name",
  indexes: "SELECT index_name, index_type, uniqueness, status, partitioned FROM user_indexes WHERE table_name = :name ORDER BY index_name",
  methods: "SELECT method_name, method_no, method_type, parameters, results, inherited, overriding FROM user_type_methods WHERE type_name = :name ORDER BY method_no",
  partitions: "SELECT partition_name, partition_position, high_value_clob AS high_value, num_rows FROM user_tab_partitions WHERE table_name = :name ORDER BY partition_position",
};
router.get('/database/explorer', wrap(async (req, res) => {
  const site = choice(req.query.site, keys, 'CENTRAL');
  const type = choice(req.query.type, categories, 'TABLE');
  const search = text(req.query.q, 80);
  const wanted = text(req.query.object, 128);
  const sub = text(req.query.sub, 128);
  const user = req.session.user.username;
  const base = '/database/explorer';
  const result = await atSite(site, user, async conn => {
    const treeBind = { type, search: search.toUpperCase() || null };
    const treeSql = `SELECT DISTINCT object_name, object_type, status, subobject_name FROM (${objectsSql})
      WHERE object_type = :type AND (:search IS NULL OR INSTR(object_name, :search) > 0)`;
    const [count] = await rows(conn, `SELECT COUNT(*) AS total FROM (${treeSql})`, treeBind);
    const treePager = pageInfo(req.query, count.total);
    const objects = await rows(conn, `${treeSql} ORDER BY object_name, subobject_name
      OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`, { ...treeBind, page_offset: treePager.offset, page_size: treePager.size });
    const object = wanted ? (await rows(conn, `SELECT * FROM (${objectsSql}) WHERE object_type = :type
      AND object_name = :name AND NVL(subobject_name, ' ') = :sub FETCH FIRST 1 ROW ONLY`,
      { type, name: wanted, sub: sub || ' ' }))[0] : objects[0];
    const tabs = { overview: 'Overview' };
    let sql, data = [], pager = null, definition = null;
    if (!object) return { objects, treePager, object, tabs, data, pager, selected: 'overview' };
    const name = object.object_name;
    if (tabular.includes(type)) tabs.columns = 'Columns';
    if (type === 'TABLE') Object.assign(tabs, { constraints: 'Constraints', indexes: 'Indexes', partitions: 'Partitions' });
    if (type === 'TYPE') tabs.methods = 'Methods';
    if (type !== 'DATABASE LINK' && type !== 'TABLE PARTITION') tabs.definition = 'Definition';
    if (req.session.user.role === 'ADMIN' && safePreviews.includes(name) && identifier.test(name) && tabular.includes(type)) tabs.preview = 'Data Preview';
    const selected = choice(req.query.tab, Object.keys(tabs), 'overview');
    if (meta[selected] && Object.hasOwn(tabs, selected)) {
      sql = meta[selected];
      data = await rows(conn, sql, { name });
    }
    if (selected === 'overview' && type === 'TABLE PARTITION') {
      sql = "SELECT partition_name, partition_position, high_value_clob AS high_value, num_rows FROM user_tab_partitions WHERE table_name = :name AND partition_name = :sub";
      data = await rows(conn, sql, { name, sub: object.subobject_name });
    }
    if (selected === 'preview') {
      const [total] = await rows(conn, `SELECT COUNT(*) AS total FROM "${name}"`);
      pager = pageInfo({ page: req.query.previewPage, size: req.query.previewSize }, total.total);
      sql = previewSQL(name) + ' OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY';
      data = await rows(conn, sql, { page_offset: pager.offset, page_size: pager.size });
    }
    if (selected === 'definition') {
      const ddlType = type === 'TYPE' ? 'TYPE_SPEC' : type === 'PACKAGE' ? 'PACKAGE_SPEC' : type.replaceAll(' ', '_');
      sql = 'SELECT DBMS_METADATA.GET_DDL(:object_type, :name) AS ddl FROM dual';
      [{ ddl: definition }] = await rows(conn, sql, { object_type: ddlType, name });
    }
    return { object, objects, treePager, tabs, selected, sql, data, pager, definition };
  });
  res.render('database-explorer', { title: 'Database Explorer', base, site, sites: keys, type, categories, search, ...result });
}));

const performanceTabs = { partitions: 'Partitions', indexes: 'Indexes', plans: 'Execution Plans', views: 'Materialized Views', health: 'Object Health' };
router.get('/database/performance', wrap(async (req, res) => {
  const tab = choice(req.query.tab, Object.keys(performanceTabs), 'partitions');
  const site = tab === 'views' ? 'CENTRAL' : choice(req.query.site, tab === 'health' ? keys : REGIONS, 'KHI');
  const user = req.session.user.username;
  const [latest] = await db.query("SELECT TO_CHAR(MAX(attack_day), 'YYYY-MM-DD') AS day_key FROM mv_daily_attacks", {}, user);
  const planDay = date(req.query.day) || latest?.day_key;
  const executed = await atSite(site, user, async conn => {
    if (tab === 'plans') {
      if (!planDay) return { data: [], sql: null, pager: null };
      const statement = 'TV' + crypto.randomBytes(8).toString('hex').toUpperCase();
      const query = `SELECT COUNT(*) FROM log_event WHERE event_time >= DATE '${planDay}' AND event_time < DATE '${planDay}' + 1`;
      const explain = `EXPLAIN PLAN SET STATEMENT_ID = '${statement}' FOR ${query}`;
      const display = "SELECT plan_table_output FROM TABLE(DBMS_XPLAN.DISPLAY('PLAN_TABLE', :statement, 'BASIC +PARTITION +PREDICATE'))";
      try {
        await conn.execute(explain);
        return { data: await rows(conn, display, { statement }), sql: explain + ';\n\n' + display + ';', pager: null };
      } finally { await conn.rollback(); }
    }
    const source = {
      partitions: "SELECT table_name, partition_name, partition_position, high_value_clob AS upper_bound, num_rows AS statistics_rows FROM user_tab_partitions WHERE table_name = 'LOG_EVENT'",
      indexes: "SELECT index_name, index_type, uniqueness, partitioned, status, last_analyzed FROM user_indexes WHERE table_name = 'LOG_EVENT'",
      views: "SELECT mview_name, last_refresh_date, last_refresh_type, staleness, compile_state, (SELECT COUNT(*) FROM mv_daily_attacks) AS summary_rows FROM user_mviews WHERE mview_name = 'MV_DAILY_ATTACKS'",
      health: "SELECT object_name, object_type, status, last_ddl_time FROM user_objects WHERE subobject_name IS NULL",
    }[tab];
    const search = tab === 'health' && req.query.invalid === 'yes' ? " AND status = 'INVALID'" : '';
    const sql = source + search;
    const order = { partitions: 'partition_position DESC', indexes: 'index_name', views: 'mview_name', health: 'status, object_type, object_name' }[tab];
    const [count] = await rows(conn, `SELECT COUNT(*) AS total FROM (${sql})`);
    const pager = pageInfo(req.query, count.total);
    const pageSql = `${sql} ORDER BY ${order} OFFSET :page_offset ROWS FETCH NEXT :page_size ROWS ONLY`;
    return { data: await rows(conn, pageSql, { page_offset: pager.offset, page_size: pager.size }), sql: pageSql, pager };
  });
  const trend = tab === 'views' ? await db.query(`SELECT attack_day, SUM(event_count) AS total FROM mv_daily_attacks
    GROUP BY attack_day ORDER BY attack_day DESC FETCH FIRST 14 ROWS ONLY`, {}, user) : [];
  res.render('database-performance', { title: 'Performance', tabs: performanceTabs, tab, site, sites: tab === 'health' ? keys : REGIONS,
    day: planDay, invalid: req.query.invalid === 'yes' ? 'yes' : '', trend: trend.reverse(), ...executed });
}));

module.exports = router;
