const SUSPICIOUS = `('LOGIN_FAIL','PORT_SCAN','FW_BLOCK','MALWARE_ALERT','PHISH_CLICK')`;

module.exports = [
  {
    key: 'intersect',
    title: 'Cross-Site Threat Correlation',
    explain: 'Source IPs recorded in failed-login events at Karachi, Lahore and Islamabad. Shared observations indicate a correlation across sites.',
    sql: `SELECT src_ip FROM khi_logs WHERE event_type = 'LOGIN_FAIL'
INTERSECT
SELECT src_ip FROM lhr_logs WHERE event_type = 'LOGIN_FAIL'
INTERSECT
SELECT src_ip FROM isb_logs WHERE event_type = 'LOGIN_FAIL'`,
  },
  {
    key: 'minus',
    title: 'Incident Sources Outside the Blocklist',
    explain: 'Incident source IPs missing from the database blocklist.',
    sql: `SELECT i.src_ip FROM incidents i
MINUS
SELECT ip FROM blocklist`,
  },
  {
    key: 'union',
    title: 'Regional Port Scan Observations',
    explain: 'Distinct pairs of source IP and recorded country for port scan events across the three sites.',
    sql: `SELECT src_ip, src_country FROM khi_logs WHERE event_type = 'PORT_SCAN'
UNION
SELECT src_ip, src_country FROM lhr_logs WHERE event_type = 'PORT_SCAN'
UNION
SELECT src_ip, src_country FROM isb_logs WHERE event_type = 'PORT_SCAN'`,
  },
  {
    key: 'rollup',
    title: 'Regional Incident Severity',
    explain: 'Incident counts by site and severity, with subtotals and an overall total.',
    sql: `SELECT DECODE(GROUPING(i.site_code), 1, 'ALL', i.site_code) AS site,
       DECODE(GROUPING(i.severity), 1, 'ALL', i.severity)   AS severity,
       COUNT(*) AS incidents
FROM   incidents i
GROUP  BY ROLLUP (i.site_code, i.severity)
ORDER  BY 1, 2`,
  },
  {
    key: 'cube',
    title: 'Source-Country Event Distribution',
    explain: 'Top 30 totals by recorded source country, flagged event category and their combinations. Includes synthetic demonstration records.',
    sql: `SELECT DECODE(GROUPING(src_country), 1, 'ALL', src_country) AS country,
       DECODE(GROUPING(event_type), 1, 'ALL', event_type)   AS event_type,
       SUM(event_count) AS events
FROM   mv_daily_attacks
WHERE  event_type IN ${SUSPICIOUS}
GROUP  BY CUBE (src_country, event_type)
ORDER  BY 3 DESC
FETCH FIRST 30 ROWS ONLY`,
  },
  {
    key: 'grouping_sets',
    title: 'Event Activity Summary',
    explain: 'Monitored event totals grouped by site and by day.',
    sql: `SELECT site_code, attack_day, SUM(event_count) AS events
FROM   mv_daily_attacks
GROUP  BY GROUPING SETS ((site_code), (attack_day))
ORDER  BY site_code NULLS LAST, attack_day`,
  },
  {
    key: 'methods',
    title: 'Incident Risk Analysis',
    explain: 'Compare base risk and risk adjusted by asset criticality.',
    sql: `SELECT i.ticket_no,
       i.type_name()               AS type,
       i.severity,
       i.risk_score()              AS base_risk,
       a.criticality,
       i.risk_score(a.criticality) AS asset_risk,
       i.sla_hours()               AS sla_hours,
       i.is_overdue()              AS overdue
FROM   incidents i JOIN asset a ON a.asset_id = i.asset_id
ORDER  BY asset_risk DESC
FETCH FIRST 25 ROWS ONLY`,
  },
  {
    key: 'treat',
    title: 'Failed Login Incident Analysis',
    explain: 'Failed attempt counts for brute-force login incidents.',
    sql: `SELECT i.ticket_no, i.src_ip, i.site_code,
       TREAT(VALUE(i) AS bruteforce_t).failed_attempts AS failed_attempts
FROM   incidents i
WHERE  VALUE(i) IS OF (bruteforce_t)
ORDER  BY failed_attempts DESC`,
  },
  {
    key: 'fragments',
    title: 'Database Distribution Analysis',
    explain: 'Event records stored in each regional schema.',
    sql: `SELECT 'KHI' AS site, COUNT(*) AS rows_in_fragment FROM khi_logs
UNION ALL
SELECT 'LHR', COUNT(*) FROM lhr_logs
UNION ALL
SELECT 'ISB', COUNT(*) FROM isb_logs`,
  },
];
