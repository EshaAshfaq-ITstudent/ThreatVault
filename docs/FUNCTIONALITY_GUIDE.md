# ThreatVault functionality and defense guide

ThreatVault runs four schemas in one Oracle PDB. The regional schemas hold horizontal fragments of security events. The central schema coordinates investigations and reporting through database links. Event countries describe the location recorded by the dataset, which includes synthetic records. The blocklist models database replication and does not reconfigure a firewall.

## Sign in and choose the demonstration role

Start from the repository root with `npm.cmd start` and open `http://localhost:3000`. Use the existing application usernames and passwords. The Administrator Overview shows live event counts, regional link health, database status, recent ingestion and backup jobs, and recent audit activity. The Analyst Overview shows personal investigation queues, active threats, recent events and investigation activity. The profile menu shows each user's name, avatar and role.

The administrator manages database operations and accounts. Analysts browse authorized reports and metadata and investigate shared incidents. An analyst can claim an unassigned case and work on an unassigned case or one assigned to them. Administrators can assign or reassign active cases. Both roles can read investigation history. Account permissions are enforced by the routes and incident ownership is checked under an Oracle row lock before a write.

## Interface and operations inventory

The inventory counts one feature per numbered family. Each family includes its controls and configured variants. The app has 39 route registrations, including redirects and one retired endpoint, plus nine report variants. Query-string variants share their route.

| # | Feature family and controls | What it demonstrates and how to show it |
| --- | --- | --- |
| 1 | Sign-in, show password, profile menu, account and sign-out | Sign in as both roles. Show the name, profile icon and role. The application binds a username lookup, checks bcrypt and regenerates its session. [Authentication](../web/routes/auth.js) |
| 2 | Administrator Overview, date dropdown, metric links, chart points and daily counts | Compare the all-time distributed event count to the selected report window. Follow the infrastructure, audit and job links. [Overview route](../web/routes/overview.js) |
| 3 | Analyst Overview, personal queues, recent events and activity | Follow the assigned, unresolved high-severity and resolved metrics. These counts use the signed-in analyst's ID and the incident object table. [Overview view](../web/views/dashboard.ejs) |
| 4 | Incident queue search, status, site, severity, category, queue and date filters, sort, paging and preview | Find a case by ticket and switch to risk sorting. Oracle evaluates the object's risk method and paginates the result. [Incidents](../web/routes/incidents.js) |
| 5 | Incident detail, evidence, timeline, risk and technical tabs | Review the evidence source and the case timeline. Compare base risk with the overloaded method that takes asset criticality. Open the technical drawer. [Incident types](../sql/03_object_types.sql) |
| 6 | Assignment, notes, resolution, block checkbox and controlled rollback | Use a designated demo case. Show that resolution writes the investigation action, changes status and optionally replicates a block in one transaction. A simulated error exercises `SAVEPOINT` and `ROLLBACK`. [Incident package](../sql/05_package.sql) |
| 7 | Event Logs IP or username search, region, type, recorded country, date range, record drawer, SQL and pagination | Select a region and date range, then inspect a record and the bound SQL. Live event rows have a type but no severity attribute. [Event query](../web/routes/security.js) |
| 8 | Threat Intelligence region, category and time filters, interactive map, rankings, country selection and clear action | Select a country and compare its category breakdown. Totals come from the Daily Threat Summary. [Intelligence view](../web/views/intelligence.ejs) |
| 9 | Blocklist search, add, linked incident, replica status, paging and administrator removal | Use an isolated example IP. Compare the central row to the three regional copies. [Replication procedures](../sql/05_package.sql) |
| 10 | Infrastructure nodes, selection, schema details, links and rule synchronization | Select each node. Explain horizontal fragmentation, the site constraint and central distributed counts. Compare copies with both directions of `MINUS`. [Infrastructure queries](../web/routes/database.js) |
| 11 | Database Explorer schema and object type selectors, search, object tree, metadata tabs, drawers and preview paging | Browse tables, views, indexes, partitions, packages, triggers, types, procedures, functions, materialized views and links. Inspect keys, constraints, indexes, methods and definitions. Administrator previews are restricted to an allowlist. [Explorer queries](../web/routes/database.js) |
| 12 | Generate Logs, raw CSV upload, validation preview, download, load queue, history, logs, paging and reconciliation | Stage a synthetic CSV and view its shape, matching rows, overlap protection and job result. Show how a stopped loader can be reconciled before retrying. Demonstrate SQL*Loader in an isolated table. [Recovery procedure](../README.md#recover-an-interrupted-ingestion) · [Ingestion service](../web/services/ingestion.js) · [Control file](../sql/loader/log_event.ctl) |
| 13 | External Table region selection, source, availability, count, definitions, SQL drawer and paging | Preview all three files. Show the server-side Oracle directory, LF record delimiter and header skip. Recheck existing tables using `npm.cmd run external:setup -- --verify`. [DDL](../sql/extras/13_external_table.sql) |
| 14 | Threat Detection rules, lookback, execution and threshold/active edits | Show rule definitions and the package's time-window grouping, severity selection and duplicate check. The QA fixtures demonstrated thresholds and synchronized replica values across the three regional links. The active flag is evaluated centrally. [Detection package](../sql/05_package.sql) |
| 15 | Performance partition, index, execution plan, materialized view and object health tabs | Choose a region and day and show `PARTITION RANGE SINGLE` in `DBMS_XPLAN`. Index metadata and statistics come from the Oracle dictionary. Show the refresh date after an administrator refresh. [Performance routes](../web/routes/database.js) · [Materialized view](../sql/07_mview.sql) |
| 16 | Backup & Recovery site selector, backup and restore actions, result drawers and history | Export one region and restore to a uniquely named verification table. Compare counts and both directions of `MINUS`. [Data Pump service](../web/services/backups.js) |
| 17 | Reports catalog, search, dimensions, charts, paging, SQL and CSV | Compare a displayed figure to SQL, then export the same report and filters. CSV preserves text quoting and dates and prefixes potential formulas, including compatibility-width operators. See the SQL report list below. [Reports route](../web/routes/reports.js) |
| 18 | Audit activity and evidence search, date filter, details and controlled trigger test | Show an incident audit record by ticket. The administrator test changes and deletes a transaction-only event fixture and shows both trigger operations before rollback. Compare the transactional rows with Oracle Unified Audit. [Triggers](../sql/06_triggers.sql) · [Policy](../sql/09_audit_policy.sql) |
| 19 | Unified Audit, users, grants, add account and reset analyst password | Show administrator-only tabs. Use the local reset form to set a new private analyst password. Browse dictionary grants without displaying hashes. [Audit route](../web/routes/audit.js) · [User operations](../web/routes/admin.js) |
| 20 | Shared navigation, expansion, dialog close/copy, focus and page size | Open a technical drawer, copy the SQL, close the dialog and change page size. The shell retains the current workspace and role. [Client interactions](../web/public/js/interface.js) · [Shared views](../web/views/partials/) |

## Reports and Oracle concepts

| Report | SQL to highlight in the defense |
| --- | --- |
| Cross-Site Threat Correlation | `INTERSECT` compares failed-login IPs across three database links. Cross-check using `GROUP BY src_ip HAVING COUNT(DISTINCT site_code)=3`. |
| Incident Sources Outside the Blocklist | `MINUS` removes blocked IPs from the set of incident sources. Cross-check with `NOT EXISTS`. |
| Regional Port Scan Observations | `UNION` deduplicates IP and recorded-country pairs. |
| Regional Incident Severity | `ROLLUP` emits severity rows, per-site subtotals and the grand total. |
| Source-Country Event Distribution | `CUBE` emits country, category and combined totals from the summary. |
| Event Activity Summary | `GROUPING SETS` returns separate site and day totals. |
| Incident Risk Analysis | Object method overloading compares base and asset-adjusted risk. Subtypes inherit and override methods. |
| Failed Login Incident Analysis | `IS OF` selects brute-force objects and `TREAT` reads the subtype's failed-attempt property. |
| Database Distribution Analysis | `UNION ALL` combines three regional fragment counts. |

Show `PKG_SOC` in Database Explorer for procedures and functions. The incident type specification also includes the static `NEW_TICKET_NO` method, used when the package creates a case. [Report SQL](../web/reports.js) · [Object types](../sql/03_object_types.sql) · [Package](../sql/05_package.sql)

## Route inventory

| Module | Registered destinations |
| --- | --- |
| Authentication and overview | GET/POST `/login`, POST `/logout`, GET `/`, `/settings`, `/concepts` |
| Investigations | GET `/incidents`, `/incidents/:id`, `/blocklist`; POST incident `assign`, `note`, `close`, `rollback`, `/blocklist`, `/blocklist/remove` |
| Events and intelligence | GET `/logs`, `/intelligence` |
| Database browsing | GET `/infrastructure`, `/database/explorer`, `/database/performance` |
| CSV workflows | GET `/database/ingestion`, `/database/ingestion/file/:id`; POST ingestion `validate`, `generate`, `load` |
| Backup and recovery | GET/POST `/database/backups`, POST `/database/backups/restore` |
| Reports and audit | GET `/reports` (including CSV), GET `/audit`, POST `/audit/evidence-test` |
| Administration | GET `/admin`; POST `/admin/detect`, `/admin/refresh`, `/admin/sync`, `/admin/rules/:id`, `/admin/users`, `/admin/users/reset-password`, `/admin/tamper` (retired, HTTP 410) |

The deployment scripts cover schema creation, links, types, packages, triggers, summary, reports, auditing, seeding and teardown. Operational tools cover validation, loading, external table setup and Data Pump. Partition, archive and transaction scripts are lab examples. Keep provisioning, teardown and partition archival outside a demonstration on an existing database. [SQL directory](../sql/) · [Tools](../tools/) · [Scripts](../scripts/)
