# ThreatVault academic report guide

Use the [README](../README.md) for installation. In the report, show architectural decisions, trace them to the implementation, and distinguish measured results from planned work.

## Suggested report outline

1. **Abstract and objectives.** Explain how ThreatVault consolidates events from three simulated offices while keeping ownership of their event records separate. State the objectives for loading, investigating, reporting, auditing, and recovering that data.
2. **Architecture and data model.** Draw the four schemas inside one `FREEPDB1` boundary. Draw the three central-to-regional links separately from the application connection and the shared filesystem directory. Add an entity or object diagram for the central and regional tables.
3. **Implementation.** Describe one event-to-incident path from CSV generation through SQL*Loader, rule processing, investigation, and reporting. Include a distinct backup-and-restore path.
4. **Verification.** State the setup, query or action, expected result, observed result, and whether the operation changed any data.
5. **Limitations and conclusions.** Discuss the single Oracle instance, synthetic data, coverage gaps, and where a production architecture would differ.

## Architecture to describe

| Layer | Implementation |
| --- | --- |
| Regional data | `TV_KHI`, `TV_LHR`, and `TV_ISB` each own their `LOG_EVENT` fragment, rule and blocklist copies, and evidence-change audit table. The per-site check constraint enforces the site's fragment. |
| Central coordination | `TV_CENTRAL` owns incident and response data, detection rules, the blocklist, app users, and central audit records. Three private database links and synonyms connect it to regional objects. `ALL_LOG_EVENTS` presents the regional fragments through `UNION ALL`. |
| Application | The [Express server](../web/server.js) renders EJS and uses the [central Oracle pool](../web/db.js). [Regional operations](../web/sites.js) use the configured regional owners when an operation needs their local metadata or tables. Application roles gate administrative routes. |
| Data movement | [SQL*Loader](../web/services/ingestion.js) loads validated regional event files. The optional external table reads a CSV in place. [Data Pump](../web/services/backups.js) uses `TV_DIR` for unique dumps and isolated restore tests. |
| Presentation | Overview and reports use database results. Threat Intelligence maps recorded country values. It includes synthetic demonstration events. The regional blocklist is a replicated database object. |

## Database concepts and source references

| Concept | Actual source | What to explain or demonstrate |
| --- | --- | --- |
| Schema provisioning and permissions | [00_users.sql](../sql/00_users.sql), [install.sql](../sql/install.sql) | Four schema owners, directory grants, and the audit reader role. The provisioning script drops existing project schemas and is for a fresh setup only. |
| Horizontal fragmentation and allocation | [01_site_schema.sql](../sql/01_site_schema.sql), [04_links_and_views.sql](../sql/04_links_and_views.sql) | Each regional table accepts its own site code. The central global view recombines the three fragments without removing records. |
| Interval partitioning and indexes | [01_site_schema.sql](../sql/01_site_schema.sql), [11_partition_demo.sql](../sql/extras/11_partition_demo.sql) | Date-range predicates and daily interval partitions, local IP/type indexes, and `PARTITION RANGE SINGLE` when Oracle prunes to one partition. |
| Central relational data model | [02_central_tables.sql](../sql/02_central_tables.sql), [10_seed_data.sql](../sql/10_seed_data.sql) | Site, asset, analyst, rules and app users. Explain the difference between Oracle schema credentials and application credentials. |
| Object-relational design | [03_object_types.sql](../sql/03_object_types.sql) | The `INCIDENT_T` supertype and four specialised subtypes. Show inheritance, subtype overrides, overloaded `risk_score` methods, and the static ticket-number method. |
| Packages, replication, and transactions | [05_package.sql](../sql/05_package.sql), [14_transaction_demo.sql](../sql/extras/14_transaction_demo.sql) | `PKG_SOC` handles detection, lifecycle changes, rule synchronization and blocklist replication. Contrast a successful transaction with the controlled savepoint rollback path. The web rollback test is the easiest demonstration. |
| Materialized views | [07_mview.sql](../sql/07_mview.sql), [after_load.sql](../sql/after_load.sql) | `MV_DAILY_ATTACKS` stores daily aggregates. Distinguish the source event count from the number of summary rows and explain refresh timing. |
| Set operations and analytical aggregation | [08_reports.sql](../sql/08_reports.sql), [web/reports.js](../web/reports.js), [report routes](../web/routes/reports.js) | `UNION`, `INTERSECT`, `MINUS`, `ROLLUP`, `CUBE`, and `GROUPING SETS`. Describe shared failed-login IPs as cross-site correlation. |
| CSV ingestion and external tables | [log_event.ctl](../sql/loader/log_event.ctl), [13_external_table.sql](../sql/extras/13_external_table.sql) | Validated loading changes the regional table. External tables read a server file using an LF record delimiter without importing rows. |
| Application and evidence audits | [06_triggers.sql](../sql/06_triggers.sql), [01_site_schema.sql](../sql/01_site_schema.sql), [09_audit_policy.sql](../sql/09_audit_policy.sql) | Transactional trigger records are rolled back along with the originating change. Unified Audit can keep its policy record independently. Use the controlled no-op evidence test. |
| Data Pump and recovery | [Data Pump service](../web/services/backups.js), [CLI](../tools/data-pump.js) | Capture a unique regional backup, restore into a separate verification table, then compare rows and metadata. |

The archival example [12_archive_old_logs.sql](../sql/extras/12_archive_old_logs.sql) **drops an event partition**. Cite it as a lab example if needed. Keep it outside the setup and demonstration workflow. The current restore wrapper verifies a separate table and does not repopulate a dropped partition.

## Workflows and suggested screenshots

| Figure | Capture | What the caption should explain |
| --- | --- | --- |
| 1 | Database Operations → Infrastructure | Four schemas, three links, and one PDB. Include the replica comparison status. |
| 2 | Data Ingestion → Upload & Validate, then Ingestion History | The first screenshot shows a validated synthetic sample. The second shows a completed or blocked job, its before-and-after counts, and its logs. |
| 3 | Performance → Execution Plans | Show the selected site/day and Oracle's partition range operation. Include the partition bounds or predicate if visible. |
| 4 | Overview and an incident's Risk Assessment and Evidence tabs | Explain where the dashboard metrics come from and how the object's risk methods are reflected in an investigation. |
| 5 | Threat Intelligence and Cross-Site Threat Correlation | Show the recorded-country map and the independent three-site IP count. Label the dataset synthetic. |
| 6 | Incident → Technical Details and Audit & Access → Evidence Auditing | Show the controlled rollback result and before/during/after trigger counts. In a separate figure, show the relevant Unified Audit result if it is visible. |
| 7 | Backup & Recovery → Restore Tests | Show the dump name, source and restored row counts, verification table, and job status. |
| 8 | Database Explorer → Methods or Definition | Show inherited or overridden methods and the static function from the type specification. |
| 9 | Data Ingestion → External Table | Capture Karachi, Lahore and Islamabad with their source filename, Oracle directory, record count and paginated preview. Expand Column definitions on one site and capture View SQL separately. |
| 10 | Administrator Overview and Analyst Overview | Compare database-operation priorities with personal investigation queues. Include the user role, and label the selected event window. |

Redact credentials, hashes, connection details, personal contact information, and unrelated usernames before sharing screenshots. Use only synthetic or approved project data in figures.

## Previously verified measurements

| Test | Observed result and scope |
| --- | --- |
| Oracle connection and counts | Oracle AI Database 26ai Free 23.26.3.0.0. The development database contained 3 sites, 60 assets, 4 rules, 198,000 events (66,000 per region), and 120 incidents. |
| Site isolation | All three regional owners were denied direct access to `TV_CENTRAL.INCIDENTS`. Central regional event queries remained available through the database links. |
| Object methods | Oracle dictionary metadata confirmed inherited and overriding methods and both risk overloads. The type specification confirmed the static ticket method. |
| Query and reporting | Oracle returned `PARTITION RANGE SINGLE` for the supplied day query. The `INTERSECT` result of 303 common failed-login source IPs matched an independent query grouped by IP and distinct site. |
| SQL*Loader safety | One newly generated synthetic event was loaded into a separate verification table. An overlap in a later CSV row blocked loading, and the manifest rejected the same dataset twice. |
| Backup and restore | A Karachi export of 66,000 records completed. A fresh verification table restored 66,000 records. Two-way row comparison found zero differences. The successful target had nine enabled constraints and three valid indexes. |
| Application and audit | 47 page checks, five incident detail tabs, 34 local SVG requests, CSV export, role/origin checks, and both the incident rollback and controlled evidence rollback passed. The retired destructive audit route returned HTTP 410. |
| Browser | Event icons, local flags, the incident queue, and the country map were inspected in Edge. |

## Regional external table verification

On the Oracle host, keep the existing database and `.env` credentials. Follow the README's [regional setup and safe copy commands](../README.md#regional-external-table-previews). `TV_DIR` must contain `logs_KHI.csv`, `logs_LHR.csv`, and `logs_ISB.csv` with a single header, UTF-8 without a BOM, and LF line endings. The regional schema owners need `CREATE TABLE` and the directory grants `READ` and `WRITE`. The Oracle service account needs filesystem read access and permission to write loader diagnostics.

```powershell
npm.cmd run external:setup
npm.cmd run external:setup -- --verify
```

The [SQL definition](../sql/extras/13_external_table.sql) uses `ORACLE_LOADER`, comma-delimited fields with optional double quotes, and `SKIP 1`. `EVENT_TIME` is a 19-character string in `YYYY-MM-DD HH24:MI:SS` format. For SQL screenshots, connect as each existing regional schema owner and run these queries.

```sql
SELECT location, directory_name FROM user_external_locations WHERE table_name = 'LOG_EVENT_EXT';
SELECT DBMS_METADATA.GET_DDL('TABLE', 'LOG_EVENT_EXT') FROM dual;
SELECT COUNT(*) FROM log_event_ext;
SELECT site_code, event_time, src_ip, event_type FROM log_event_ext
ORDER BY event_time DESC FETCH FIRST 5 ROWS ONLY;
SELECT object_name, object_type FROM user_objects WHERE status = 'INVALID';
```

| Site | Table on December 9, 2026 | Readable CSV records | Oracle count | Sample and web preview |
| --- | --- | ---: | ---: | --- |
| Karachi | Existing table verified | 33,000 | 33,000 | Sample query and HTTP preview pages 1–2 passed |
| Lahore | Created and verified | 33,000 | 33,000 | Sample query and HTTP preview pages 1–2 passed |
| Islamabad | Created and verified | 33,000 | 33,000 | Sample query and HTTP preview pages 1–2 passed |

The CSV comparison matched all ten columns and preserved duplicate multiplicities at each site. The repeated setup verified all three tables in place. There were zero invalid objects across the four schemas before and after. Live counts remained 198,000 events and 120 incidents. HTTP checks used signed test sessions with existing database account roles. Both administrator and analyst previews passed. Anonymous preview requests redirected to sign-in, and analyst ingestion POSTs were denied.

## Final QA and defense sequence

Start the app with `npm.cmd start`. Sign in as an administrator to show database and audit health, then sign out and sign in as an analyst to show personal investigation queues. Use the local **Users & Permissions** reset form if a private analyst password needs to be set. Show the isolated resolution and rollback evidence from the final QA run rather than changing a genuine case during the defense.

- Use the administrator account to show a regional execution plan, the recorded materialized-view refresh and the isolated restore result.
- Use an analyst account to show the incident timeline, both risk methods, Event Logs and a regional external table preview.
- Show a report SQL drawer and compare the exported rows with a separate Oracle query.

Actual password authentication, browser checks at both target viewports, fixture writes, CSV parity and a fresh Data Pump comparison are documented with their limitations. [Final QA report](FINAL_TEST_REPORT.md) · [Functionality guide](FUNCTIONALITY_GUIDE.md)

For the final follow-up, show the isolated detection evidence with two qualifying sites and an empty replay. Explain that threshold fields reached all three regional verification tables while the central active flag controlled evaluation. In **Audit & Access → Evidence Auditing**, the controlled test shows UPDATE and DELETE for a temporary event and zero trigger rows after rollback. Ingestion History can show the number of staged rows present after a stopped loader. Use a prepared fixture when demonstrating recovery. [Recovery procedure](../README.md#recover-an-interrupted-ingestion)

The final matrix records 43 passes. Before academic or public sharing, review the two tracked local credential files and machine-specific setup paths identified in the final report. [Final QA report](FINAL_TEST_REPORT.md#follow-up-integrity-and-limitations)

These results describe the tested deployment and snapshot. Recheck local counts before making screenshots or reporting a new experiment. The fresh-machine sharing workflow, exact target desktop sizes, and normal incident assignment/note/resolution writes remain outside this verification pass. Use the README's troubleshooting and limitations sections when documenting what you could reproduce.
