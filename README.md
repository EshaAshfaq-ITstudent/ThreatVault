# ThreatVault

ThreatVault is a Windows-hosted security operations and Oracle database administration lab. It loads synthetic security events for three regional sites, detects incidents with Oracle PL/SQL, and provides a web interface for investigation, reporting, auditing, and database operations. It demonstrates horizontal partitioning of responsibility across schemas, distributed queries and replication, and verifiable backup and restore.

All four schemas live in **one Oracle pluggable database**, `FREEPDB1`. The three regional schemas own their event tables and replicas. The central schema owns incidents, users, rules, and the blocklist, and queries regional data through Oracle database links.

## Application Screenshots

### Signup

![ThreatVault Signup](screenshots/signup.png)

The sign-in view for the local ThreatVault application.

### Analyst Dashboard

![ThreatVault Analyst Dashboard](screenshots/analyst.png)

The analyst workspace for investigation queues, recent threats, and assigned work.

### Reports

![ThreatVault Reports](screenshots/report.png)

The reporting workspace for analytical views, SQL inspection, and exports.

### World / Distributed Database

![ThreatVault World and Distributed Database](screenshots/world.png)

The world view used to present recorded-country intelligence and distributed event data.

### Infrastructure

![ThreatVault Infrastructure](screenshots/infra.png)

The infrastructure view showing the Oracle schemas, links, and regional distribution.

```mermaid
flowchart LR
    CSV["Synthetic CSV files"] --> LOAD["SQL*Loader"]
    subgraph PDB["Oracle AI Database 26ai Free · FREEPDB1"]
      KHI["TV_KHI · Karachi"]
      LHR["TV_LHR · Lahore"]
      ISB["TV_ISB · Islamabad"]
      CENTRAL["TV_CENTRAL · Incidents, rules, audit and summaries"]
      CENTRAL <-->|KHI_LINK| KHI
      CENTRAL <-->|LHR_LINK| LHR
      CENTRAL <-->|ISB_LINK| ISB
    end
    LOAD --> KHI
    LOAD --> LHR
    LOAD --> ISB
    CENTRAL <--> APP["Express and EJS · localhost:3000"]
    PDB --> DUMP["TV_DIR · CSV previews and Data Pump"]
```

## Technology Stack

| Area | Verified technologies |
| --- | --- |
| Database | Oracle AI Database 26ai Free, single PDB `FREEPDB1` |
| Database programming | SQL, PL/SQL, object types, packages, triggers, materialized views, database links |
| Application runtime | Node.js 24 LTS, JavaScript, Express, EJS |
| Oracle integration | `oracledb` Thin mode, SQL*Plus, SQL*Loader, Data Pump / `DBMS_DATAPUMP` |
| Authentication and sessions | `bcryptjs`, `express-session`, `dotenv` |
| Data and interface libraries | `csv-parse`, D3 Geo, TopoJSON, World Atlas, Lucide, Flag Icons, Fontsource |

## 1. Install the prerequisites

- **Windows x64** with an Oracle-supported edition and local administrator rights for Oracle installation. Oracle lists at least **2 GB RAM**, **8.5 GB disk space** for the software, and **2 GB additional temporary space**. Allow extra room for datasets and dumps. [Oracle Windows requirements](https://docs.oracle.com/en/database/oracle/oracle-database/26/xeinw/requirements.html)
- **Oracle AI Database 26ai Free for Windows x64**, including its Oracle Home tools. Download the Windows ZIP, extract it, and run `setup.exe` as a local administrator. Use the recommended installation location and keep your installation password privately. If another XE or Free instance is already installed, review Oracle's coexistence restrictions before installing. [Oracle download](https://www.oracle.com/database/free/get-started/) · [Windows installation guide](https://docs.oracle.com/en/database/oracle/oracle-database/26/xeinw/installing-oracle-database-xe.html)
- **Node.js 24 LTS** and bundled **npm**. The tested versions are Node.js 24.19.0 and npm 11.17.0. Use the Windows x64 MSI. [Node.js downloads](https://nodejs.org/en/download)
- **Git for Windows** and a GitHub account with access to the team repository. [Git for Windows](https://git-scm.com/download/win)

The application uses JavaScript, Express, EJS, `express-session`, `bcryptjs`, `dotenv`, and the `oracledb` driver in Thin mode. CSV validation uses `csv-parse`. Local interface assets use Lucide, Flag Icons, and Fontsource. Map rendering uses D3 Geo, TopoJSON, and World Atlas. Oracle supplies SQL, PL/SQL, SQL*Plus, SQL*Loader, and Data Pump. Node's Thin driver connects without an Oracle client library, but SQL*Loader still needs its executable.

Open a **new PowerShell window** after installing the tools:

```powershell
git --version
node --version
npm.cmd --version

Get-Command sqlplus, sqlldr, expdp, impdp, lsnrctl
sqlplus -V
sqlldr -help
expdp HELP=YES
impdp HELP=YES
```

If an Oracle command is missing, add the installed Oracle Home's `bin` directory to your Windows **Path**, reopen PowerShell, and run the checks again. If several Oracle Homes are installed, `Get-Command ... -All` shows which executable will run. The help commands do not launch a load, export, or import.

### Check the Oracle service

```powershell
Get-Service -Name 'OracleServiceFREE', '*TNSListener*' -ErrorAction SilentlyContinue
lsnrctl status
Test-NetConnection localhost -Port 1521
sqlplus -L system@localhost:1521/FREEPDB1
```

If needed, use **Services** (`services.msc`) to start the Oracle database and its matching listener. Look for `FREEPDB1` in the listener's services and for `TcpTestSucceeded : True` in the port check. SQL*Plus prompts for the password. At the `SQL>` prompt, verify the connection and exit:

```sql
SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS pdb FROM dual;
EXIT
```

On the reference installation the result is `FREEPDB1`. Use your own PDB service in the commands throughout this guide. `FREE` is the root service on the reference installation. [Oracle connection guide](https://docs.oracle.com/en/database/oracle/oracle-database/26/xeinw/connecting-oracle-database-xe.html)

## 2. Clone, install dependencies, and configure the app

Clone the repository from its public GitHub URL. If you are working from a fork, substitute your fork URL.

```powershell
git clone https://github.com/EshaAshfaq-ITstudent/ThreatVault.git
Set-Location ThreatVault
npm.cmd ci
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Copy the example only when `.env` is absent. Replace its connection placeholder with your Oracle host, listener port, and PDB service name. Check the Oracle release using `npm.cmd run check` after configuration. ThreatVault was verified on Oracle AI Database 26ai Free. If your installation differs, run the read-only connection check and verify the Oracle features you plan to demonstrate against that release.

| Variable | Value |
| --- | --- |
| `DB_USER` | `tv_central` |
| `DB_PASSWORD` | Your central schema password. For a fresh install, choose it now and use the same value at the “four new ThreatVault schemas” prompt later. |
| `DB_CONNECT` | Your `host:port/PDB_SERVICE`, for example `localhost:1521/FREEPDB1` on the reference installation. |
| `SITE_PASSWORD` | The shared regional schema password. In a fresh install it matches `DB_PASSWORD`. |
| `SITE_PASSWORD_KHI`, `SITE_PASSWORD_LHR`, `SITE_PASSWORD_ISB` | Optional overrides if your existing regional schema passwords differ. |
| `PORT` | `3000`, unless that port is occupied. |
| `SESSION_SECRET` | A unique random value for this local installation. Run the command below and paste its output. |
| `COOKIE_SECURE` | Optional. Use `true` when the deployment serves HTTPS and Express recognizes the request as secure. Leave unset for the local HTTP lab. |

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

The Oracle `SYSTEM` password is for provisioning only. Keep it out of `.env`, the repository, screenshots, and shell command arguments. For a fresh install, use long Oracle-compatible passwords that start with a letter and contain letters and digits. This format works with the installer's SQL*Plus substitutions. Keep the app passwords separate from the Oracle passwords.

Set the installed Oracle Home's `bin` on your Windows `Path` for the SQL*Plus, SQL*Loader and Data Pump tools. Choose a server-side directory for CSVs and dump files. For an existing database, read its current `TV_DIR` mapping before copying any files. For a fresh installation, copy [the SQL*Plus template](sql/config.sql.example) to `sql/config.sql`, replace the connection and directory placeholders, and enter credentials at the hidden SQL*Plus prompts. The web app uses `.env`.

If you use the legacy batch helpers, copy [the batch template](scripts/config.bat.example) to `scripts/config.bat` only if that local file is absent. Fill in your PDB service and the credentials required by the helper. The current workflows described here work without a local `SETUP.bat`.

## 3. Choose one database setup path

> **Schema drop warning:** `sql/install.sql` calls `sql/00_users.sql`, which drops `TV_CENTRAL`, `TV_KHI`, `TV_LHR`, and `TV_ISB` with `CASCADE` and replaces the project's audit policy and directory definition. Use it only on an empty ThreatVault installation. The legacy installers `SETUP.bat` and `scripts/install_db.bat` also invoke that SQL.

### A. Fresh installation only

**1. Check that the target PDB is empty.** In PowerShell, run `sqlplus -L system@localhost:1521/FREEPDB1`. At `SQL>`, run:

```sql
SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS pdb FROM dual;
SELECT username FROM dba_users
WHERE username IN ('TV_CENTRAL', 'TV_KHI', 'TV_LHR', 'TV_ISB')
ORDER BY username;
EXIT
```

Proceed only if the PDB is `FREEPDB1` and the username query returns **no rows**. If it returns any names, use Path B.

**2. Create the database file directory.** On the Windows machine running Oracle:

```powershell
New-Item -ItemType Directory -Path 'C:\threatvault_dump' -Force
Get-CimInstance Win32_Service -Filter "Name='OracleServiceFREE'" |
    Select-Object Name, StartName, State
```

If Windows denies creation, use an elevated PowerShell. In the folder's **Properties → Security**, grant the account shown in `StartName` permission to read and write files in this folder. The web application's Windows account also needs to list and read the directory for backup history and logs. Keep access limited to those accounts and the teammates administering this machine. `sql/00_users.sql` creates Oracle's separate `TV_DIR` directory object and grants its four schemas `READ` and `WRITE`. The SQL object does not create the Windows folder.

**3. Choose the app passwords and generate bcrypt hashes.** From the repository root after `npm.cmd ci`, run the following in PowerShell. Enter two different local passwords when prompted, and save the resulting hashes temporarily for the next step. The three seeded analysts share the analyst password on this installation. Use passwords of at least 12 characters and at most 72 UTF-8 bytes.

```powershell
foreach ($role in 'admin', 'analyst') {
    $secret = Read-Host "Choose the ThreatVault $role password" -AsSecureString
    try {
        $env:THREATVAULT_SEED_INPUT = [System.Net.NetworkCredential]::new('', $secret).Password
        if ($env:THREATVAULT_SEED_INPUT.Length -lt 12 -or
            [Text.Encoding]::UTF8.GetByteCount($env:THREATVAULT_SEED_INPUT) -gt 72) {
            throw 'Use at least 12 characters and no more than 72 UTF-8 bytes.'
        }
        Write-Host "${role} hash:"
        node -e "console.log(require('bcryptjs').hashSync(process.env.THREATVAULT_SEED_INPUT, 10))"
    } finally {
        Remove-Item Env:\THREATVAULT_SEED_INPUT -ErrorAction SilentlyContinue
        $secret.Dispose()
    }
}
```

**4. Run the installer.** Copy the SQL*Plus template to its ignored local filename. If you used a different dump directory, edit `dpdir` in that local file first.

```powershell
Copy-Item sql\config.sql.example sql\config.sql
Push-Location sql
sqlplus -L system@localhost:1521/FREEPDB1 @install.sql
Pop-Location
```

Enter the initial `SYSTEM` password at the SQL*Plus login prompt. Then enter it again at the template's private reconnect prompt, the password shared by the four project schemas, and the two **bcrypt hashes** when requested. The script provisions the regional fragments, central tables and object types, database links, reporting view, package, triggers, materialized view, seed users and rules, and Unified Audit policy. Review the output for `ORA-`, `PLS-`, or `SP2-` errors. After a successful install, enter `EXIT` at `SQL>`.

**5. Verify the fresh schemas before loading data.**

```powershell
npm.cmd run check
```

Expect 3 sites, 60 assets, 4 rules, and zero events and incidents before ingestion. Treat any line containing `ERROR` as a failed check even if the command exits successfully.

### B. Existing ThreatVault schemas

Keep your existing database, data, passwords, and database links. Skip schema provisioning, including the legacy installers and `sql/uninstall.sql`. Configure `.env` with the existing Oracle credentials and run `npm.cmd run check`. Existing users sign in with their current application passwords. No seed script is needed. Check your current Oracle directory mapping as `tv_central` if you plan to use backup or external table features:

```sql
SELECT directory_name, directory_path
FROM all_directories WHERE directory_name = 'TV_DIR';
```

## 4. Generate and ingest synthetic events

For a **fresh installation**, run these commands from the repository root:

```powershell
npm.cmd run generate
Get-ChildItem data\logs_*.csv
npm.cmd run load
npm.cmd run check
```

The generator writes `data/logs_KHI.csv`, `data/logs_LHR.csv`, and `data/logs_ISB.csv`. Its defaults target 14 days and 33,000 records per site. It writes to those fixed filenames, so keep any local files you need before generating a new set. `scripts\load_logs.bat` runs the same SQL*Loader workflow as `npm.cmd run load`. Run just one of those commands for a given dataset. To load only one regional file, use `node tools/load-logs.js KHI` (or `LHR` or `ISB`).

The loader validates and stages the CSV, checks for overlaps with existing events, then calls SQL*Loader with [the control file](sql/loader/log_event.ctl). Job logs and rejected records are local under `data/operations/`. A failed or partial load stops the batch. Analysts can view event logs and external previews. Administrators can generate, upload, validate, load, and inspect jobs under **Database Operations → Data Ingestion**.

### Recover an interrupted ingestion

Stop the app and confirm that every SQL*Loader process for the affected site has finished, including any process left after the app exited. From the repository root, substitute the affected manifest directory name for `<job-id>`.

```powershell
npm.cmd run ingestion:reconcile -- <job-id> --confirm-loaders-stopped
```

The check compares complete staged rows with Oracle and records the match count in Ingestion History. A job with zero matches and no recorded successful load becomes **Validated**. Restart the app or normal loader and retry through the usual entry point, which checks for overlap again. A job with matches or a recorded successful load becomes **Reconciled: review required**. Review the original CSV, loader log, rejects and matching database rows before staging a separate, verified remainder. The match count identifies staged rows present in Oracle, which may include repeated telemetry or rows loaded by another operation.

If reconciliation fails, the site lock stays in place. Correct the reported problem and try again with the loaders stopped. If the reconciliation command itself was interrupted, verify that it and all loaders are stopped before removing only that site's `.lock.recovery` marker under `data/operations/ingestion`. Keep the site's ordinary `.lock` for the reconciliation command to release.

### Refresh the summary and detect incidents

After reviewing a successful load, an administrator can select **Database Operations → Performance → Materialized Views → Refresh Daily Threat Summary** and **Data Ingestion → Threat Detection → Run Threat Detection**. The combined SQL*Plus alternative uses a 30-day lookback ending after the current Oracle day:

```powershell
Push-Location sql
sqlplus -L tv_central@localhost:1521/FREEPDB1 @after_load.sql
Pop-Location
npm.cmd run check
```

Detection can create incident records. The event charts use the materialized snapshot, so they may lag the regional tables until a refresh.

### Regional external table previews

On an existing database, use the repository's current `.env` connection and regional credentials. From the repository root on the Oracle host, confirm the `TV_DIR` mapping with the query in the existing database setup section. The required files are `logs_KHI.csv`, `logs_LHR.csv`, and `logs_ISB.csv`. Each uses the Security Events CSV header, UTF-8 without a BOM, LF record delimiters, comma-separated fields, optional double quotes, and timestamps in `YYYY-MM-DD HH24:MI:SS` format.

Each regional owner needs `CREATE TABLE` and Oracle `READ` and `WRITE` on `TV_DIR`. The Oracle service account needs filesystem read access to the CSVs and write access for loader diagnostics. The setup command's Windows account also needs filesystem read access. If an Oracle grant is missing, ask the DBA to run the corresponding statement as the directory owner in `FREEPDB1`.

```sql
GRANT READ, WRITE ON DIRECTORY TV_DIR TO TV_KHI;
GRANT READ, WRITE ON DIRECTORY TV_DIR TO TV_LHR;
GRANT READ, WRITE ON DIRECTORY TV_DIR TO TV_ISB;
```

If the intended CSVs are in `data\`, the following copies only missing files and checks every destination against its source. Set the path to the one returned by Oracle. If hashes differ, inspect both files and confirm which dataset should be queried before proceeding.

```powershell
$tvDir = 'C:\threatvault_dump'
foreach ($tvSite in 'KHI', 'LHR', 'ISB') {
    $tvName = "logs_$tvSite.csv"
    $tvSource = (Resolve-Path -LiteralPath (Join-Path data $tvName) -ErrorAction Stop).Path
    $tvTarget = Join-Path $tvDir $tvName
    if (-not (Test-Path -LiteralPath $tvTarget)) { [IO.File]::Copy($tvSource, $tvTarget, $false) }
    if ((Get-FileHash -LiteralPath $tvSource).Hash -ne (Get-FileHash -LiteralPath $tvTarget).Hash) {
        throw "Review differing CSV files for $tvSite"
    }
}
npm.cmd run external:setup
npm.cmd run external:setup -- --verify
```

The setup preflights all selected CSVs before creating missing external tables. It verifies existing tables in place and reports mismatches. For a subset, run `npm.cmd run external:setup -- LHR ISB`. The [regional SQL definition](sql/extras/13_external_table.sql) uses `ORACLE_LOADER`, `RECORDS DELIMITED BY 0x'0A'`, and `SKIP 1`. It exposes the timestamp as `VARCHAR2(19)`, matching the CSV and the existing Karachi table. Use `TO_DATE(event_time, 'FXYYYY-MM-DD HH24:MI:SS')` in queries that require an Oracle date. External table setup and preview leave live `LOG_EVENT` rows alone.

For manual verification, connect with `sqlplus -L tv_khi@localhost:1521/FREEPDB1`, then repeat with `tv_lhr` and `tv_isb`. Enter each existing password at the prompt.

```sql
SELECT table_name, type_name, default_directory_name
FROM user_external_tables WHERE table_name = 'LOG_EVENT_EXT';
SELECT location, directory_name FROM user_external_locations WHERE table_name = 'LOG_EVENT_EXT';
SELECT directory_path FROM all_directories WHERE directory_name = 'TV_DIR';
SELECT grantee, privilege FROM all_tab_privs WHERE table_name = 'TV_DIR' AND type = 'DIRECTORY';
SELECT DBMS_METADATA.GET_DDL('TABLE', 'LOG_EVENT_EXT') FROM dual;
SELECT COUNT(*) FROM log_event_ext;
SELECT site_code, event_time, src_ip, event_type FROM log_event_ext
ORDER BY event_time DESC FETCH FIRST 5 ROWS ONLY;
SELECT object_name, object_type FROM user_objects WHERE status = 'INVALID';
```

As `tv_central`, repeat the invalid-object query and run the live counts before and after setup.

```sql
SELECT COUNT(*) FROM all_log_events;
SELECT COUNT(*) FROM incidents;
```

On December 9, 2026, each site returned 33,000 Oracle records and matched its CSV across all ten columns. Karachi's existing table was retained. Lahore and Islamabad were created, and a second setup run verified all three in place. The four schemas had zero invalid objects. Live counts were 198,000 events and 120 incidents before and after. The web preview passed HTTP checks for pages 1 and 2 at every site using administrator and analyst sessions. For screenshots, use **Data Ingestion → External Table**, select each region, and capture its count, source and preview. Capture the **View SQL** drawer separately.

## 5. Start and sign in

```powershell
npm.cmd start
```

Open **http://localhost:3000**. Use `Ctrl+C` in the terminal to stop the app. For local development, `npm.cmd run dev` restarts Node on source changes.

| Seeded application username | Role | Fresh-install password |
| --- | --- | --- |
| `admin` | Administrator | The admin password you chose when creating the hash |
| `esha`, `maham`, `mujtaba` | Analyst | The analyst password you chose when creating the hash |

Application logins are distinct from Oracle database logins. Use the fresh passwords above only for a fresh installation. Existing databases retain their current user accounts. Keep this lab behind your local firewall.

- **Administrator:** Start at Administrator Overview for link health, database status, ingestion, backups and audit activity. Use **Audit & Access → Users & Permissions → Reset an analyst password** to enter and confirm a private analyst password locally.
- **Analyst:** Start at Analyst Overview for your active cases, unassigned queue, resolved cases and recent threats. You can claim an unassigned incident and work on unassigned incidents or cases assigned to you. Use **Database Operations → Data Ingestion → External Table** for read-only CSV previews.

Sign out from the profile menu. Forms use a session-bound CSRF token and sessions use HttpOnly, SameSite=Lax cookies. Keep `.env`, `sql/config.sql` and `scripts/config.bat` private. Share the example templates and fill in credentials locally.

### Navigation guide

| Workspace | Where to look |
| --- | --- |
| **Overview** | Role-specific dashboard. Administrator metrics cover live data and database operations. Analyst metrics cover queues, investigation activity and threats. Windowed event counts link to the corresponding date range. |
| **Security Operations** | **Incidents** for filtering, assignment, notes, evidence, risk, resolution, and the controlled rollback test. **Event Logs** for paged events, country flags, and detail drawers. **Threat Intelligence** for the recorded-country map and rankings. **Blocklist** for entries and regional verification. |
| **Database Operations** | **Infrastructure** for the topology and replication status. **Database Explorer** for metadata, definitions, and authorized previews. **Data Ingestion** for CSV and detection workflows. **Performance** for partitions, predefined execution plans, summary refresh, and object health. Administrators also have **Backup & Recovery**. |
| **Reports** | Set-operation and grouped summaries, object-method reports, filters, SQL drawers, and CSV export. Shared failed-login IPs indicate correlation across sites. |
| **Audit & Access** | **Activity** and **Evidence Auditing**. Administrators can also view **Oracle Unified Audit** and **Users & Permissions**, and run the controlled evidence audit test. |
| **Settings** | Local account name and role. |

Administrators can also run detection, update and synchronize rules, refresh summaries, manage application users, remove blocklist entries, and operate ingestion and backups. The database blocklist records and replicates entries; it does not configure a real firewall. Government or organizational attribution cannot be inferred from the synthetic dataset.

Final QA passed 43 of 44 documented cases. The follow-up verified positive detection and three-site rule synchronization on disposable Oracle objects, regional audit rollback, interrupted ingestion recovery, both roles’ Edge interactions, and all nine filtered CSV exports. The application has no account-disable workflow. Live counts stayed at 198,000 events and 120 incidents. [Final QA report](docs/FINAL_TEST_REPORT.md) · [Functionality and defense guide](docs/FUNCTIONALITY_GUIDE.md)

## 6. Safe backup and restore tests

In **Database Operations → Backup & Recovery**, select a site and choose **Create backup**. When the job completes, use **Run restore test** on that backup. The equivalent commands from the repository root are:

```powershell
node tools/data-pump.js backup KHI
# Substitute the completed filename printed above, without a directory path.
node tools/data-pump.js restore "PASTE_COMPLETED_DUMP_FILENAME_HERE"
```

Use `scripts\export_logs.bat` to back up all three regions, stopping if a backup fails. From an interactive terminal, `scripts\import_logs.bat` prompts for one recognized backup filename. The app and CLI call Oracle's `DBMS_DATAPUMP` package. Backups have unique filenames in `TV_DIR`. A restore test writes to a uniquely named `TV_RESTORE_...` verification table and reports the source and restored counts. Keep these artifacts out of Git.

## 7. Troubleshooting

| Symptom | What to check |
| --- | --- |
| `ORA-01017` | Test the same Oracle account with `sqlplus -L tv_central@localhost:1521/FREEPDB1` or the affected regional username. Check the corresponding `.env` password and PDB. The app login password is separate. |
| `ORA-00942` | Check the service, connected schema, and object name. The central incident table is `INCIDENTS`. Direct reads from a regional user to `TV_CENTRAL.INCIDENTS` are intentionally denied; the central schema uses configured links to reach regional data. Check regional synonyms and links if central event queries fail. |
| `ORA-12541`, `ORA-12514`, or an app connection refusal | Check the matching Oracle database service and listener, TCP port 1521, registration of `FREEPDB1`, and `DB_CONNECT`. `Test-NetConnection` checks the port only; SQL*Plus confirms that the service accepts a login. |
| `sqlldr` unrecognized, or Oracle tools from the wrong Home | Verify `Get-Command sqlldr -All` and reopen PowerShell after updating Path. The Node loader command also calls SQL*Loader. |
| `ORA-29913`, `KUP-04040`, or zero external records | Check `TV_DIR`, the selected region's server-side CSV, Oracle service account folder permissions, and LF endings. Review the external table log locally. |
| Backup history is inaccessible | Verify both Oracle directory grants and Windows file access for Oracle and the application account. The app lists dump files on the local filesystem. |
| No chart updates or incidents after a successful load | Refresh the Daily Threat Summary and run detection over a window covering the event dates. Check for job errors and rejected CSV rows first. |
| Port 3000 is in use or `npm.ps1` is blocked | Choose another `PORT` in `.env` if required and open the matching URL. Use `npm.cmd` in PowerShell. |

## 8. Testing and limitations

Read-only local checks:

```powershell
npm.cmd ls --depth=0
node --check web/server.js
npm.cmd run check
```

In the running app, confirm login, paginated Event Logs, Database Explorer columns, and **Performance → Execution Plans** using a day with events. In Reports, compare the cross-site correlation count with a separate SQL grouping by source IP. For an investigation demonstration, use a designated fixture under **Technical Details → Run controlled rollback test**. The administrator evidence audit action creates a temporary event, updates and deletes it inside one Oracle transaction, then rolls back the fixture and its trigger records. Oracle Unified Audit can retain independent policy evidence.

Previously verified on Windows and Oracle AI Database 26ai Free:

- 198,000 events, 66,000 per site, and 120 incidents in the development database.
- 47 application page checks, five investigation tabs, 34 SVG asset requests, CSV export, permissions checks, and both rollback workflows.
- A predefined query returned `PARTITION RANGE SINGLE`. Independent SQL confirmed 303 shared failed-login source IPs in the tested dataset.
- SQL*Loader loaded one fresh synthetic event into an isolated verification table; duplicate and overlap checks stopped repeat data before loading.
- A Karachi Data Pump test restored 66,000 rows into a separate table. A two-way row comparison found no missing or extra rows, with nine enabled constraints and three valid indexes.
- Edge rendered event icons, country flags, and the country map.

The counts are historical measurements. A clean-machine installation of this sharing revision remains to be rehearsed. Normal incident assignment, notes, and resolution writes were not replayed on existing records during the last regression check. Exact 1366×768 and 1920×1080 browser layouts remain unverified. Session and job tracking are designed for this single-instance local lab.

## 9. Project structure

```text
threatvault/
  docs/           Academic report guide
  scripts/        Windows wrappers for SQL*Loader and Data Pump
  sql/            Installation, schema, audit, and report scripts
    extras/       Partition, archive, external-table, and transaction examples
    loader/       SQL*Loader control file
  tools/          Connection check, CSV generator, ingestion, and Data Pump CLI
  web/            Express server, application routes, Oracle services, and EJS
    public/       CSS, JavaScript, logo, and illustrations
  data/           Local generated CSVs and operation history, ignored by Git
  .env.example    Safe application configuration template
  package.json    Dependencies and npm commands
  package-lock.json
```

Commit source files and the configuration templates only. The private copies of `sql/config.sql`, `scripts/config.bat` and `SETUP.bat` are ignored. Keep local datasets, operation history, private screenshots, Oracle network configuration, wallets and dumps out of Git. Older commits may still contain credentials. Rotate affected credentials and review the history that will be published before pushing an existing branch. [Academic Report Guide](docs/REPORT_GUIDE.md)

