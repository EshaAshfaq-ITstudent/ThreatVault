# ThreatVault

ThreatVault is a Windows-hosted security operations and Oracle database administration lab. It loads synthetic security events for three regional sites, detects incidents with Oracle PL/SQL, and provides a web interface for investigation, reporting, auditing, and database operations. It demonstrates horizontal partitioning of responsibility across schemas, distributed queries and replication, and verifiable backup and restore.

All four schemas live in **one Oracle pluggable database**, `FREEPDB1`. The three regional schemas own their event tables and replicas. The central schema owns incidents, users, rules, and the blocklist, and queries regional data through Oracle database links.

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

The result should be `FREEPDB1`. `FREE` is the root service. Use the PDB service for ThreatVault. [Oracle connection guide](https://docs.oracle.com/en/database/oracle/oracle-database/26/xeinw/connecting-oracle-database-xe.html)

## 2. Clone, install dependencies, and configure the app

Copy the HTTPS clone URL from the team's GitHub repository or replace `GITHUB_OWNER` below. If the repository is private, accept the invitation first and sign in through Git Credential Manager when prompted.

```powershell
git clone https://github.com/GITHUB_OWNER/threatvault.git
Set-Location threatvault
npm.cmd ci
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

Copy the example only when `.env` is absent. The included `.env.example` has no passwords. Use these values in your private `.env`:

| Variable | Value |
| --- | --- |
| `DB_USER` | `tv_central` |
| `DB_PASSWORD` | Your central schema password. For a fresh install, choose it now and use the same value at the “four new ThreatVault schemas” prompt later. |
| `DB_CONNECT` | `localhost:1521/FREEPDB1` |
| `SITE_PASSWORD` | The shared regional schema password. In a fresh install it matches `DB_PASSWORD`. |
| `SITE_PASSWORD_KHI`, `SITE_PASSWORD_LHR`, `SITE_PASSWORD_ISB` | Optional overrides if your existing regional schema passwords differ. |
| `PORT` | `3000`, unless that port is occupied. |
| `SESSION_SECRET` | A unique random value for this local installation. Run the command below and paste its output. |

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

The Oracle `SYSTEM` password is for provisioning only. Keep it out of `.env`, the repository, screenshots, and shell command arguments. For a fresh install, use long Oracle-compatible passwords that start with a letter and contain letters and digits. This format works with the installer's SQL*Plus substitutions. Keep the app passwords separate from the Oracle passwords.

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

The loader validates and stages the CSV, checks for duplicates and overlaps with existing events, then calls SQL*Loader with [the control file](sql/loader/log_event.ctl). Job logs and rejected records are local under `data/operations/`. A failed or partial load stops the batch. Check the before-and-after counts and rejected records before preparing a corrected file. An interrupted run can leave a lock and requires reconciliation before retrying. Analysts can view event logs; administrators can use **Database Operations → Data Ingestion** to generate, upload, validate, load, and inspect jobs.

### Refresh the summary and detect incidents

After reviewing a successful load, an administrator can select **Database Operations → Performance → Materialized Views → Refresh Daily Threat Summary** and **Data Ingestion → Threat Detection → Run Threat Detection**. The combined SQL*Plus alternative uses a 30-day lookback ending after the current Oracle day:

```powershell
Push-Location sql
sqlplus -L tv_central@localhost:1521/FREEPDB1 @after_load.sql
Pop-Location
npm.cmd run check
```

Detection can create incident records. The event charts use the materialized snapshot, so they may lag the regional tables until a refresh.

### Optional Karachi external table preview

Use this only when `TV_KHI.LOG_EVENT_EXT` is absent. [The external table setup script](sql/extras/13_external_table.sql) drops and recreates the **external table definition** if it already exists. It reads a CSV and does not load it into `LOG_EVENT`. If the object already exists, query it in place or use **Data Ingestion → External Table → Karachi**.

1. Connect to SQL*Plus as `tv_khi` and check `SELECT table_name FROM user_external_tables WHERE table_name = 'LOG_EVENT_EXT';`. Exit SQL*Plus.
2. Verify that `C:\threatvault_dump\logs_KHI.csv` is unused and that the configured `TV_DIR` points to that folder. Copy the generated Karachi CSV there.
3. Run the script as `tv_khi`.

```powershell
Copy-Item data\logs_KHI.csv 'C:\threatvault_dump\logs_KHI.csv'
Push-Location sql
sqlplus -L tv_khi@localhost:1521/FREEPDB1 @extras/13_external_table.sql
Pop-Location
```

At the prompt, `SELECT COUNT(*) FROM log_event_ext;` should match the readable CSV records. Enter `EXIT` when done. The file needs one header row, comma-separated fields, optional double quotes, and **LF** line endings. Oracle is configured with `RECORDS DELIMITED BY 0x'0A'`. Use the generator's file or an editor with an explicit LF setting. Leave the optional `INSERT` printed by the script alone when the same data has been loaded with SQL*Loader.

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

### Navigation guide

| Workspace | Where to look |
| --- | --- |
| **Overview** | Monitored events within the selected time window, current incident counts and severity, reachable regional links, recent incidents. |
| **Security Operations** | **Incidents** for filtering, assignment, notes, evidence, risk, resolution, and the controlled rollback test. **Event Logs** for paged events, country flags, and detail drawers. **Threat Intelligence** for the recorded-country map and rankings. **Blocklist** for entries and regional verification. |
| **Database Operations** | **Infrastructure** for the topology and replication status. **Database Explorer** for metadata, definitions, and authorized previews. **Data Ingestion** for CSV and detection workflows. **Performance** for partitions, predefined execution plans, summary refresh, and object health. Administrators also have **Backup & Recovery**. |
| **Reports** | Set-operation and grouped summaries, object-method reports, filters, SQL drawers, and CSV export. Shared failed-login IPs indicate correlation across sites. |
| **Audit & Access** | **Activity** and **Evidence Auditing**. Administrators can also view **Oracle Unified Audit** and **Users & Permissions**, and run the controlled evidence audit test. |
| **Settings** | Local account name and role. |

Administrators can also run detection, update and synchronize rules, refresh summaries, manage application users, remove blocklist entries, and operate ingestion and backups. The database blocklist records and replicates entries; it does not configure a real firewall. Government or organizational attribution cannot be inferred from the synthetic dataset.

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
| `ORA-29913`, `KUP-04040`, or zero external records | Check `TV_DIR`, the server-side filename `logs_KHI.csv`, Oracle service account folder permissions, and LF endings. Review the external table log locally. The supplied external table setup is for Karachi. |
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

In the running app, confirm login, paginated Event Logs, Database Explorer columns, and **Performance → Execution Plans** using a day with events. In Reports, compare the cross-site correlation count with a separate SQL grouping by source IP. For a write-safe investigation demonstration, open an active incident and use **Technical Details → Run controlled rollback test**. The administrator's evidence audit test performs a no-op update and rolls it back; Oracle Unified Audit can retain an independent policy event.

Previously verified on Windows and Oracle AI Database 26ai Free:

- 198,000 events, 66,000 per site, and 120 incidents in the development database.
- 47 application page checks, five investigation tabs, 34 SVG asset requests, CSV export, permissions checks, and both rollback workflows.
- A predefined query returned `PARTITION RANGE SINGLE`. Independent SQL confirmed 303 shared failed-login source IPs in the tested dataset.
- SQL*Loader loaded one fresh synthetic event into an isolated verification table; duplicate and overlap checks stopped repeat data before loading.
- A Karachi Data Pump test restored 66,000 rows into a separate table. A two-way row comparison found no missing or extra rows, with nine enabled constraints and three valid indexes.
- Edge rendered event icons, country flags, and the country map.

The counts are historical measurements. A clean-machine installation of this sharing revision remains to be rehearsed. Normal incident assignment, notes, and resolution writes were not replayed on existing records during the last regression check. Lahore and Islamabad have no preconfigured external preview. Exact 1366×768 and 1920×1080 browser layouts remain unverified. Session and job tracking are designed for this single-instance local lab.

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

See [Academic Report Guide](docs/REPORT_GUIDE.md) for concept mappings, verified results, and suggested screenshots. Commit source files and the configuration **templates** only. Keep `.env`, `sql/config.sql`, `scripts/config.bat`, legacy `SETUP.bat`, datasets, operation history, and Oracle dumps local. If a secret was previously tracked or shared, discuss rotation with the repository owner before publishing.
