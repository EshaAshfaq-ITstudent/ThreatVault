-- Loads a validated Security Events CSV into the selected regional table.
-- Use the Data Ingestion workspace or scripts\load_logs.bat.
OPTIONS (SKIP=1, ROWS=5000, ERRORS=100)
LOAD DATA
CHARACTERSET AL32UTF8
APPEND
INTO TABLE log_event
FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
TRAILING NULLCOLS
(
  site_code,
  event_time  DATE "YYYY-MM-DD HH24:MI:SS",
  asset_id,
  src_ip,
  src_country,
  dst_port,
  event_type,
  action,
  username,
  detail
)
