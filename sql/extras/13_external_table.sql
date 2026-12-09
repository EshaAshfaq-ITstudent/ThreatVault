-- Regional external Security Events. Run through npm run external:setup.
-- Event time follows the source format YYYY-MM-DD HH24:MI:SS.
CREATE TABLE log_event_ext (
  site_code   VARCHAR2(3),
  event_time  VARCHAR2(19),
  asset_id    NUMBER,
  src_ip      VARCHAR2(15),
  src_country VARCHAR2(40),
  dst_port    NUMBER,
  event_type  VARCHAR2(20),
  action      VARCHAR2(10),
  username    VARCHAR2(40),
  detail      VARCHAR2(200)
)
ORGANIZATION EXTERNAL (
  TYPE ORACLE_LOADER
  DEFAULT DIRECTORY tv_dir
  ACCESS PARAMETERS (
    RECORDS DELIMITED BY 0x'0A'
    SKIP 1
    FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"'
    MISSING FIELD VALUES ARE NULL
  )
  LOCATION ('logs_&region..csv')
)
REJECT LIMIT UNLIMITED
