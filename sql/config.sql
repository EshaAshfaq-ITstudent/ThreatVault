-- ============================================================
-- ThreatVault settings. Change these values if your setup is different.
-- ============================================================
-- conn   : how SQL*Plus reaches your pluggable database (21c XE default)
-- pwd    : password for all four ThreatVault users (tv_central, tv_khi, tv_lhr, tv_isb)
-- syspwd : password of the SYSTEM user you chose when installing Oracle XE
-- dpdir  : folder on the database machine used for Data Pump and external tables
--          (create this folder yourself before running install.sql)
DEFINE conn   = localhost:1521/XEPDB1
DEFINE pwd    = tvpass123
DEFINE syspwd = oracle
DEFINE dpdir  = C:\threatvault_dump
