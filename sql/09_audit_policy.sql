-- ============================================================
-- 09 Database level auditing (Lab 14), run as SYSTEM
-- Oracle AI Database 26ai uses Unified Auditing.
-- Records appear in UNIFIED_AUDIT_TRAIL.
-- ============================================================

CREATE AUDIT POLICY tv_evidence_policy
  ACTIONS DELETE ON tv_khi.log_event,
          UPDATE ON tv_khi.log_event,
          DELETE ON tv_lhr.log_event,
          UPDATE ON tv_lhr.log_event,
          DELETE ON tv_isb.log_event,
          UPDATE ON tv_isb.log_event,
          DELETE ON tv_central.incidents,
          DELETE ON tv_central.blocklist,
          UPDATE ON tv_central.detection_rule;

AUDIT POLICY tv_evidence_policy;

PROMPT Audit policy tv_evidence_policy enabled.
