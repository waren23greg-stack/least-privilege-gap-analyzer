-- 14_roundtrip_check.sql
-- Fails (non-zero exit) unless the events that came back through the pgAudit path are exactly the
-- events that went in: same rows, same number of times. Run after 13 and 03c.
-- Run: psql -U postgres -d privilege_audit -v ON_ERROR_STOP=1 -f sql/14_roundtrip_check.sql

\set ON_ERROR_STOP on

DO $$
DECLARE
  differing integer;
BEGIN
  SELECT count(*) INTO differing FROM (
    (SELECT event_time, account, client_ip, table_name, action FROM audit.usage_log_simulated
     EXCEPT ALL
     SELECT event_time, account, client_ip, table_name, action FROM audit.usage_log)
    UNION ALL
    (SELECT event_time, account, client_ip, table_name, action FROM audit.usage_log
     EXCEPT ALL
     SELECT event_time, account, client_ip, table_name, action FROM audit.usage_log_simulated)
  ) d;
  IF differing <> 0 THEN
    RAISE EXCEPTION 'round trip failed: % events differ between the simulated and the loaded log', differing;
  END IF;
END $$;

SELECT (SELECT count(*) FROM audit.usage_log_simulated) AS events_in,
       (SELECT count(*) FROM audit.usage_log)           AS events_back,
       'identical'                                      AS result;
