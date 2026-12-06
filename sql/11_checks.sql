-- 11_checks.sql
-- Regression checks. The lab is deterministic, so every planted gap and every headline result has
-- a known value. Each check compares the expected value with what the pipeline produced; the
-- script prints all results and then fails (non-zero exit) if any check is FAIL.
-- Run after the whole pipeline, including the rollback and the 'restored' snapshot (scripts/run_all.sh).
-- Run: psql -U postgres -d privilege_audit -v ON_ERROR_STOP=1 -f sql/11_checks.sql

\set ON_ERROR_STOP on

CREATE TEMP TABLE _checks (
  id        serial,
  name      text,
  expected  text,
  actual    text
);

INSERT INTO _checks (name, expected, actual) VALUES
  -- planted gaps are detected
  ('flags before the plan',
   'CREATEROLE:grace_m,DORMANT:quinn_s,LEAVER_ACTIVE:peter_x,ROLE_MISMATCH:tom_l,SHARED_ACCOUNT:shared_reports,SUPERUSER:brian_o',
   (SELECT string_agg(flag || ':' || account, ',' ORDER BY flag COLLATE "C", account COLLATE "C")
    FROM audit.account_flags WHERE snapshot = 'before')),
  ('stale privileges before the plan',
   'esther_w:payments:SELECT,felix_a:customers:UPDATE,hassan_i:payments:UPDATE,peter_x:payments:SELECT,tom_l:payments:SELECT,tom_l:salaries:SELECT',
   (SELECT string_agg(account || ':' || table_name || ':' || privilege, ','
                      ORDER BY account COLLATE "C", table_name COLLATE "C", privilege COLLATE "C")
    FROM audit.privilege_usage WHERE snapshot = 'before' AND status = 'stale')),
  ('CRITICAL accounts before',
   'brian_o,peter_x',
   (SELECT string_agg(account, ',' ORDER BY account COLLATE "C")
    FROM audit.account_risk WHERE snapshot = 'before' AND risk_tier = 'CRITICAL')),

  -- headline results
  ('privileges granted before', '207',
   (SELECT count(*)::text FROM audit.privilege_usage WHERE snapshot = 'before')),
  ('privileges in active use before', '68',
   (SELECT count(*)::text FROM audit.privilege_usage WHERE snapshot = 'before' AND status = 'active')),
  ('risk points before', '311540',
   (SELECT sum(risk_points)::text FROM audit.privilege_risk WHERE snapshot = 'before')),
  ('remediation plan: automatic actions', '32',
   (SELECT count(*)::text FROM audit.revoke_plan WHERE snapshot = 'before' AND decision = 'AUTO')),
  ('remediation plan: actions for review', '22',
   (SELECT count(*)::text FROM audit.revoke_plan WHERE snapshot = 'before' AND decision = 'REVIEW')),

  -- after the plan is applied
  ('flags after the plan',
   'CREATEROLE:grace_m,DORMANT:quinn_s,SHARED_ACCOUNT:shared_reports,SUPERUSER:brian_o',
   (SELECT string_agg(flag || ':' || account, ',' ORDER BY flag COLLATE "C", account COLLATE "C")
    FROM audit.account_flags WHERE snapshot = 'after')),
  ('privileges granted after', '92',
   (SELECT count(*)::text FROM audit.privilege_usage WHERE snapshot = 'after')),
  ('privileges in active use after (none lost)', '68',
   (SELECT count(*)::text FROM audit.privilege_usage WHERE snapshot = 'after' AND status = 'active')),
  ('risk points after', '35250',
   (SELECT sum(risk_points)::text FROM audit.privilege_risk WHERE snapshot = 'after')),
  ('CRITICAL accounts after', 'brian_o',
   (SELECT string_agg(account, ',' ORDER BY account COLLATE "C")
    FROM audit.account_risk WHERE snapshot = 'after' AND risk_tier = 'CRITICAL')),
  ('recent events by current staff denied by the after grants', '0',
   (SELECT count(*)::text
    FROM audit.usage_log u
    LEFT JOIN audit.hr_roster e ON e.username = u.account
    CROSS JOIN audit.analysis_config c
    WHERE COALESCE(e.status, '') <> 'terminated'
      AND u.event_time::date > c.as_of - c.stale_days
      AND NOT EXISTS (SELECT 1 FROM audit.granted_privileges g
                      WHERE g.snapshot = 'after' AND g.account = u.account
                        AND g.table_name = u.table_name AND g.privilege = u.action))),

  -- rollback is exact
  ('rollback: grant differences vs before', '0',
   (SELECT count(*)::text FROM (
      (SELECT account, table_name, privilege, granted_via
       FROM audit.granted_privileges WHERE snapshot = 'before'
       EXCEPT
       SELECT account, table_name, privilege, granted_via
       FROM audit.granted_privileges WHERE snapshot = 'restored')
      UNION ALL
      (SELECT account, table_name, privilege, granted_via
       FROM audit.granted_privileges WHERE snapshot = 'restored'
       EXCEPT
       SELECT account, table_name, privilege, granted_via
       FROM audit.granted_privileges WHERE snapshot = 'before')) d)),
  ('rollback: account differences vs before', '0',
   (SELECT count(*)::text FROM (
      (SELECT account, can_login, is_superuser, can_createrole, member_of
       FROM audit.accounts WHERE snapshot = 'before'
       EXCEPT
       SELECT account, can_login, is_superuser, can_createrole, member_of
       FROM audit.accounts WHERE snapshot = 'restored')
      UNION ALL
      (SELECT account, can_login, is_superuser, can_createrole, member_of
       FROM audit.accounts WHERE snapshot = 'restored'
       EXCEPT
       SELECT account, can_login, is_superuser, can_createrole, member_of
       FROM audit.accounts WHERE snapshot = 'before')) d)),

  -- forensics and log integrity
  ('events after termination', '6',
   (SELECT count(*)::text FROM audit.forensic_events WHERE context = 'after termination')),
  ('log rows sealed', '2615',
   (SELECT count(*)::text FROM audit.log_seal)),
  ('log rows that do not match the seal', '0',
   (SELECT count(*)::text FROM audit.log_verification WHERE status <> 'OK')),

  -- the HR roster file matches the lab's own employees table
  ('HR roster rows', '19',
   (SELECT count(*)::text FROM audit.hr_roster)),
  ('HR roster differences vs the lab employees table', '0',
   (SELECT count(*)::text FROM (
      (SELECT username, department, status, termination_date FROM audit.hr_roster
       EXCEPT
       SELECT username, department, status, termination_date FROM company.employees)
      UNION ALL
      (SELECT username, department, status, termination_date FROM company.employees
       EXCEPT
       SELECT username, department, status, termination_date FROM audit.hr_roster)) d));

\echo
\echo == Regression checks ==
SELECT id, name, expected, actual,
       CASE WHEN actual IS NOT DISTINCT FROM expected THEN 'PASS' ELSE 'FAIL' END AS result
FROM _checks
ORDER BY id;

DO $$
DECLARE failed integer;
BEGIN
  SELECT count(*) INTO failed FROM _checks WHERE actual IS DISTINCT FROM expected;
  IF failed > 0 THEN
    RAISE EXCEPTION '% regression check(s) failed', failed;
  END IF;
END $$;

\echo All checks passed
