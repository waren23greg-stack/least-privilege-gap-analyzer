-- 12_grant_structure.sql
-- Findings that need only the grants, no usage log. They work in both modes.
--   1. Role breadth: how much each role can reach, and how much of that is write access
--   2. Privileges granted straight to a person, outside any role
--   3. Accounts with write access to sensitive tables (sensitivity 4 or 5)
-- Reads audit.granted_privileges and audit.table_sensitivity for one snapshot.
-- Run: psql -U postgres -d privilege_audit -v snapshot=before -f sql/12_grant_structure.sql

\set ON_ERROR_STOP on
\if :{?snapshot}
\else
  \set snapshot before
\endif

\echo
\echo == 1. Role breadth (:snapshot) ==
SELECT substr(g.granted_via, 6)                                   AS role_name,
       count(DISTINCT g.account)                                  AS members,
       count(DISTINCT g.table_name)                               AS tables,
       count(DISTINCT (g.table_name, g.privilege))                AS privileges,
       count(DISTINCT (g.table_name, g.privilege))
         FILTER (WHERE g.privilege <> 'SELECT')                   AS write_privileges,
       max(s.sensitivity)                                         AS max_sensitivity
FROM audit.granted_privileges g
LEFT JOIN audit.table_sensitivity s ON s.table_name = g.table_name
WHERE g.snapshot = :'snapshot' AND g.granted_via LIKE 'role:%'
GROUP BY substr(g.granted_via, 6)
ORDER BY write_privileges DESC, privileges DESC, role_name;

\echo == 2. Privileges granted straight to a person, outside any role ==
SELECT g.account, g.table_name, g.privilege, s.sensitivity
FROM audit.granted_privileges g
LEFT JOIN audit.table_sensitivity s ON s.table_name = g.table_name
WHERE g.snapshot = :'snapshot'
  AND g.granted_via = 'direct'
  AND NOT EXISTS (SELECT 1
                  FROM audit.granted_privileges r
                  WHERE r.snapshot = g.snapshot AND r.account = g.account
                    AND r.table_name = g.table_name AND r.privilege = g.privilege
                    AND r.granted_via <> 'direct')
ORDER BY s.sensitivity DESC NULLS LAST, g.account, g.table_name, g.privilege;

\echo == 3. Accounts with write access to sensitive tables ==
SELECT g.account,
       count(DISTINCT (g.table_name, g.privilege))                AS sensitive_write_privileges,
       string_agg(DISTINCT g.table_name, ', ' ORDER BY g.table_name) AS tables
FROM audit.granted_privileges g
JOIN audit.table_sensitivity s ON s.table_name = g.table_name
WHERE g.snapshot = :'snapshot' AND g.privilege <> 'SELECT' AND s.sensitivity >= 4
GROUP BY g.account
ORDER BY sensitive_write_privileges DESC, g.account
LIMIT 10;
