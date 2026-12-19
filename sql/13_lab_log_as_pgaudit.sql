-- 13_lab_log_as_pgaudit.sql
-- Round-trip fixture. Writes the simulated lab log (audit.usage_log) as a PostgreSQL csvlog file
-- with pgAudit entries, exports/lab_pgaudit.csv, in the same layout a real server produces. It also
-- keeps a copy of the simulated events in audit.usage_log_simulated, so 14_roundtrip_check.sql can
-- compare them with what comes back through scripts/pgaudit_to_csv.py and 03c_load_usage_csv.sql.
-- The audited table names use the target_schema setting. Run it right after 03.
-- Run: psql -U postgres -d privilege_audit -f sql/13_lab_log_as_pgaudit.sql

\set ON_ERROR_STOP on

DROP TABLE IF EXISTS audit.usage_log_simulated;
CREATE TABLE audit.usage_log_simulated AS
SELECT event_time, account, client_ip, table_name, action
FROM audit.usage_log;

CREATE OR REPLACE VIEW audit.lab_pgaudit_csvlog AS
SELECT to_char(u.event_time, 'YYYY-MM-DD HH24:MI:SS') || '.000 UTC'      AS log_time,
       u.account                                                         AS user_name,
       current_database()                                                AS database_name,
       (1000 + u.log_id)::text                                           AS process_id,
       host(u.client_ip) || ':50000'                                     AS connection_from,
       '6a1b2c3d.' || to_hex(u.log_id::int)                              AS session_id,
       '1'                                                               AS session_line_num,
       u.action                                                          AS command_tag,
       to_char(u.event_time, 'YYYY-MM-DD HH24:MI:SS') || ' UTC'          AS session_start_time,
       '3/' || u.log_id                                                  AS virtual_transaction_id,
       '0'                                                               AS transaction_id,
       'LOG'                                                             AS error_severity,
       '00000'                                                           AS sql_state_code,
       'AUDIT: SESSION,' || u.log_id || ',1,'
         || CASE WHEN u.action = 'SELECT' THEN 'READ' ELSE 'WRITE' END
         || ',' || u.action || ',TABLE,' || s.value || '.' || u.table_name || ','
         || CASE u.action
              WHEN 'SELECT' THEN 'SELECT * FROM '  || s.value || '.' || u.table_name
              WHEN 'INSERT' THEN 'INSERT INTO '    || s.value || '.' || u.table_name || ' DEFAULT VALUES'
              WHEN 'UPDATE' THEN 'UPDATE '         || s.value || '.' || u.table_name || ' SET id = id'
              ELSE               'DELETE FROM '    || s.value || '.' || u.table_name
            END
         || ',<not logged>'                                              AS message,
       NULL::text AS detail, NULL::text AS hint, NULL::text AS internal_query,
       NULL::text AS internal_query_pos, NULL::text AS context, NULL::text AS query,
       NULL::text AS query_pos, NULL::text AS location,
       'psql'                                                            AS application_name,
       'client backend'                                                  AS backend_type,
       NULL::text                                                        AS leader_pid,
       '0'                                                               AS query_id
FROM audit.usage_log u
CROSS JOIN (SELECT value FROM audit.setting WHERE key = 'target_schema') s
ORDER BY u.log_id;

\copy (SELECT * FROM audit.lab_pgaudit_csvlog) TO 'exports/lab_pgaudit.csv' CSV

SELECT count(*) AS simulated_events FROM audit.usage_log_simulated;
