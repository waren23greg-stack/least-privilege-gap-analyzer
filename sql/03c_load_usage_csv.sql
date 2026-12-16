-- 03c_load_usage_csv.sql
-- Loads a real usage log into audit.usage_log from exports/usage_log_pgaudit.csv, the file made by
-- scripts/pgaudit_to_csv.py. Use it instead of 03 (simulated log) or 03b (no log), and set
-- usage_log to loaded in config/settings.csv.
-- Replaces audit.usage_log and audit.analysis_config. as_of defaults to today; override with
-- -v as_of=YYYY-MM-DD (for example to analyse an older log as of its last day).
-- Paths are relative, so run it from the repo root.
-- Run: psql -U postgres -d privilege_audit -f sql/03c_load_usage_csv.sql

\set ON_ERROR_STOP on
\if :{?as_of}
\else
  SELECT CURRENT_DATE AS as_of
  \gset
\endif

BEGIN;

CREATE SCHEMA IF NOT EXISTS audit;
DROP TABLE IF EXISTS audit.usage_log CASCADE;
DROP TABLE IF EXISTS audit.analysis_config;

CREATE TABLE audit.analysis_config (
  id           boolean PRIMARY KEY DEFAULT true CHECK (id),
  as_of        date    NOT NULL,   -- analysis date
  window_days  integer NOT NULL,   -- how far back the log should reach
  stale_days   integer NOT NULL    -- a privilege unused longer than this is "stale"
);
INSERT INTO audit.analysis_config (as_of, window_days, stale_days)
VALUES (:'as_of'::date, 180, 90);

CREATE TABLE audit.usage_log (
  log_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_time  timestamp NOT NULL,
  account     text      NOT NULL,
  client_ip   inet      NOT NULL,
  table_name  text      NOT NULL,
  action      text      NOT NULL CHECK (action IN ('SELECT','INSERT','UPDATE','DELETE'))
);

\copy audit.usage_log (event_time, account, client_ip, table_name, action) FROM 'exports/usage_log_pgaudit.csv' CSV HEADER

COMMIT;

SELECT count(*)                          AS events,
       count(DISTINCT account)           AS accounts,
       min(event_time)::date             AS first_event,
       max(event_time)::date             AS last_event,
       max(event_time)::date - min(event_time)::date + 1 AS days_covered
FROM audit.usage_log;

-- A short log cannot show that a privilege has gone unused for 90 days
SELECT CASE WHEN (SELECT max(event_time)::date - min(event_time)::date + 1 FROM audit.usage_log) < c.stale_days
            THEN 'WARNING: the log covers fewer than ' || c.stale_days
                 || ' days, so "stale" and "never used" results are not reliable yet'
            ELSE 'The log covers at least ' || c.stale_days || ' days' END AS coverage
FROM audit.analysis_config c;
