-- 03b_no_usage_log.sql
-- Grants-only mode: used instead of 03 when there is no usage log yet.
-- Creates the analysis settings and an EMPTY audit.usage_log, so the later scripts run. Privileges get
-- the status 'unknown' (not 'never_used'), so nothing is scored or revoked as unused.
-- Set usage_log to none in config/settings.csv before running the pipeline.
-- Run: psql -U postgres -d privilege_audit -f sql/03b_no_usage_log.sql

\set ON_ERROR_STOP on

BEGIN;

CREATE SCHEMA IF NOT EXISTS audit;
DROP TABLE IF EXISTS audit.usage_log CASCADE;
DROP TABLE IF EXISTS audit.analysis_config;

CREATE TABLE audit.analysis_config (
  id           boolean PRIMARY KEY DEFAULT true CHECK (id),
  as_of        date    NOT NULL,   -- analysis date
  window_days  integer NOT NULL,   -- how far back the log reaches
  stale_days   integer NOT NULL    -- a privilege unused longer than this is "stale"
);
INSERT INTO audit.analysis_config (as_of, window_days, stale_days)
VALUES (CURRENT_DATE, 180, 90);

CREATE TABLE audit.usage_log (
  log_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_time  timestamp NOT NULL,
  account     text      NOT NULL,
  client_ip   inet      NOT NULL,
  table_name  text      NOT NULL,
  action      text      NOT NULL CHECK (action IN ('SELECT','INSERT','UPDATE','DELETE'))
);

COMMIT;

SELECT as_of, window_days, stale_days, (SELECT count(*) FROM audit.usage_log) AS log_rows
FROM audit.analysis_config;
