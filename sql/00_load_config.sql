-- 00_load_config.sql
-- Loads the analysis settings from config/*.csv into the audit schema. Run it first.
--   config/settings.csv          : key, value (target_schema: the schema to analyse)
--   config/table_sensitivity.csv : table_name, sensitivity (1 to 5), sensitive_columns
--   config/department_roles.csv  : department, role_name
--   config/hr_roster.csv         : username, department, status, termination_date
-- Paths are relative, so run it from the repo root (scripts/run_all.sh does).
-- Run: psql -U postgres -d privilege_audit -f sql/00_load_config.sql

\set ON_ERROR_STOP on

CREATE SCHEMA IF NOT EXISTS audit;

CREATE TABLE IF NOT EXISTS audit.setting (
  key    text PRIMARY KEY,
  value  text NOT NULL
);

CREATE TABLE IF NOT EXISTS audit.table_sensitivity (
  table_name         text    PRIMARY KEY,
  sensitivity        integer NOT NULL CHECK (sensitivity BETWEEN 1 AND 5),
  sensitive_columns  text
);

CREATE TABLE IF NOT EXISTS audit.department_role (
  department  text NOT NULL,
  role_name   text NOT NULL,
  PRIMARY KEY (department, role_name)
);

CREATE TABLE IF NOT EXISTS audit.hr_roster (
  username          text PRIMARY KEY,
  department        text NOT NULL,
  status            text NOT NULL CHECK (status IN ('active', 'terminated')),
  termination_date  date
);

BEGIN;
DELETE FROM audit.setting;
DELETE FROM audit.table_sensitivity;
DELETE FROM audit.department_role;
DELETE FROM audit.hr_roster;
\copy audit.setting FROM 'config/settings.csv' CSV HEADER
\copy audit.table_sensitivity FROM 'config/table_sensitivity.csv' CSV HEADER
\copy audit.department_role FROM 'config/department_roles.csv' CSV HEADER
\copy audit.hr_roster FROM 'config/hr_roster.csv' CSV HEADER
COMMIT;

SELECT (SELECT count(*) FROM audit.setting)           AS settings,
       (SELECT count(*) FROM audit.table_sensitivity) AS tables_with_sensitivity,
       (SELECT count(*) FROM audit.department_role)   AS department_role_pairs,
       (SELECT count(*) FROM audit.hr_roster)         AS hr_roster_rows;
