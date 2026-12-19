#!/usr/bin/env bash
# Rebuild the whole lab from scratch, apply and roll back the remediation plan, export the reports
# and run the regression checks. Stops at the first error.
#
# WARNING: drops and recreates the lab database "privilege_audit" (and, through script 01, the lab
# roles). Never point it at a real server.
#
# Connection: the standard libpq variables. PGUSER defaults to postgres; set PGPASSWORD (and PGHOST
# or PGPORT if needed) before running.
# Usage, from the repo root:  bash scripts/run_all.sh

set -euo pipefail

cd "$(dirname "$0")/.."

DB=privilege_audit
export PGUSER="${PGUSER:-postgres}"
export PGOPTIONS="-c client_min_messages=warning"   # hide NOTICE noise, keep warnings and errors

step() { printf '\n== %s ==\n' "$1"; }

# run <script> [psql options]: run one SQL script against the lab database, output hidden
run() {
  local file="$1"
  shift
  step "$file $*"
  psql -q -v ON_ERROR_STOP=1 -d "$DB" "$@" -f "sql/$file" > /dev/null
}

step "Create the lab database"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "DROP DATABASE IF EXISTS $DB"
psql -q -v ON_ERROR_STOP=1 -d postgres -c "CREATE DATABASE $DB"
mkdir -p exports/reports

run 00_load_config.sql
run 01_setup_messy_db.sql
run 02_collect_granted.sql -v snapshot=before
run 03_load_usage_log.sql

# USAGE_SOURCE=pgaudit: send the simulated log through the real ingestion path. It is written as a
# pgAudit csvlog file, converted, loaded again, and checked event for event before the analysis.
if [ "${USAGE_SOURCE:-simulated}" = "pgaudit" ]; then
  PY=python
  command -v python > /dev/null 2>&1 || PY=python3
  run 13_lab_log_as_pgaudit.sql
  step "scripts/pgaudit_to_csv.py"
  "$PY" scripts/pgaudit_to_csv.py exports/lab_pgaudit.csv
  run 03c_load_usage_csv.sql -v as_of=2026-11-12
  step "14_roundtrip_check.sql"
  psql -q -v ON_ERROR_STOP=1 -d "$DB" -f sql/14_roundtrip_check.sql
fi
run 04_gap_queries.sql -v snapshot=before
run 05_risk_scoring.sql -v snapshot=before
run 06_generate_revokes.sql -v snapshot=before

step "Apply the remediation plan"
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f exports/revoke_before.sql > /dev/null

run 02_collect_granted.sql -v snapshot=after
run 04_gap_queries.sql -v snapshot=after
run 05_risk_scoring.sql -v snapshot=after
run 07_verify_after.sql
run 08_forensics.sql -v account=peter_x
run 09_log_integrity.sql
run 10_export_reports.sql

step "Roll the plan back"
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f exports/rollback_before.sql > /dev/null
run 02_collect_granted.sql -v snapshot=restored

step "Regression checks"
psql -q -v ON_ERROR_STOP=1 -d "$DB" -f sql/11_checks.sql

printf '\nPipeline finished.\n'
