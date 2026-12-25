#!/usr/bin/env bash
# Point the analyzer at an EXISTING database (not the lab).
#
# What it does: reads grants from the system catalogs, scores risk, flags problems and generates
# exports/revoke_<snapshot>.sql with a matching rollback file. It writes only to the "audit" schema of
# the database and to the exports folder. It NEVER runs REVOKE or GRANT on your data.
#
# Before running: fill in config/*.csv for your database (see config/README.md and docs/RUNBOOK.md).
#   usage_log,none    in config/settings.csv  -> grants-only analysis (no usage log needed)
#   usage_log,loaded  in config/settings.csv  -> also needs exports/usage_log_pgaudit.csv
#                                                (python scripts/pgaudit_to_csv.py YOUR_LOG)
# Best practice: run it on a scratch copy of the schema, not on production (see docs/RUNBOOK.md).
#
# Required: PGDATABASE. Optional: PGUSER (default postgres), PGHOST, PGPORT, PGPASSWORD,
#   SNAPSHOT (label for this run, default analysis), AS_OF (YYYY-MM-DD, loaded mode),
#   ACCOUNT (also print a case file for this account, loaded mode), CONFIRM_DB (skip the question).
# Usage, from the repo root:  PGDATABASE=mydb bash scripts/analyze.sh

set -euo pipefail

cd "$(dirname "$0")/.."

: "${PGDATABASE:?STOPPED: set PGDATABASE to the database to analyse, for example PGDATABASE=mydb bash scripts/analyze.sh}"
export PGUSER="${PGUSER:-postgres}"
export PGOPTIONS="-c client_min_messages=warning"
SNAPSHOT="${SNAPSHOT:-analysis}"
if [[ ! "$SNAPSHOT" =~ ^[a-z_]+$ ]]; then
  echo "STOPPED: SNAPSHOT may only contain lowercase letters and underscores." >&2
  exit 1
fi
export SNAPSHOT

step()  { printf '\n== %s ==\n' "$1"; }
quiet() { psql -q -v ON_ERROR_STOP=1 "$@" > /dev/null; }
show()  { psql -q -v ON_ERROR_STOP=1 "$@"; }
setting() { awk -F, -v k="$1" '$1 == k { print $2 }' config/settings.csv | tr -d '\r' | head -1; }

schema=$(setting target_schema)
mode=$(setting usage_log)

if [ -z "$schema" ]; then
  echo "STOPPED: config/settings.csv has no target_schema." >&2
  exit 1
fi
case "$mode" in
  none|loaded) ;;
  simulate) echo "STOPPED: usage_log is 'simulate', which is the lab. Use scripts/run_all.sh for the lab, or set none or loaded." >&2; exit 1 ;;
  *) echo "STOPPED: usage_log must be none or loaded in config/settings.csv (found '$mode')." >&2; exit 1 ;;
esac
if [ "$mode" = "loaded" ] && [ ! -f exports/usage_log_pgaudit.csv ]; then
  echo "STOPPED: usage_log is 'loaded' but exports/usage_log_pgaudit.csv does not exist." >&2
  echo "Make it with: python scripts/pgaudit_to_csv.py YOUR_CSVLOG_FILE" >&2
  exit 1
fi

step "Connection"
if ! info=$(psql -tAq -F '|' -c "SELECT current_database(), current_user, COALESCE(host(inet_server_addr()), 'local socket'), COALESCE(inet_server_port()::text, ''), current_setting('server_version'), (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)" 2>&1); then
  echo "STOPPED: cannot connect: $info" >&2
  exit 1
fi
IFS='|' read -r db_name db_user db_host db_port db_version db_super <<< "$info"
if [ "$db_super" = "t" ]; then db_super=yes; else db_super=no; fi
echo "  database : $db_name"
echo "  user     : $db_user (superuser: $db_super)"
echo "  server   : $db_host $db_port (PostgreSQL $db_version)"
echo "  schema   : $schema"
echo "  mode     : $mode"
echo "  snapshot : $SNAPSHOT"
echo
echo "This will create or replace tables in the schema \"audit\" of database \"$db_name\" and write files"
echo "to exports/. It reads grants from the system catalogs and never changes your data or grants."

if [ "${CONFIRM_DB:-}" != "$db_name" ]; then
  read -r -p "Type the database name to continue: " answer || answer=""
  if [ "$answer" != "$db_name" ]; then
    echo "Cancelled. Nothing was changed."
    exit 1
  fi
fi

mkdir -p exports
step "Load the configuration"
quiet -f sql/00_load_config.sql

step "Pre-flight checks"
schema_found=$(psql -tAq -v t="$schema" << 'SQL'
SELECT count(*) FROM pg_namespace WHERE nspname = :'t';
SQL
)
if [ "$schema_found" != "1" ]; then
  echo "STOPPED: the schema \"$schema\" does not exist in \"$db_name\"." >&2
  exit 1
fi
psql -tAq -v ON_ERROR_STOP=1 -v t="$schema" << 'SQL'
SELECT 'Tables and views in ' || :'t' || ': ' || count(*)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = :'t' AND c.relkind IN ('r', 'p', 'v', 'm', 'f');
SELECT 'WARNING: no sensitivity score in config/table_sensitivity.csv for: ' || string_agg(c.relname, ', ' ORDER BY c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = :'t' AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND NOT EXISTS (SELECT 1 FROM audit.table_sensitivity s WHERE s.table_name = c.relname)
HAVING count(*) > 0;
SQL
echo "  (tables without a score are not scored: add them to config/table_sensitivity.csv)"

if [ "$mode" = "none" ]; then
  exec bash scripts/run_grants_only.sh
fi

step "Read the grants and the usage log"
quiet -v snapshot="$SNAPSHOT" -f sql/02_collect_granted.sql
if [ -n "${AS_OF:-}" ]; then
  quiet -v as_of="$AS_OF" -f sql/03c_load_usage_csv.sql
else
  quiet -f sql/03c_load_usage_csv.sql
fi
psql -q -v ON_ERROR_STOP=1 << 'SQL'
SELECT count(*) AS events, count(DISTINCT account) AS accounts,
       min(event_time)::date AS first_event, max(event_time)::date AS last_event,
       max(event_time)::date - min(event_time)::date + 1 AS days_covered
FROM audit.usage_log;
SQL

step "Gap analysis"
show -v snapshot="$SNAPSHOT" -f sql/04_gap_queries.sql
quiet -v snapshot="$SNAPSHOT" -f sql/05_risk_scoring.sql

step "Grant structure"
show -v snapshot="$SNAPSHOT" -f sql/12_grant_structure.sql

if [ -n "${ACCOUNT:-}" ]; then
  step "Case file for $ACCOUNT"
  show -v account="$ACCOUNT" -f sql/08_forensics.sql
fi

step "Remediation plan (generated, never applied)"
show -v snapshot="$SNAPSHOT" -f sql/06_generate_revokes.sql

cat << MSG

Analysis finished. Read exports/revoke_${SNAPSHOT}.sql line by line before running any of it.
The matching rollback is exports/rollback_${SNAPSHOT}.sql.
MSG
