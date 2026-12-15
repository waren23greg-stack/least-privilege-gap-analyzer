#!/usr/bin/env bash
# Grants-only analysis of an EXISTING database, for when there is no usage log yet.
# Reads grants from the catalogs and writes only to the audit schema and the exports folder.
# It never runs a REVOKE: it only generates exports/revoke_<snapshot>.sql and rollback_<snapshot>.sql.
# Note: script 03b replaces audit.usage_log with an empty table, so do not use this mode on a
# database where you have loaded a real usage log.
#
# Before running: edit config/*.csv for your database and set  usage_log,none  in config/settings.csv.
# Connection: standard libpq variables. PGDATABASE defaults to privilege_audit, PGUSER to postgres.
# Usage, from the repo root:  bash scripts/run_grants_only.sh

set -euo pipefail

cd "$(dirname "$0")/.."

export PGDATABASE="${PGDATABASE:-privilege_audit}"
export PGUSER="${PGUSER:-postgres}"
export PGOPTIONS="-c client_min_messages=warning"
SNAPSHOT="${SNAPSHOT:-grants_only}"
if [[ ! "$SNAPSHOT" =~ ^[a-z_]+$ ]]; then
  echo "STOPPED: SNAPSHOT may only contain lowercase letters and underscores." >&2
  exit 1
fi

step() { printf '\n== %s ==\n' "$1"; }
quiet() { psql -q -v ON_ERROR_STOP=1 "$@" > /dev/null; }
show()  { psql -q -v ON_ERROR_STOP=1 "$@"; }

step "Database: $PGDATABASE, snapshot: $SNAPSHOT"
quiet -f sql/00_load_config.sql

mode=$(psql -tAq -c "SELECT value FROM audit.setting WHERE key = 'usage_log'")
if [ "$mode" != "none" ]; then
  echo "STOPPED: usage_log is '$mode' in config/settings.csv. Set it to none for grants-only mode." >&2
  exit 1
fi

mkdir -p exports
step "Read the grants"
quiet -v snapshot="$SNAPSHOT" -f sql/02_collect_granted.sql
quiet -f sql/03b_no_usage_log.sql
quiet -v snapshot="$SNAPSHOT" -f sql/04_gap_queries.sql
quiet -v snapshot="$SNAPSHOT" -f sql/05_risk_scoring.sql

step "Account flags"
show -c "SELECT account, flag, evidence FROM audit.account_flags WHERE snapshot = '$SNAPSHOT' ORDER BY flag, account"

step "Grant structure"
show -v snapshot="$SNAPSHOT" -f sql/12_grant_structure.sql

step "Remediation plan (generated, never applied)"
show -v snapshot="$SNAPSHOT" -f sql/06_generate_revokes.sql

printf '\nGrants-only analysis finished.\n'
