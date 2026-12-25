# Least-Privilege Gap Analyzer

[![pipeline](https://github.com/waren23greg-stack/least-privilege-gap-analyzer/actions/workflows/pipeline.yml/badge.svg)](https://github.com/waren23greg-stack/least-privilege-gap-analyzer/actions/workflows/pipeline.yml)

Detects **privilege creep** in PostgreSQL by comparing what accounts are *granted* with what they *actually use*, scores the risk, generates `REVOKE` scripts with rollback, and keeps forensic evidence of who touched what and when.

Built with PostgreSQL (SQL / psql), Excel and Power BI. Runs against a lab database with fake data only.

## The problem

Access only ever grows. People change teams and keep old rights, leavers keep working accounts, logins get shared, and roles collect permissions nobody uses. Native PostgreSQL tells you what is **granted**. It does not tell you what is **needed**. This project closes that gap with evidence from usage logs.

## What it detects

| Gap | How it is detected | Planted in the lab data |
|---|---|---|
| Unused / stale privileges | Granted privilege with no use, or last use older than 90 days | `esther_w` payments SELECT, `hassan_i` payments UPDATE |
| Dormant account | Valid login, zero log activity | `quinn_s` |
| Over-privileged account | `SUPERUSER` / `CREATEROLE` on non-admin staff | `brian_o`, `grace_m` |
| Leaver still active | HR says terminated, DB login still works and is used | `peter_x` |
| Mover keeping old access | Department changed, old role never removed | `tom_l` (Finance to Support) |
| Shared account | One account, many source IPs, no HR owner | `shared_reports` |
| Role bloat | Role grants far more than its members use | `role_analyst` (full write, read-only in practice) |
| Direct grants bypassing roles | Privileges granted to a user outside any role | `david_n`, `mary_c`, `irene_k`, `kevin_b` |

Planned: segregation-of-duties conflicts, sensitive-column exposure, off-hours and volume anomalies. Log tamper detection is built (script 09). See [ROADMAP](docs/ROADMAP.md).

## How it works

1. **Lab**: build a messy fake company database with planted problems.
2. **Snapshot**: record who holds which privileges, and through which role.
3. **Usage**: load the access log (simulated here, real logs later).
4. **Detect**: join granted vs used, classify each privilege as active, stale or never used, and raise flags.
5. **Score**: `sensitivity x privilege weight x days unused`, then rank accounts and roles.
6. **Remediate**: generate `REVOKE` and rollback scripts. Nothing is applied automatically.
7. **Prove**: apply in the lab, re-score, replay the log to show nothing in active use breaks.
8. **Investigate**: forensic views and a case file per account; the usage log is sealed with a hash chain so edits and deletions are detectable.
9. **Report**: CSV exports feed an Excel workbook and a four-page Power BI dashboard.

Details: [ARCHITECTURE](docs/ARCHITECTURE.md).

## Lab results

Measured on the simulated company database (207 effective privileges, 20 accounts, 180 days of log):

| Metric | Before | After |
|---|---|---|
| Privileges granted | 207 | 92 |
| Privileges in active use | 68 | 68 |
| Utilization | 32.9% | 73.9% |
| Risk points | 311,540 | 35,250 (-88.7%) |
| Critical accounts | 2 | 1 |
| Recent events by current staff denied (last 90 days) | | 0 of 1,321 |
| Rollback | | Restored grants and accounts identical to before |

What is left is deliberate: `SUPERUSER`, `CREATEROLE`, the dormant account and the shared account need a human decision, and role grants that only some members use cannot be revoked per member.

## Forensics

- **Leaver case file**: `peter_x` (terminated 2026-06-30) read the salaries table 6 times between 2026-07-15 and 2026-10-21, from the same workstation he used before leaving. The full trail is in `exports/case_peter_x.csv`.
- **Shared account**: `shared_reports` was used from 6 different source IPs and has no HR owner.
- **Tamper evidence**: the usage log is sealed with a hash chain. In the test, one reassigned event, one deleted event and one planted event were each pinpointed (`MODIFIED`, `DELETED`, `INSERTED`) and the head hash changed. The test rolls back, so the log is unharmed.

## Dashboard

The same CSV exports feed `excel/privilege_gap_report.xlsx` (formula-driven, with a Checks sheet that reconciles it with the SQL results) and `powerbi/privilege_gap_dashboard.pbix`. Build notes: [docs/POWERBI.md](docs/POWERBI.md).

**Overview**: risk reduction, privileges before and after, risk by department and by tier.

![Overview](docs/img/01-overview.png)

**Accounts**: every account ranked by risk points, with tiers and flags.

![Accounts](docs/img/02-accounts.png)

**Roles and plan**: privileges by type and status, risk by role, and the remediation plan.

![Roles and plan](docs/img/03-roles-and-plan.png)

**Forensics**: activity after termination, source IPs per account, and the event trail.

![Forensics](docs/img/04-forensics.png)

## Point it at your own database

`scripts/analyze.sh` is the entry point for a database that is not the lab. It reads grants from the system catalogs, works with or without a usage log, asks you to confirm the database before it writes anything, and only generates REVOKE scripts, never runs them.

```bash
PGDATABASE=scratch bash scripts/analyze.sh
```

Fill in `config/*.csv` first, and analyse a scratch copy rather than production. The safety checklist, the steps and the known limits are in [docs/RUNBOOK.md](docs/RUNBOOK.md). Reading a real usage log is covered in [docs/PGAUDIT.md](docs/PGAUDIT.md).

## Repo layout

```
sql/        numbered pipeline scripts, run in order
docs/       ROADMAP.md, ARCHITECTURE.md
exports/    generated REVOKE / rollback scripts, case files and report CSVs (exports/reports)
scripts/    run_all.sh (rebuild and check everything), build_workbook.py (Excel report)
excel/      report workbook, generated by scripts/build_workbook.py
powerbi/    Power BI dashboard (.pbix)
```

## Quick start (Git Bash, Windows)

Requires PostgreSQL with `psql` on your PATH.

Rebuild everything from an empty database and run the regression checks with one command. It drops and recreates the lab database, so never point it at a real server:

```bash
export PGPASSWORD=yourpassword
bash scripts/run_all.sh
```

The steps below do the same thing one script at a time.

```bash
createdb -U postgres privilege_audit
psql -U postgres -d privilege_audit -f sql/01_setup_messy_db.sql
psql -U postgres -d privilege_audit -v snapshot=before -f sql/02_collect_granted.sql
psql -U postgres -d privilege_audit -f sql/03_load_usage_log.sql
psql -U postgres -d privilege_audit -v snapshot=before -f sql/04_gap_queries.sql
psql -U postgres -d privilege_audit -v snapshot=before -f sql/05_risk_scoring.sql
mkdir -p exports
psql -U postgres -d privilege_audit -v snapshot=before -f sql/06_generate_revokes.sql
psql -U postgres -d privilege_audit -v account=peter_x -f sql/08_forensics.sql
psql -U postgres -d privilege_audit -f sql/09_log_integrity.sql
mkdir -p exports/reports
psql -U postgres -d privilege_audit -f sql/10_export_reports.sql
pip install openpyxl
python scripts/build_workbook.py
```

`02`, `04`, `05` and `06` take `-v snapshot=before|after`. `03` takes an optional `-v as_of=YYYY-MM-DD`; keep the default, because the leaver's termination date is fixed relative to it. `08` takes `-v account=<name>` (default `peter_x`) and writes `exports/case_<account>.csv`. `09` seals the log as it is at that moment, so run it right after loading a log you trust. Reloading the log with `03` drops the forensic views and makes the seal stale, so run `08` and `09` again afterwards.

Apply the plan in the lab, re-measure and compare:

```bash
psql -v ON_ERROR_STOP=1 -U postgres -d privilege_audit -f exports/revoke_before.sql
for s in 02_collect_granted 04_gap_queries 05_risk_scoring; do
  psql -q -v ON_ERROR_STOP=1 -U postgres -d privilege_audit -v snapshot=after -f sql/$s.sql > /dev/null
done
psql -U postgres -d privilege_audit -f sql/07_verify_after.sql
```

Undo it and prove the undo is exact (section 6 of `07` then reports zero differences):

```bash
psql -v ON_ERROR_STOP=1 -U postgres -d privilege_audit -f exports/rollback_before.sql
psql -q -U postgres -d privilege_audit -v snapshot=restored -f sql/02_collect_granted.sql > /dev/null
psql -U postgres -d privilege_audit -f sql/07_verify_after.sql
```

## Safety

- `01` refuses to run unless connected to `privilege_audit`, because PostgreSQL roles are cluster-wide.
- All data is fake.
- REVOKE scripts are generated for human review, never auto-applied.
- Every REVOKE ships with its rollback.

## Status

| Script | Purpose | State |
|---|---|---|
| `01_setup_messy_db.sql` | Fake company DB, roles, planted gaps | Done |
| `02_collect_granted.sql` | Snapshot of accounts and effective grants | Done |
| `03_load_usage_log.sql` | Simulated 180-day usage log | Done |
| `04_gap_queries.sql` | Granted vs used, flags, sensitivity, findings | Done |
| `05_risk_scoring.sql` | Risk points, percentiles, tiers | Done |
| `06_generate_revokes.sql` | Remediation plan, REVOKE and rollback files | Done |
| `07_verify_after.sql` | Before/after comparison, log replay, rollback proof | Done |
| `08_forensics.sql` | Forensic views, post-termination and IP findings, case file | Done |
| `09_log_integrity.sql` | Hash-chain seal of the usage log, tamper test | Done |
| `10_export_reports.sql` | Report views and 8 CSV exports for Excel and Power BI | Done |
| `scripts/build_workbook.py` | Builds the Excel report workbook from the CSVs | Done |
| `powerbi/privilege_gap_dashboard.pbix` | Four-page dashboard on the same CSVs | Done |
| `11_checks.sql` | 19 regression checks on the known results of the lab | Done |
| `scripts/run_all.sh` | One-command rebuild of the lab, plan, exports and checks | Done |
| `.github/workflows/pipeline.yml` | Rebuilds the lab and runs the checks on every push | Done |
| `scripts/analyze.sh` | Safe entry point for an existing database, with a run book | Done |
| `scripts/run_grants_only.sh`, `12_grant_structure.sql` | Grants-only analysis and grant-structure report | Done |
| `scripts/pgaudit_to_csv.py`, `03c_load_usage_csv.sql` | Read a real pgAudit log into the usage log | Done |
