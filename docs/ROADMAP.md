# Roadmap

Working rules: one file per commit, review the diff before every push, lab database only. Each phase has a "done when" so progress is checkable.

## Phase 0: Lab (done)

- [x] `01_setup_messy_db.sql`: fake company schema, 5 group roles, 20 logins, planted gaps
- [x] `03_load_usage_log.sql`: simulated 180-day usage log, parameterised `as_of`
- [x] `05_risk_scoring.sql`: privilege, account and role risk, percentiles, tiers

## Phase 1: Snapshot and detect (done)

- [x] `02_collect_granted.sql`: `audit.accounts` (attributes, role memberships) and `audit.granted_privileges` (direct and inherited, with `granted_via`), tagged by snapshot name
- [x] `04_gap_queries.sql`: `audit.table_sensitivity`, `audit.privilege_usage` (active / stale / never_used), `audit.account_flags`, six findings

**Done when:** the verification queries at the end of `03` run clean, `05` runs end to end, and every planted gap in the README table appears as a flag or a stale / never-used row.

## Phase 2: Remediation (done)

- [x] `06_generate_revokes.sql`: `audit.revoke_plan` with `revoke_sql`, `rollback_sql`, reason and risk points
- [x] Rules: automatic actions only where the log shows no use; leavers get `NOLOGIN` and lose their roles; `SUPERUSER` / `CREATEROLE`, dormant and shared accounts, and role grants only some members use go to a review list
- [x] Export `exports/revoke_<snapshot>.sql` and `exports/rollback_<snapshot>.sql`

**Done when:** applying the rollback restores the `before` snapshot exactly (diff is empty).

## Phase 3: Prove it (done)

- [x] `07_verify_after.sql`: before/after comparison; the plan is applied in the lab and an `after` snapshot is scored
- [x] Replay the usage log against the `after` grants: count events that would now be denied
- [x] Before/after comparison: risk points, privileges granted, accounts per tier

**Done when:** zero events from active privileges would be denied, and risk drops measurably.

## Phase 4: Forensics (done)

- [x] `08_forensics.sql`: forensic views, activity after termination, source-IP usage, shared-account fingerprint
- [x] `09_log_integrity.sql`: hash chain over `audit.usage_log` kept in `audit.log_seal`, per-row verification status, one head hash, deliberate tamper test
- [x] Case file export: one account's full evidence as CSV (`exports/case_<account>.csv`)

**Done when:** editing or deleting one log row is detected by the verification query.

## Phase 5: Reporting (done)

- [x] `sql/10_export_reports.sql`: report views and 8 CSV exports in `exports/reports/`
- [x] Excel workbook (`scripts/build_workbook.py`): formula-driven summary, conditional formatting, charts and a reconciliation sheet
- [x] Power BI dashboard with four pages: Overview, Accounts, Roles and plan, Forensics (`powerbi/`, notes in `docs/POWERBI.md`)

**Done when:** the dashboard refreshes from the exports with no manual edits.

## Phase 6: Engineering quality (done)

- [x] `scripts/run_all.sh`: one command rebuilds everything
- [x] `sql/11_checks.sql`: 19 checks that the planted gaps and headline results come out as expected, failing loudly if not
- [x] GitHub Actions: Postgres service container runs the pipeline and the checks on every push
- [x] Reproducible: two full rebuilds produce byte-identical exports (fixed sort order in every export query)

**Done when:** a clean clone builds and passes checks with one command, locally and in CI.

## Phase 7: Stretch

- Enforce append-only on the usage log (trigger or revoked UPDATE / DELETE); the seal already detects edits
- Segregation of duties (same account can both create and approve or delete)
- Column-level sensitivity (`national_id`, `card_number`, `monthly_salary`) instead of table-level
- Off-hours and volume anomaly detection
- Grant drift between two snapshots
- Real log ingestion from `pgaudit` into `audit.usage_log`

## Phase 8: Point it at a real database

- [x] 8a: no lab constants in the code
  - [x] sensitivity and department-role map come from `config/*.csv`
  - [x] the schema to analyse is a setting (config/settings.csv)
  - [x] the HR roster is loaded from a CSV (config/hr_roster.csv)
  - [x] grants are read from `pg_catalog` and nested roles are resolved
  - [x] grants-only mode works without a usage log (scripts/run_grants_only.sh)
- [ ] 8b: pgAudit log ingestion into `audit.usage_log`
  - [x] converter, loader and guide, tested on a real pgAudit log
  - [ ] end-to-end proof: the lab log, as a pgAudit file, gives the same results as the simulated one
- [ ] 8c: run book and safety checklist (analysis on a schema-only copy, REVOKE scripts are only generated)
- [ ] 8d: prove it on a second database
