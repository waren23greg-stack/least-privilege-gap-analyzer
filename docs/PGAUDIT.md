# Reading a real usage log (pgAudit)

PostgreSQL does not record who read which table. The standard way to get that evidence is the **pgAudit** extension. This page shows how to switch it on and how to feed its log to the analyzer. Without a log, use grants-only mode (`scripts/run_grants_only.sh`).

## 1. Install and enable pgAudit

pgAudit is a PostgreSQL extension. It is **not** included in the PostgreSQL installer for Windows, so use Linux, WSL, a container image that includes it, or a managed service.

| Where | How |
|---|---|
| Debian / Ubuntu | `sudo apt install postgresql-<version>-pgaudit` |
| Amazon RDS / Aurora | Add `pgaudit` to `shared_preload_libraries` in the parameter group, reboot, then `CREATE EXTENSION pgaudit;` |
| Other managed services | Look for "pgAudit" in the extension or parameter settings |

In `postgresql.conf` (or with `ALTER SYSTEM`), then restart:

```
shared_preload_libraries = 'pgaudit'
logging_collector = on
log_destination = 'csvlog'
log_timezone = 'UTC'
pgaudit.log = 'read, write'
pgaudit.log_relation = on
pgaudit.log_parameter = off
```

Then, in each database you want to audit: `CREATE EXTENSION pgaudit;`

- `pgaudit.log = 'read, write'` records SELECT, INSERT, UPDATE and DELETE.
- `pgaudit.log_relation = on` writes one entry per table touched, so a join is credited to both tables. Without it the converter finds no tables.
- `log_timezone = 'UTC'` matters: the converter keeps times as written, and `audit.usage_log` treats them as UTC.
- Set `pgaudit.log` before the log is needed, not after: only events logged from then on count.

## 2. Collect enough history

A privilege is called **stale** when it has not been used for 90 days, and **never used** when it does not appear in the log at all. A log shorter than that cannot show either. The loader prints a warning when the log covers fewer than 90 days. Collect at least 90 days, ideally 180.

## 3. Convert and load

From the repo root, after setting `usage_log,loaded` in `config/settings.csv`:

```bash
python scripts/pgaudit_to_csv.py /path/to/postgresql.csv       # writes exports/usage_log_pgaudit.csv
psql -d yourdb -f sql/03c_load_usage_csv.sql                   # use -v as_of=YYYY-MM-DD for an older log
```

The converter accepts several log files and keeps only the tables in the `target_schema` setting (override with `--schema`). It prints how many entries it read, kept and skipped, and why.

A short real sample is in `samples/pgaudit_sample.csv`:

```bash
python scripts/pgaudit_to_csv.py samples/pgaudit_sample.csv
```

## 4. What the converter keeps, and what it does not

- Kept: the time, the database user, the client address, the table and the command. Nothing else is copied. **The SQL text in the audit entry is never read into the analyzer's tables**, but the raw log files do contain it (and sometimes data values), so protect them like any other sensitive file.
- Entries with no table, such as `SELECT 1`, are skipped.
- Local socket connections and host names are stored as `0.0.0.0`, because `audit.usage_log` needs an IP address.

## 5. Known limits

- Table-level events only. Column-level use and row-level security are not seen.
- In testing, statements that failed with a permission error did not appear as audit entries. If your setup logs them, such attempts would count as use.
- Use of `SUPERUSER` or `CREATEROLE` powers is not a table event, so it cannot be seen in this log. Those accounts are flagged by their attributes instead.
- Only the `csvlog` format is read. If you use `jsonlog`, switch `log_destination` to `csvlog`.
