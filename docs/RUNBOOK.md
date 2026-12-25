# Run book: point it at your own database

This is the safe way to analyse a database that is not the lab. The tool reads grants from the system catalogs, scores and flags problems, and writes a REVOKE script plus its rollback. It never runs REVOKE or GRANT itself.

## Safety checklist

- [ ] **Analyse a copy, not production.** Use a scratch database on a scratch server (recipe below). A schema-only copy carries the tables, roles and grants but no rows, so no business data leaves production.
- [ ] **Roles are cluster-wide.** Restore the roles dump into a *separate* PostgreSQL server or container, never into the cluster you copied from.
- [ ] **The analyzer's role needs little:** permission to connect and to `CREATE` in the database (it makes a schema called `audit`). The catalogs it reads are readable by any role. On a scratch copy a superuser is fine.
- [ ] **Keep your own config out of public repositories.** `config/hr_roster.csv` and the usage-log files contain real names and activity. Work in a private clone or branch, or add those files to `.gitignore`.
- [ ] **Treat raw pgAudit logs as sensitive.** They contain SQL text. The converter does not copy it, but the log files themselves do have it.
- [ ] **Never run the generated REVOKE file unread.** Rehearse it on the scratch copy first (step 6), then apply it to production in a maintenance window with the rollback file ready.

## Make a scratch copy

```bash
pg_dumpall --roles-only --no-role-passwords -h PRODHOST -U admin > roles.sql
pg_dump    --schema-only                    -h PRODHOST -U admin mydb > schema.sql

# on the scratch server:
createdb scratch
psql -d scratch -f roles.sql      # errors about roles that already exist, such as postgres, are harmless
psql -d scratch -f schema.sql
```

## Steps

**1. Fill in the config files** (see `config/README.md`):

- `config/settings.csv`: `target_schema` is the schema to analyse. `usage_log` is `none` (grants only) or `loaded` (you have a pgAudit log).
- `config/table_sensitivity.csv`: **every** table you want analysed, scored 1 (low) to 5 (critical). Tables not listed are not scored. List them with `psql -d scratch -c "\dt myschema.*"`.
- `config/department_roles.csv`: which database role belongs to which department.
- `config/hr_roster.csv`: `username, department, status, termination_date`. It drives the leaver, mover and "no HR owner" checks. Service accounts have no HR row and will be flagged as having no owner. That is a finding to review, not an error.

**2. Optional: load a usage log.** With no log the tool still works in grants-only mode, but it cannot say which privileges are unused. See [PGAUDIT.md](PGAUDIT.md). In short:

```bash
python scripts/pgaudit_to_csv.py /path/to/postgresql.csv     # writes exports/usage_log_pgaudit.csv
```

and set `usage_log,loaded`. The log should cover at least 90 days.

**3. Run it.**

```bash
PGDATABASE=scratch bash scripts/analyze.sh
```

It shows the database, user, server, schema and mode, then asks you to type the database name. It stops if the schema does not exist, if `usage_log` is still `simulate` (the lab), or if a loaded log is missing. Options: `PGUSER`, `PGHOST`, `PGPORT`, `SNAPSHOT` (a label for the run, default `analysis`), `AS_OF`, `ACCOUNT` (also print a case file for one account).

**4. Read the results.** In order: the account flags, the grant structure (role breadth, privileges granted straight to people, write access to sensitive tables), and, with a log, the unused-privilege findings.

**5. Read the plan** in `exports/revoke_<snapshot>.sql`. `AUTO` actions are backed by evidence. In grants-only mode the only automatic actions are removing a terminated employee's login and roles. Everything else is listed for a human to decide.

**6. Rehearse, then apply.** Apply the REVOKE file to the *scratch* copy, run the analysis again with `SNAPSHOT=after` (and the first run with `SNAPSHOT=before`), then run `psql -d scratch -f sql/07_verify_after.sql`. With a usage log it replays the log against the new grants and tells you whether anything still in use would be blocked. Only then apply the same file to production. The rollback file undoes it.

## Known limits

- Table-level privileges SELECT, INSERT, UPDATE and DELETE on tables, views and partitioned tables, in **one schema at a time**.
- Not resolved yet: `PUBLIC` grants, column-level privileges, row-level security, predefined roles such as `pg_read_all_data`, and memberships that can only be used through `SET ROLE`.
- Usage evidence comes from pgAudit and is table-level. Use of `SUPERUSER` or `CREATEROLE` powers is not visible, so those accounts are flagged by their attributes.
- A log shorter than 90 days cannot show that a privilege is stale. The loader warns about this.
- Risk tiers are relative to the other accounts. Compare risk points, not tier counts, between runs.
- The analysis is only as good as the HR roster and the sensitivity scores you provide.
