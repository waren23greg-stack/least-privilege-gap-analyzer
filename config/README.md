# Configuration

Settings the analysis needs that cannot be read from the database. Edit these files, then run `sql/00_load_config.sql` (the pipeline does this first).

- `table_sensitivity.csv`: one row per table. `sensitivity` is 1 (low) to 5 (critical). `sensitive_columns` is a note for humans and may be empty. Tables that are not listed here are not scored, so list every table you want analysed.
- `department_roles.csv`: which database role belongs to which HR department. An account that is a member of a role that does not match its department is flagged as a mover.
- `settings.csv`: `target_schema` is the schema whose table privileges are analysed (one schema at a time; table names must be unique within it). The generated REVOKE and GRANT statements use the same schema.
- `hr_roster.csv`: the HR roster, one row per person. `username` must match the database account name. `status` is `active` or `terminated`, and `termination_date` (YYYY-MM-DD) is empty for active people. It drives the leaver, mover and shared-account checks. Accounts with no row here are treated as having no HR owner.
- `settings.csv` key `usage_log`: `simulate` (the lab builds a simulated log with script 03), `loaded` (a real log is in `audit.usage_log`) or `none` (grants-only mode: run `sql/03b_no_usage_log.sql` instead of 03; privileges get the status `unknown` and nothing is scored or revoked as unused).
