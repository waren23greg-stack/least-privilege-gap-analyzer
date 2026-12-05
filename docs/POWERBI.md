# Power BI dashboard: build notes

The dashboard is `powerbi/privilege_gap_dashboard.pbix`. It reads the 8 CSV files in `exports/reports/` (made by `sql/10_export_reports.sql`), so no database connection is needed.

Power BI files cannot be generated from code, so this page records how the dashboard is built. Use it to rebuild or extend it.

## Load the data

**Home > Get data > Text/CSV**, then load each file from `exports/reports/`: `summary`, `account_risk`, `privilege_usage`, `role_risk`, `flags`, `revoke_plan`, `events`, `forensic_accounts`.

Check the field icons in the Data pane: dates show a calendar, numbers show a sigma. Power BI detects these correctly for this data.

## Relationships

Open **Model view**. Delete any relationships Power BI guessed (**Home > Manage relationships**). Then create exactly two, both many-to-one with single cross-filter direction:

| From (many) | To (one) |
|---|---|
| `account_risk[account]` | `forensic_accounts[account]` |
| `events[account]` | `forensic_accounts[account]` |

## Measures

Right-click the `summary` table in the Data pane and choose **New measure**. The formula bar starts with `Measure =`. Press **Ctrl+A** in the bar to clear it before pasting each line below.

```DAX
Risk Points Before = CALCULATE(SUM(account_risk[risk_points]), account_risk[snapshot] = "before")
Risk Points After = CALCULATE(SUM(account_risk[risk_points]), account_risk[snapshot] = "after")
Risk Reduction % = DIVIDE([Risk Points Before] - [Risk Points After], [Risk Points Before])
Granted Before = CALCULATE(MAX(summary[privileges_granted]), summary[snapshot] = "before")
Granted After = CALCULATE(MAX(summary[privileges_granted]), summary[snapshot] = "after")
Utilization Before = DIVIDE(CALCULATE(MAX(summary[utilization_pct]), summary[snapshot] = "before"), 100)
Utilization After = DIVIDE(CALCULATE(MAX(summary[utilization_pct]), summary[snapshot] = "after"), 100)
Critical Before = CALCULATE(MAX(summary[accounts_critical]), summary[snapshot] = "before")
Critical After = CALCULATE(MAX(summary[accounts_critical]), summary[snapshot] = "after")
Events After Termination = SUM(forensic_accounts[events_after_termination])
```

Format `Risk Reduction %`, `Utilization Before` and `Utilization After` as Percentage with 1 decimal (**Measure tools > Format**).

## Pages

**Overview**
- Cards: Risk Reduction %, Granted Before, Granted After, Utilization Before, Utilization After, Critical Before, Critical After
- Clustered bar chart: Y-axis `account_risk[department]`, X-axis `risk_points`, Legend `snapshot`
- Clustered column chart: X-axis `account_risk[risk_tier]`, Y-axis Count of `account`, Legend `snapshot`

**Accounts**
- Slicer on `account_risk[snapshot]`, set to `before`
- Table: `account`, `department`, `risk_tier`, `risk_points` (with data bars), `flags`, sorted by `risk_points` descending

**Roles and plan**
- Slicer on `privilege_usage[snapshot]`, set to `before`
- Stacked column chart: X-axis `privilege_usage[privilege]`, Y-axis Count of `account`, Legend `status`
- Clustered bar chart: Y-axis `role_risk[source]`, X-axis `risk_points`, Legend `snapshot`
- Stacked column chart: X-axis `revoke_plan[category]`, Y-axis Count of `plan_id`, Legend `decision`

**Forensics**
- Card: Events After Termination
- Table of `forensic_accounts` (use the plain date fields, not the date hierarchy)
- Clustered bar chart: Y-axis `forensic_accounts[account]`, X-axis `distinct_ips`
- Table of `events` (`event_time`, `account`, `client_ip`, `table_name`, `action`, `context`) with a visual-level filter `context` = `after termination`

## Refresh

After re-running the SQL pipeline and `sql/10_export_reports.sql`, use **Home > Refresh**. If the repo moves, fix the file paths under **Transform data > Data source settings**.

## Numbers to check

| Item | Expected |
|---|---|
| Risk Reduction % | 88.7% |
| Granted Before / After | 207 / 92 |
| Utilization Before / After | 32.9% / 73.9% |
| Critical Before / After | 2 / 1 |
| Events After Termination | 6 |
| Accounts page total (before) | 311,540 |
| Privileges by type (before) | SELECT 72, UPDATE 54, INSERT 45, DELETE 36 |
| Events table filtered to `after termination` | 6 rows, all `peter_x` |
