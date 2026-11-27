#!/usr/bin/env python3
"""Build excel/privilege_gap_report.xlsx from the CSV exports of sql/10_export_reports.sql.

Run from the repo root:   python scripts/build_workbook.py
Needs:                    pip install openpyxl

The data sheets hold the CSV rows as values. The Summary and Checks sheets are formulas over those
sheets, so the numbers can be traced, and Checks reconciles them with the results computed in SQL.
"""
import csv
import re
import sys
from datetime import date, datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference, Series
from openpyxl.formatting.rule import CellIsRule, DataBarRule
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.workbook.properties import CalcProperties

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "exports" / "reports"
OUT = ROOT / "excel" / "privilege_gap_report.xlsx"

FONT = "Arial"
HEAD_FILL = PatternFill("solid", fgColor="1F3864")
RED = PatternFill("solid", bgColor="F4B6B6", fgColor="F4B6B6")
ORANGE = PatternFill("solid", bgColor="F8CBAD", fgColor="F8CBAD")
YELLOW = PatternFill("solid", bgColor="FFE699", fgColor="FFE699")
GREEN = PatternFill("solid", bgColor="C6E0B4", fgColor="C6E0B4")
GREY = PatternFill("solid", bgColor="D9D9D9", fgColor="D9D9D9")

DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
NO_OWNER = "(no HR owner)"


def convert(text):
    """CSV text to int, float, date, datetime, str or None."""
    if text == "":
        return None
    if DATETIME_RE.match(text):
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")
    if DATE_RE.match(text):
        return datetime.strptime(text, "%Y-%m-%d").date()
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def load(name):
    path = SRC / f"{name}.csv"
    if not path.exists():
        sys.exit(f"Missing {path}. Run sql/10_export_reports.sql first.")
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        rows = [[convert(cell) for cell in row] for row in reader]
    return header, rows


def fill_blank_department(header, rows):
    if "department" in header:
        i = header.index("department")
        for row in rows:
            if row[i] is None:
                row[i] = NO_OWNER


def col(header, name):
    """Column letter of a named column."""
    return get_column_letter(header.index(name) + 1)


def span(sheet, header, name, rows):
    letter = col(header, name)
    return f"{sheet}!${letter}$2:${letter}${len(rows) + 1}"


def add_data_sheet(wb, title, header, rows):
    ws = wb.create_sheet(title)
    ws.append(header)
    for row in rows:
        ws.append(row)
    for c in range(1, len(header) + 1):
        cell = ws.cell(row=1, column=c)
        cell.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        cell.fill = HEAD_FILL
        cell.alignment = Alignment(vertical="center")
    body = Font(name=FONT, size=10)
    for r in range(2, len(rows) + 2):
        for c, name in enumerate(header, start=1):
            cell = ws.cell(row=r, column=c)
            cell.font = body
            value = cell.value
            if isinstance(value, datetime):
                cell.number_format = "yyyy-mm-dd hh:mm"
            elif isinstance(value, date):
                cell.number_format = "yyyy-mm-dd"
            elif name == "risk_points":
                cell.number_format = "#,##0"
            elif name in ("percentile", "share_pct"):
                cell.number_format = "0.0"
    for c, name in enumerate(header, start=1):
        longest = max([len(str(name))] + [len(str(r[c - 1])) for r in rows if r[c - 1] is not None])
        ws.column_dimensions[get_column_letter(c)].width = min(max(longest + 2, 10), 60)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    return ws


def color_text(ws, header, rows, name, mapping):
    letter = col(header, name)
    ref = f"{letter}2:{letter}{len(rows) + 1}"
    for text, fill in mapping.items():
        ws.conditional_formatting.add(
            ref, CellIsRule(operator="equal", formula=[f'"{text}"'], fill=fill))


def style_chart(chart, title, x_title, y_title):
    chart.title = title
    chart.x_axis.title = x_title
    chart.y_axis.title = y_title
    chart.roundedCorners = False
    chart.title.overlay = False
    chart.x_axis.title.overlay = False
    chart.y_axis.title.overlay = False
    chart.legend.overlay = False
    chart.legend.position = "b"
    chart.x_axis.delete = False
    chart.y_axis.delete = False
    chart.width = 16
    chart.height = 8


def main():
    sum_h, sum_r = load("summary")
    acc_h, acc_r = load("account_risk")
    pri_h, pri_r = load("privilege_usage")
    rol_h, rol_r = load("role_risk")
    flg_h, flg_r = load("flags")
    pln_h, pln_r = load("revoke_plan")
    for_h, for_r = load("forensic_accounts")
    evt_h, evt_r = load("events")
    for h, r in ((acc_h, acc_r), (for_h, for_r), (evt_h, evt_r)):
        fill_blank_department(h, r)

    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"

    # ---------------- data sheets ----------------
    ws_acc = add_data_sheet(wb, "Accounts", acc_h, acc_r)
    color_text(ws_acc, acc_h, acc_r, "risk_tier",
               {"CRITICAL": RED, "HIGH": ORANGE, "MEDIUM": YELLOW, "LOW": GREEN})
    risk_col = col(acc_h, "risk_points")
    ws_acc.conditional_formatting.add(
        f"{risk_col}2:{risk_col}{len(acc_r) + 1}",
        DataBarRule(start_type="min", end_type="max", color="638EC6", showValue=True))

    ws_pri = add_data_sheet(wb, "Privileges", pri_h, pri_r)
    color_text(ws_pri, pri_h, pri_r, "status",
               {"active": GREEN, "stale": ORANGE, "never_used": GREY})

    ws_rol = add_data_sheet(wb, "Roles", rol_h, rol_r)

    ws_pln = add_data_sheet(wb, "Plan", pln_h, pln_r)
    color_text(ws_pln, pln_h, pln_r, "decision", {"AUTO": GREEN, "REVIEW": YELLOW})

    add_data_sheet(wb, "Flags", flg_h, flg_r)

    ws_for = add_data_sheet(wb, "Forensics", for_h, for_r)
    after_col = col(for_h, "events_after_termination")
    ws_for.conditional_formatting.add(
        f"{after_col}2:{after_col}{len(for_r) + 1}",
        CellIsRule(operator="greaterThan", formula=["0"], fill=RED))

    ws_evt = add_data_sheet(wb, "Events", evt_h, evt_r)
    color_text(ws_evt, evt_h, evt_r, "context", {"after termination": RED, "no HR owner": YELLOW})

    # ---------------- ranges used by the formulas ----------------
    p_snap = span("Privileges", pri_h, "snapshot", pri_r)
    p_status = span("Privileges", pri_h, "status", pri_r)
    p_risk = span("Privileges", pri_h, "risk_points", pri_r)
    a_snap = span("Accounts", acc_h, "snapshot", acc_r)
    a_tier = span("Accounts", acc_h, "risk_tier", acc_r)
    a_dept = span("Accounts", acc_h, "department", acc_r)
    a_risk = span("Accounts", acc_h, "risk_points", acc_r)
    f_snap = span("Flags", flg_h, "snapshot", flg_r)

    # ---------------- Summary ----------------
    summary["A1"] = "Least-Privilege Gap Analyzer: results"
    summary["A1"].font = Font(name=FONT, bold=True, size=14)
    summary["A2"] = ("Simulated lab data. Every figure below is a formula over the data sheets; "
                     "the Checks sheet reconciles them with the results computed in SQL.")
    summary["A2"].font = Font(name=FONT, italic=True, size=9)

    for c, text in enumerate(["Metric", "before", "after", "Change", "Change %"], start=1):
        cell = summary.cell(row=4, column=c, value=text)
        cell.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        cell.fill = HEAD_FILL

    rows = {name: 5 + i for i, name in enumerate(
        ["granted", "active", "unused", "utilization", "risk", "accounts",
         "critical", "high", "medium", "low", "flags"])}
    labels = {
        "granted": "Privileges granted", "active": "In active use",
        "unused": "Unused (stale or never used)", "utilization": "Utilization",
        "risk": "Risk points", "accounts": "Accounts", "critical": "CRITICAL accounts",
        "high": "HIGH accounts", "medium": "MEDIUM accounts", "low": "LOW accounts",
        "flags": "Account flags raised",
    }
    formats = {"utilization": "0.0%"}

    def formula(key, c):
        r = rows
        return {
            "granted": f"=COUNTIFS({p_snap},{c}$4)",
            "active": f'=COUNTIFS({p_snap},{c}$4,{p_status},"active")',
            "unused": f"={c}{r['granted']}-{c}{r['active']}",
            "utilization": f"=IF({c}{r['granted']}=0,0,{c}{r['active']}/{c}{r['granted']})",
            "risk": f"=SUMIFS({p_risk},{p_snap},{c}$4)",
            "accounts": f"=COUNTIFS({a_snap},{c}$4)",
            "critical": f'=COUNTIFS({a_snap},{c}$4,{a_tier},"CRITICAL")',
            "high": f'=COUNTIFS({a_snap},{c}$4,{a_tier},"HIGH")',
            "medium": f'=COUNTIFS({a_snap},{c}$4,{a_tier},"MEDIUM")',
            "low": f'=COUNTIFS({a_snap},{c}$4,{a_tier},"LOW")',
            "flags": f"=COUNTIFS({f_snap},{c}$4)",
        }[key]

    for key, r in rows.items():
        summary.cell(row=r, column=1, value=labels[key])
        if key in ("critical", "high", "medium", "low"):
            summary.cell(row=r, column=1).alignment = Alignment(indent=1)
        for c in ("B", "C"):
            summary[f"{c}{r}"] = formula(key, c)
        summary[f"D{r}"] = f"=C{r}-B{r}"
        if key != "utilization":
            summary[f"E{r}"] = f'=IF(B{r}=0,"",D{r}/B{r})'
        number = formats.get(key, "#,##0")
        for c in ("B", "C", "D"):
            summary[f"{c}{r}"].number_format = number
        summary[f"E{r}"].number_format = "0.0%"
        for c in "ABCDE":
            summary[f"{c}{r}"].font = Font(name=FONT, size=10, bold=(key == "risk"))

    # risk points by department
    dept_title_row = rows["flags"] + 3
    dept_head_row = dept_title_row + 1
    summary.cell(row=dept_title_row, column=1, value="Risk points by department").font = \
        Font(name=FONT, bold=True, size=11)
    for c, text in enumerate(["Department", "before", "after", "Change"], start=1):
        cell = summary.cell(row=dept_head_row, column=c, value=text)
        cell.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        cell.fill = HEAD_FILL
    depts = sorted({r[acc_h.index("department")] for r in acc_r})
    first = dept_head_row + 1
    for i, dept in enumerate(depts):
        r = first + i
        summary.cell(row=r, column=1, value=dept)
        for c in ("B", "C"):
            summary[f"{c}{r}"] = f"=SUMIFS({a_risk},{a_snap},{c}${dept_head_row},{a_dept},$A{r})"
        summary[f"D{r}"] = f"=C{r}-B{r}"
        for c in "ABCD":
            summary[f"{c}{r}"].font = Font(name=FONT, size=10)
            if c != "A":
                summary[f"{c}{r}"].number_format = "#,##0"
    last = first + len(depts) - 1
    total = last + 1
    summary.cell(row=total, column=1, value="Total")
    for c in ("B", "C", "D"):
        summary[f"{c}{total}"] = f"=SUM({c}{first}:{c}{last})"
        summary[f"{c}{total}"].number_format = "#,##0"
    for c in "ABCD":
        summary[f"{c}{total}"].font = Font(name=FONT, size=10, bold=True)

    summary.column_dimensions["A"].width = 32
    for c in "BCDE":
        summary.column_dimensions[c].width = 13

    # charts
    tiers = BarChart()
    tiers.type = "col"
    for column in (2, 3):
        values = Reference(summary, min_col=column, min_row=rows["critical"], max_row=rows["low"])
        tiers.series.append(Series(values, title=summary.cell(row=4, column=column).value))
    tiers.set_categories(Reference(summary, min_col=1, min_row=rows["critical"], max_row=rows["low"]))
    style_chart(tiers, "Accounts by risk tier", "Risk tier", "Accounts")
    summary.add_chart(tiers, "G3")

    depts_chart = BarChart()
    depts_chart.type = "col"
    depts_chart.add_data(Reference(summary, min_col=2, max_col=3, min_row=dept_head_row, max_row=last),
                         titles_from_data=True)
    depts_chart.set_categories(Reference(summary, min_col=1, min_row=first, max_row=last))
    style_chart(depts_chart, "Risk points by department", "Department", "Risk points")
    summary.add_chart(depts_chart, "G21")

    # ---------------- Roles: small table and chart ----------------
    r_snap = span("Roles", rol_h, "snapshot", rol_r)
    r_src = span("Roles", rol_h, "source", rol_r)
    r_risk = span("Roles", rol_h, "risk_points", rol_r)
    base = len(rol_h) + 2   # leave one empty column after the data
    start_col = base
    ws_rol.cell(row=1, column=start_col, value="source")
    ws_rol.cell(row=1, column=start_col + 1, value="before")
    ws_rol.cell(row=1, column=start_col + 2, value="after")
    for c in range(start_col, start_col + 3):
        cell = ws_rol.cell(row=1, column=c)
        cell.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        cell.fill = HEAD_FILL
    sources = sorted({r[rol_h.index("source")] for r in rol_r})
    for i, source in enumerate(sources):
        r = 2 + i
        ws_rol.cell(row=r, column=start_col, value=source).font = Font(name=FONT, size=10)
        src_ref = f"${get_column_letter(start_col)}{r}"
        for offset in (1, 2):
            head = f"{get_column_letter(start_col + offset)}$1"
            cell = ws_rol.cell(row=r, column=start_col + offset,
                               value=f"=SUMIFS({r_risk},{r_snap},{head},{r_src},{src_ref})")
            cell.number_format = "#,##0"
            cell.font = Font(name=FONT, size=10)
    for c in range(start_col, start_col + 3):
        ws_rol.column_dimensions[get_column_letter(c)].width = 22 if c == start_col else 12
    roles_chart = BarChart()
    roles_chart.type = "bar"
    roles_chart.add_data(Reference(ws_rol, min_col=start_col + 1, max_col=start_col + 2,
                                   min_row=1, max_row=1 + len(sources)), titles_from_data=True)
    roles_chart.set_categories(Reference(ws_rol, min_col=start_col, min_row=2, max_row=1 + len(sources)))
    style_chart(roles_chart, "Risk points by source", "Source", "Risk points")
    ws_rol.add_chart(roles_chart, f"{get_column_letter(start_col)}{len(sources) + 4}")

    # ---------------- Checks ----------------
    checks = wb.create_sheet("Checks")
    for c, text in enumerate(["Metric", "SQL before", "SQL after", "Workbook before",
                              "Workbook after", "Result"], start=1):
        cell = checks.cell(row=1, column=c, value=text)
        cell.font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        cell.fill = HEAD_FILL
    sql_by_snapshot = {row[0]: dict(zip(sum_h, row)) for row in sum_r}
    mapping = [
        ("granted", "privileges_granted", 1), ("active", "privileges_active", 1),
        ("unused", "privileges_unused", 1), ("utilization", "utilization_pct", 100),
        ("risk", "risk_points", 1), ("accounts", "accounts", 1),
        ("critical", "accounts_critical", 1), ("high", "accounts_high", 1),
        ("medium", "accounts_medium", 1), ("low", "accounts_low", 1), ("flags", "flags", 1),
    ]
    for i, (key, column, scale) in enumerate(mapping):
        r = 2 + i
        checks.cell(row=r, column=1, value=labels[key])
        checks.cell(row=r, column=2, value=sql_by_snapshot["before"][column])
        checks.cell(row=r, column=3, value=sql_by_snapshot["after"][column])
        mult = "*100" if scale == 100 else ""
        checks.cell(row=r, column=4, value=f"=Summary!B{rows[key]}{mult}")
        checks.cell(row=r, column=5, value=f"=Summary!C{rows[key]}{mult}")
        checks.cell(row=r, column=6,
                    value=f'=IF(AND(ABS(D{r}-B{r})<0.05,ABS(E{r}-C{r})<0.05),"OK","CHECK")')
        for c in range(1, 7):
            checks.cell(row=r, column=c).font = Font(name=FONT, size=10)
        for c in (2, 3, 4, 5):
            checks.cell(row=r, column=c).number_format = "#,##0.0" if scale == 100 else "#,##0"
    end = 1 + len(mapping)
    checks.cell(row=end + 2, column=1, value="Overall")
    checks.cell(row=end + 2, column=2,
                value=f'=IF(COUNTIF(F2:F{end},"OK")=ROWS(F2:F{end}),"All reconciled","CHECK")')
    for c in (1, 2):
        checks.cell(row=end + 2, column=c).font = Font(name=FONT, size=10, bold=True)
    checks.cell(row=end + 4, column=1,
                value="SQL columns come from exports/reports/summary.csv; utilization is compared as a percentage.")
    checks.cell(row=end + 4, column=1).font = Font(name=FONT, italic=True, size=9)
    checks.column_dimensions["A"].width = 32
    for c in "BCDEF":
        checks.column_dimensions[c].width = 16
    checks.conditional_formatting.add(
        f"F2:F{end}", CellIsRule(operator="equal", formula=['"OK"'], fill=GREEN))
    checks.conditional_formatting.add(
        f"F2:F{end}", CellIsRule(operator="equal", formula=['"CHECK"'], fill=RED))

    # ---------------- About ----------------
    about = wb.create_sheet("About")
    lines = [
        ("Least-Privilege Gap Analyzer: report workbook", True),
        ("Built by scripts/build_workbook.py from the CSV files in exports/reports/ (made by sql/10_export_reports.sql).", False),
        ("Data is simulated: a fake company database with deliberately planted privilege problems.", False),
        ("", False),
        ("Assumptions", True),
        ("Risk points = table sensitivity (1 to 5) x privilege weight (SELECT 1, INSERT 3, UPDATE 3, DELETE 5) x days unused.", False),
        ("Days unused: 0 if the privilege is in active use, days since last use if stale (over 90 days), 180 if never used.", False),
        ("Risk tiers are percentile-based, so they are relative to the other accounts. Compare risk points, not tier counts, between snapshots.", False),
        ("'before' is the lab as built; 'after' is the same lab with the automatic actions of the remediation plan applied.", False),
        ("", False),
        ("Rebuild", True),
        ("Re-run the SQL pipeline, then: python scripts/build_workbook.py", False),
    ]
    for i, (text, bold) in enumerate(lines, start=1):
        cell = about.cell(row=i, column=1, value=text)
        cell.font = Font(name=FONT, bold=bold, size=12 if i == 1 else 10)
    about.column_dimensions["A"].width = 120

    wb.calculation = CalcProperties(fullCalcOnLoad=True)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    wb.save(OUT)
    print(f"Wrote {OUT}")


if __name__ == "__main__":
    main()
