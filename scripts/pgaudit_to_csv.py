#!/usr/bin/env python3
"""Convert PostgreSQL csvlog files that contain pgAudit entries into the usage log CSV.

Usage, from the repo root:
    python scripts/pgaudit_to_csv.py LOGFILE [LOGFILE ...] [--schema NAME] [--out FILE]

Reads only five things from each audit entry: the time, the user, the client address, the table and
the command (SELECT, INSERT, UPDATE or DELETE). The SQL text in the entry is never copied.
Output columns: event_time, account, client_ip, table_name, action  (the columns of audit.usage_log).
Times are taken as written in the log, so set log_timezone = 'UTC' on the server.
"""
import argparse
import csv
import ipaddress
import sys
from datetime import datetime
from pathlib import Path

LOG_TIME, USER_NAME, DATABASE, CONNECTION_FROM, MESSAGE = 0, 1, 2, 4, 13   # stable csvlog columns
COMMANDS = {"SELECT", "INSERT", "UPDATE", "DELETE"}
OBJECT_TYPES = {"TABLE", "VIEW", "MATERIALIZED VIEW", "FOREIGN TABLE"}
PREFIX = "AUDIT: "


def default_schema():
    settings = Path("config/settings.csv")
    if settings.exists():
        with settings.open(newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                if row.get("key") == "target_schema":
                    return row.get("value")
    return None


def client_ip(connection_from):
    """'127.0.0.1:5432' -> '127.0.0.1'. Local sockets and host names become 0.0.0.0."""
    host = connection_from.rsplit(":", 1)[0] if connection_from and not connection_from.startswith("[") else ""
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        return "0.0.0.0"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+", help="PostgreSQL csvlog file(s)")
    ap.add_argument("--schema", default=default_schema(),
                    help="only keep tables in this schema (default: target_schema from config/settings.csv)")
    ap.add_argument("--database", help="only keep entries from this database")
    ap.add_argument("--out", default="exports/usage_log_pgaudit.csv")
    args = ap.parse_args()
    if not args.schema:
        sys.exit("No schema given and config/settings.csv has no target_schema. Use --schema NAME.")

    csv.field_size_limit(1 << 24)
    kept, skipped = [], {"other schema": 0, "no table (for example SELECT 1)": 0,
                         "command not tracked": 0, "other database": 0, "bad entry": 0}
    lines = audit = 0
    for name in args.logs:
        path = Path(name)
        if not path.exists():
            sys.exit(f"File not found: {path}")
        with path.open(newline="", encoding="utf-8", errors="replace") as handle:
            for row in csv.reader(handle):
                lines += 1
                if len(row) <= MESSAGE or not row[MESSAGE].startswith(PREFIX):
                    continue
                audit += 1
                if args.database and row[DATABASE] != args.database:
                    skipped["other database"] += 1
                    continue
                try:
                    parts = next(csv.reader([row[MESSAGE][len(PREFIX):]]))
                    _, _, _, audit_class, command, object_type, object_name = parts[:7]
                    when = datetime.strptime(row[LOG_TIME][:19], "%Y-%m-%d %H:%M:%S")
                except (ValueError, StopIteration):
                    skipped["bad entry"] += 1
                    continue
                if audit_class not in ("READ", "WRITE") or command not in COMMANDS:
                    skipped["command not tracked"] += 1
                    continue
                if object_type not in OBJECT_TYPES or "." not in object_name:
                    skipped["no table (for example SELECT 1)"] += 1
                    continue
                schema, table = object_name.split(".", 1)
                if schema != args.schema:
                    skipped["other schema"] += 1
                    continue
                if not row[USER_NAME]:
                    skipped["bad entry"] += 1
                    continue
                kept.append((when.strftime("%Y-%m-%d %H:%M:%S"), row[USER_NAME],
                             client_ip(row[CONNECTION_FROM]), table, command))

    kept.sort()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["event_time", "account", "client_ip", "table_name", "action"])
        writer.writerows(kept)

    print(f"Read {lines} log records, {audit} pgAudit entries; kept {len(kept)}; wrote {out}", file=sys.stderr)
    for reason, n in skipped.items():
        if n:
            print(f"  skipped {n}: {reason}", file=sys.stderr)
    if not kept:
        print("  Nothing kept. Check --schema, and that pgaudit.log_relation = on.", file=sys.stderr)


if __name__ == "__main__":
    main()
