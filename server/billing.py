"""Import local FreeSWITCH CDRs and show postpaid totals by SIP account."""
import argparse
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from uuid import UUID


def record(db, cdr):
    if cdr["channel_data"]["direction"].lower() != "inbound":
        return
    fields = cdr["variables"]
    if fields.get("i2phone_provider_call") != "true":
        return
    account = fields.get("sip_auth_username", "")
    if not re.fullmatch(r"i2phone-[0-9]+", account):
        return
    seconds = int(fields["billsec"])
    if seconds == 0:
        return
    rate = int(fields["i2phone_units_per_minute"])
    if not 0 <= rate <= 1000000 or not 0 < seconds < 2**31:
        raise ValueError("invalid duration or tariff")
    # Store the exact numerator. Divide once when displaying the account total.
    db.execute("""INSERT INTO calls VALUES (?, ?, ?, ?, ?)
                  ON CONFLICT(uuid) DO NOTHING""",
               (str(UUID(fields["uuid"])), account, seconds, rate, seconds * rate))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("/var/lib/i2phone-billing/ledger.db"))
    parser.add_argument("--spool", type=Path, help="consume a dedicated mod_json_cdr spool")
    args = parser.parse_args()
    os.umask(0o077)
    with sqlite3.connect(args.db) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS calls
            (uuid TEXT PRIMARY KEY, account TEXT NOT NULL, seconds INTEGER NOT NULL,
             rate INTEGER NOT NULL, cost_sixtieths INTEGER NOT NULL)""")
        if args.spool is None:
            print("account\tcalls\tseconds\tbalance (units)")
            for account, count, seconds, cost in db.execute("""SELECT account, count(*),
                    sum(seconds), sum(cost_sixtieths) FROM calls GROUP BY account ORDER BY account"""):
                print(f"{account}\t{count}\t{seconds}\t{-Decimal(cost) / 60:.4f}")
            return
        errors = False
        for path in args.spool.iterdir():
            if not path.name.endswith(".cdr.json"):
                continue
            try:
                with db:
                    record(db, json.loads(path.read_bytes()))
                path.unlink()  # Only after commit. A replay is safe.
            except (ValueError, TypeError, KeyError, OSError) as exc:
                print(f"CDR pending: {path.name} ({type(exc).__name__})", file=sys.stderr)
                errors = True
        if errors:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
