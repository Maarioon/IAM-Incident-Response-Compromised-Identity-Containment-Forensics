"""Command line entry point. boto3 is imported lazily so unit tests never need it."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import sys

from . import containment, forensics, recovery


def _iam():
    import boto3  # noqa: PLC0415

    return boto3.client("iam")


def _write(evidence_dir: str, name: str, record: dict) -> str:
    p = pathlib.Path(evidence_dir)
    p.mkdir(parents=True, exist_ok=True)
    f = p / f"{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{name}.json"
    f.write_text(json.dumps(record, indent=2, default=str))
    return str(f)


def main(argv=None, iam=None) -> int:
    ap = argparse.ArgumentParser(prog="ir")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("contain"); c.add_argument("--user", required=True); c.add_argument("--key", required=True)
    c.add_argument("--evidence", default="evidence")
    a = sub.add_parser("audit"); a.add_argument("--user", required=True)
    r = sub.add_parser("recover"); r.add_argument("--user", required=True); r.add_argument("--policy", required=True)
    r.add_argument("--evidence", default="evidence")
    args = ap.parse_args(argv)
    iam = iam or _iam()

    if args.cmd == "contain":
        rec = containment.contain(iam, args.user, args.key)
        print("\n".join(rec["actions"]))
        print("evidence:", _write(args.evidence, "containment", rec))
    elif args.cmd == "audit":
        keys = [k["AccessKeyId"] for k in iam.list_access_keys(UserName=args.user)["AccessKeyMetadata"]]
        print(json.dumps(forensics.last_used_summary(iam, keys), indent=2))
        iam.generate_credential_report()
        rows = forensics.parse_report(iam.get_credential_report()["Content"].decode())
        for f in forensics.credential_findings(rows, dt.datetime.now(dt.timezone.utc)):
            print(f"{f['severity']:<8} {f['user']}: {f['issue']}")
    else:
        policy = json.loads(pathlib.Path(args.policy).read_text())
        rec = recovery.recover(iam, args.user, policy)
        print("\n".join(rec["actions"]))
        print("evidence:", _write(args.evidence, "recovery", rec))
    return 0


if __name__ == "__main__":
    sys.exit(main())
