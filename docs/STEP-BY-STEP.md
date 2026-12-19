# IAM Incident Response: Compromised Identity Containment & Forensics: step-by-step guide

> Follow this document from top to bottom and you will have the whole project running on your own machine, understand every moving part, and know exactly what to change to build your own version. Commands are given for **Windows PowerShell** and for **macOS / Linux (bash)** wherever they differ.

## Contents

1. [What you are building](#what-you-are-building)
2. [Prerequisites](#prerequisites)
3. [Get the code](#get-the-code)
4. [Project map: what every file is for](#project-map-what-every-file-is-for)
5. [Set up your local environment](#set-up-your-local-environment)
6. [Build and understand it, step by step](#build-and-understand-it-step-by-step)
7. [Verify it works](#verify-it-works)
8. [How the CI pipeline protects you](#how-the-ci-pipeline-protects-you)
9. [Make it your own](#make-it-your-own)
10. [Troubleshooting](#troubleshooting)
11. [Clean up](#clean-up)
12. [Further reading](#further-reading)

## What you are building

A scripted playbook for the "leaked access key" incident: contain the identity without deleting it, assess the blast radius, and recover under least privilege. Every step is a small function you can run, test and audit.

**The problem it solves.** When an `AKIA...` key lands in a public repo, the panic response is to delete the IAM user. That destroys the attached policies, tags and group history that forensics needs, and breaks every workload using the identity. The correct order is **Contain -> Audit -> Remediate**, and it must be repeatable under stress.

![Architecture](architecture.svg)

*Figure 1: the architecture you will assemble. The same diagram, with a written walkthrough of every box and arrow, is in [architecture.md](architecture.md).*

| | |
|---|---|
| Difficulty | Beginner-friendly |
| Time to reproduce | 1 to 2 hours |
| What you need | Git, Python 3.11+ |
| Cloud cost | Nothing. Everything runs locally. |

**How much has been verified.** The unit tests pass (7 tests on the last run). Anything not listed here is a design described in the documentation rather than something measured.

## Prerequisites

Install each tool below, then run its check command. Every check should print a version number rather than an error.

| Tool | Windows (PowerShell) | macOS (Homebrew) | Check |
|---|---|---|---|
| Git | `winget install --id Git.Git -e` | `brew install git` | `git --version` |
| Python 3.12+ | `winget install --id Python.Python.3.12 -e` | `brew install python@3.12` | `python --version` |

On Linux use your package manager (`apt`, `dnf`, ...) or the vendor's download page for the same tools.

## Get the code

```bash
git clone https://github.com/Maarioon/IAM-Incident-Response-Compromised-Identity-Containment-Forensics.git
cd IAM-Incident-Response-Compromised-Identity-Containment-Forensics
```
Look around before you run anything:

```bash
ls            # macOS / Linux
dir           # Windows
```
## Project map: what every file is for

| Path | What it is |
|---|---|
| `.editorconfig` | Editor formatting rules |
| `.github/workflows/ci.yml` | GitHub Actions pipeline (lint, test, validate on every push and pull request) |
| `.gitignore` | Files Git must never track (virtualenvs, state, secrets) |
| `LICENSE` | MIT license |
| `README.md` | Project overview |
| `conftest.py` | pytest configuration so tests can import the project from the repo root |
| `docs/architecture.md` | Documentation |
| `docs/architecture.svg` | Architecture diagram (vector) |
| `docs/runbook.md` | Documentation |
| `ir/__init__.py` | Package marker |
| `ir/cli.py` | Command line entry point. |
| `ir/containment.py` | Containment: deactivate, do not delete. |
| `ir/forensics.py` | Forensics: credential-report analysis and blast-radius (unused permission) assessment. |
| `ir/recovery.py` | Recovery: least-privilege replacement, single fresh key, lift quarantine. |
| `lab/setup_breached_identity.sh` | Shell script: LAB ONLY. Creates the breached identity from the exercise in a disposable account. |
| `lab/teardown.sh` | Shell script |
| `policies/least-privilege-ci.json` | JSON data or policy document |
| `policies/quarantine.json` | JSON data or policy document |
| `policies/simulator-cases.json` | JSON data or policy document |
| `requirements-dev.txt` | Python dependencies |
| `tests/__init__.py` | Package marker |
| `tests/fake_iam.py` | Unit tests (0 test functions) |
| `tests/test_ir.py` | Unit tests (7 test functions) |
| `docs/screenshots/*.png` | 5 screenshots of the working system (account identifiers are blurred) |

## Set up your local environment

**Step 1. Create an isolated Python environment** so this project's packages do not mix with anything else on your machine.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```
If PowerShell refuses to run the script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and retry.

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```
Your prompt now starts with `(.venv)`. Everything you install from here stays inside this folder.

**Step 2. Install the dependencies.**

```bash
pip install -r requirements-dev.txt
```
`requirements-dev.txt` lists exactly what is needed:

```text
pytest>=8
```
**Step 3. Run the tests.** This is the quickest way to prove your environment is correct.

```bash
python -m pytest -v
```
What you should see: every test line ending in `PASSED`, and a final summary like:

```text
7 passed, 1 warning in 0.21s
```
## Build and understand it, step by step

This is the heart of the guide. Each step explains **what** you are building, **why** it is designed that way, and shows the real code from this repository so you can copy the approach for your own project.

### Step 1. Contain: set the exposed key Inactive (not deleted) and attach an inline explicit-Deny...

**What and why.** **Contain**: set the exposed key `Inactive` (not deleted) and attach an inline explicit-Deny policy; an explicit deny overrides every group and managed policy.

**Status of this step.** This repository documents the step as part of the design, but does not ship a separate source file for it. To build it yourself: write the smallest module or script that does exactly this one job, give it a unit test in `tests/` that fails first, then connect it to the neighbouring steps using the data shapes shown in the surrounding code.

### Step 2. Audit: read Access Advisor (service last-accessed) to find used vs.

**What and why.** **Audit**: read Access Advisor (service last-accessed) to find used vs. unused permission, `GetAccessKeyLastUsed` for the exact time/region/service of the last call, and the IAM credential report for key age and MFA across the account.

**Status of this step.** This repository documents the step as part of the design, but does not ship a separate source file for it. To build it yourself: write the smallest module or script that does exactly this one job, give it a unit test in `tests/` that fails first, then connect it to the neighbouring steps using the data shapes shown in the surrounding code.

### Step 3. Remediate: remove wildcard policies, require MFA, issue one fresh key, lift the...

**What and why.** **Remediate**: remove wildcard policies, require MFA, issue one fresh key, lift the quarantine, then prove with the Policy Simulator that only the intended actions work.

**Status of this step.** This repository documents the step as part of the design, but does not ship a separate source file for it. To build it yourself: write the smallest module or script that does exactly this one job, give it a unit test in `tests/` that fails first, then connect it to the neighbouring steps using the data shapes shown in the surrounding code.

### Step 4. Every action writes a JSON evidence record (who, what, when, previous state) so the...

**What and why.** Every action writes a JSON evidence record (who, what, when, previous state) so the incident timeline is reconstructable.

**Status of this step.** This repository documents the step as part of the design, but does not ship a separate source file for it. To build it yourself: write the smallest module or script that does exactly this one job, give it a unit test in `tests/` that fails first, then connect it to the neighbouring steps using the data shapes shown in the surrounding code.

### Step 5. Supporting files that wire the pieces together

**What and why.** Supporting files that wire the pieces together

**Files for this step:** `ir/cli.py`, `ir/containment.py`, `ir/forensics.py`, `ir/recovery.py`, `lab/setup_breached_identity.sh`, `lab/teardown.sh`

`ir/cli.py` explained: Command line entry point. boto3 is imported lazily so unit tests never need it.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `_iam` | def | `()` | see source |
| `_write` | def | `(evidence_dir: str, name: str, record: dict) -> str` | see source |
| `main` | def | `(argv=None, iam=None) -> int` | see source |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `_iam` (line 14)
  - **Calls** `client`
  - **Returns** `boto3.client('iam')`
- `_write` (line 20)
  - **Takes** `evidence_dir` (`str`), `name` (`str`), `record` (`dict`)
  - **Calls** `Path`, `mkdir`, `write_text`, `dumps`, `now`
  - **Returns** `str(f)`
- `main` (line 28)
  - **Takes** `argv`, `iam`
  - **Decides on** `args.cmd == 'contain'`; `args.cmd == 'audit'`
  - **Calls** `ArgumentParser`, `add_subparsers`, `add_parser`, `add_argument`, `parse_args`, `_iam`, `contain`, `print`
  - **Returns** `0`

<details>
<summary><code>ir/cli.py</code> (59 lines) &mdash; click to read the full file</summary>

```python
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
```

</details>

`ir/containment.py` explained: Containment: deactivate, do not delete. Works with any object exposing the boto3 IAM client methods.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `ContainmentError` | class | `(RuntimeError)` | see source |
| `snapshot` | def | `(iam, user: str) -> dict` | see source |
| `contain` | def | `(iam, user: str, key_id: str, now: dt.datetime | None=None) -> dict` | Deactivate one key and attach the explicit-deny quarantine policy. Raises: `ContainmentError(f'{key_id} does not belong to {user}; refusing to act')` |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `snapshot` (line 18)
  - **Takes** `iam`, `user` (`str`)
  - **Calls** `list_access_keys`, `list_user_policies`, `get_access_key_last_used`, `list_groups_for_user`
  - **Returns** `{'user': user, 'keys': out, 'inline_policies': iam.list_user_policies(`
- `contain` (line 36): Deactivate one key and attach the explicit-deny quarantine policy. Idempotent.
  - **Takes** `iam`, `user` (`str`), `key_id` (`str`), `now` (`dt.datetime | None`)
  - **Decides on** `key_id not in {k['AccessKeyId'] for k in before['keys']}`; `status != 'Inactive'`; `QUARANTINE_NAME not in before['inline_policies']`
  - **Calls** `snapshot`, `next`, `ContainmentError`, `update_access_key`, `put_user_policy`, `isoformat`, `dumps`, `now`
  - **Returns** `{'phase': 'containment', 'at': (now or dt.datetime.now(dt.timezone.utc`
  - **Raises** `ContainmentError(f'{key_id} does not belong to {user}; refusing to act')`

<details>
<summary><code>ir/containment.py</code> (54 lines) &mdash; click to read the full file</summary>

```python
"""Containment: deactivate, do not delete. Works with any object exposing the boto3 IAM client methods."""
from __future__ import annotations

import datetime as dt
import json

QUARANTINE_NAME = "Deny-All-Quarantine"
QUARANTINE_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "QuarantineDenyAll", "Effect": "Deny", "Action": "*", "Resource": "*"}],
}


class ContainmentError(RuntimeError):
    pass


def snapshot(iam, user: str) -> dict:
    keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
    out = []
    for k in keys:
        last = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get("AccessKeyLastUsed", {})
        out.append({
            "AccessKeyId": k["AccessKeyId"], "Status": k["Status"], "CreateDate": str(k.get("CreateDate", "")),
            "LastUsedDate": str(last.get("LastUsedDate", "")), "LastUsedService": last.get("ServiceName", ""),
            "LastUsedRegion": last.get("Region", ""),
        })
    return {
        "user": user,
        "keys": out,
        "inline_policies": iam.list_user_policies(UserName=user)["PolicyNames"],
        "groups": [g["GroupName"] for g in iam.list_groups_for_user(UserName=user)["Groups"]],
    }


def contain(iam, user: str, key_id: str, now: dt.datetime | None = None) -> dict:
    """Deactivate one key and attach the explicit-deny quarantine policy. Idempotent."""
    before = snapshot(iam, user)
    if key_id not in {k["AccessKeyId"] for k in before["keys"]}:
        raise ContainmentError(f"{key_id} does not belong to {user}; refusing to act")
    actions = []
    status = next(k["Status"] for k in before["keys"] if k["AccessKeyId"] == key_id)
    if status != "Inactive":
        iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")
        actions.append(f"key {key_id} Active -> Inactive")
    if QUARANTINE_NAME not in before["inline_policies"]:
        iam.put_user_policy(UserName=user, PolicyName=QUARANTINE_NAME, PolicyDocument=json.dumps(QUARANTINE_DOC))
        actions.append(f"attached inline policy {QUARANTINE_NAME}")
    return {
        "phase": "containment",
        "at": (now or dt.datetime.now(dt.timezone.utc)).isoformat(),
        "user": user, "key": key_id, "actions": actions or ["no change (already contained)"],
        "before": before,
    }
```

</details>

`ir/forensics.py` explained: Forensics: credential-report analysis and blast-radius (unused permission) assessment.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `parse_report` | def | `(csv_text: str) -> list[dict]` | see source |
| `_age_days` | def | `(ts: str, now: dt.datetime) -> int | None` | see source |
| `credential_findings` | def | `(rows: list[dict], now: dt.datetime, max_key_age: int=90) -> list[dict]` | see source |
| `blast_radius` | def | `(access_advisor: list[dict]) -> dict` | access_advisor: [{"ServiceNamespace": "s3", "LastAuthenticated": datetime|None}, ...] |
| `last_used_summary` | def | `(iam, key_ids: list[str]) -> list[dict]` | see source |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `parse_report` (line 9)
  - **Takes** `csv_text` (`str`)
  - **Calls** `DictReader`, `StringIO`
  - **Returns** `list(csv.DictReader(io.StringIO(csv_text)))`
- `_age_days` (line 13)
  - **Takes** `ts` (`str`), `now` (`dt.datetime`)
  - **Decides on** `not ts or ts in ('N/A', 'no_information', 'not_supported')`
  - **Calls** `fromisoformat`, `replace`
  - **Returns** `(now - dt.datetime.fromisoformat(ts.replace('Z', '+00:00'))).days`; `None`
- `credential_findings` (line 19)
  - **Takes** `rows` (`list[dict]`), `now` (`dt.datetime`), `max_key_age` (`int`)
  - **Decides on** `user == '<root_account>'`; `r.get('password_enabled') == 'true' and r.get('mfa_active') != 'true'`; `r.get('mfa_active') != 'true'`; `r.get(f'access_key_{n}_active') == 'true'`
  - **Calls** `_age_days`, `index`
  - **Returns** `sorted(findings, key=lambda f: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].i`
- `blast_radius` (line 38): access_advisor: [{"ServiceNamespace": "s3", "LastAuthenticated": datetime|None}, ...]
  - **Takes** `access_advisor` (`list[dict]`)
  - **Calls** `round`
  - **Returns** `{'used': used, 'unused': unused, 'unused_pct': round(100 * len(unused)`
- `last_used_summary` (line 46)
  - **Takes** `iam`, `key_ids` (`list[str]`)
  - **Calls** `get_access_key_last_used`
  - **Returns** `out`

<details>
<summary><code>ir/forensics.py</code> (52 lines) &mdash; click to read the full file</summary>

```python
"""Forensics: credential-report analysis and blast-radius (unused permission) assessment."""
from __future__ import annotations

import csv
import datetime as dt
import io


def parse_report(csv_text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(csv_text)))


def _age_days(ts: str, now: dt.datetime) -> int | None:
    if not ts or ts in ("N/A", "no_information", "not_supported"):
        return None
    return (now - dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))).days


def credential_findings(rows: list[dict], now: dt.datetime, max_key_age: int = 90) -> list[dict]:
    findings = []
    for r in rows:
        user = r["user"]
        if user == "<root_account>":
            if r.get("mfa_active") != "true":
                findings.append({"user": user, "severity": "CRITICAL", "issue": "root account without MFA"})
            continue
        if r.get("password_enabled") == "true" and r.get("mfa_active") != "true":
            findings.append({"user": user, "severity": "HIGH", "issue": "console password without MFA"})
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") == "true":
                age = _age_days(r.get(f"access_key_{n}_last_rotated", ""), now)
                if age is not None and age > max_key_age:
                    findings.append({"user": user, "severity": "MEDIUM",
                                     "issue": f"access key {n} not rotated for {age} days"})
    return sorted(findings, key=lambda f: ["CRITICAL", "HIGH", "MEDIUM", "LOW"].index(f["severity"]))


def blast_radius(access_advisor: list[dict]) -> dict:
    """access_advisor: [{"ServiceNamespace": "s3", "LastAuthenticated": datetime|None}, ...]"""
    used = sorted(s["ServiceNamespace"] for s in access_advisor if s.get("LastAuthenticated"))
    unused = sorted(s["ServiceNamespace"] for s in access_advisor if not s.get("LastAuthenticated"))
    total = len(access_advisor) or 1
    return {"used": used, "unused": unused, "unused_pct": round(100 * len(unused) / total, 1)}


def last_used_summary(iam, key_ids: list[str]) -> list[dict]:
    out = []
    for k in key_ids:
        lu = iam.get_access_key_last_used(AccessKeyId=k).get("AccessKeyLastUsed", {})
        out.append({"key": k, "when": str(lu.get("LastUsedDate", "never")),
                    "service": lu.get("ServiceName", "N/A"), "region": lu.get("Region", "N/A")})
    return out
```

</details>

`ir/recovery.py` explained: Recovery: least-privilege replacement, single fresh key, lift quarantine.

| Name | Kind | Signature | Notes |
|---|---|---|---|
| `broad_inline_policies` | def | `(iam, user: str) -> list[str]` | see source |
| `recover` | def | `(iam, user: str, replacement_policy: dict, new_policy_name: str='CI-Least-Privilege') -> dict` | Order matters: replace permissions first, rotate keys, and lift the quarantine last. |

**Reading guide.** Read the code in this order; each entry says what the function takes, what it decides, what it calls and what it gives back, so you can follow the logic before reading the lines.

- `broad_inline_policies` (line 11)
  - **Takes** `iam`, `user` (`str`)
  - **Decides on** `name == QUARANTINE_NAME`; `isinstance(doc, str)`; `st.get('Effect') == 'Allow' and BROAD_ACTIONS & set(acts)`
  - **Calls** `list_user_policies`, `get_user_policy`, `loads`
  - **Returns** `bad`
- `recover` (line 28): Order matters: replace permissions first, rotate keys, and lift the quarantine last.
  - **Takes** `iam`, `user` (`str`), `replacement_policy` (`dict`), `new_policy_name` (`str`)
  - **Calls** `broad_inline_policies`, `put_user_policy`, `delete_user_policy`, `list_access_keys`, `delete_access_key`, `create_access_key`, `dumps`
  - **Returns** `{'phase': 'recovery', 'user': user, 'actions': actions, 'new_key_id': `

<details>
<summary><code>ir/recovery.py</code> (45 lines) &mdash; click to read the full file</summary>

```python
"""Recovery: least-privilege replacement, single fresh key, lift quarantine."""
from __future__ import annotations

import json

from .containment import QUARANTINE_NAME

BROAD_ACTIONS = {"*", "iam:*", "ec2:*", "s3:*"}


def broad_inline_policies(iam, user: str) -> list[str]:
    bad = []
    for name in iam.list_user_policies(UserName=user)["PolicyNames"]:
        if name == QUARANTINE_NAME:
            continue
        doc = iam.get_user_policy(UserName=user, PolicyName=name)["PolicyDocument"]
        if isinstance(doc, str):
            doc = json.loads(doc)
        for st in doc.get("Statement", []):
            acts = st.get("Action", [])
            acts = [acts] if isinstance(acts, str) else acts
            if st.get("Effect") == "Allow" and BROAD_ACTIONS & set(acts):
                bad.append(name)
                break
    return bad


def recover(iam, user: str, replacement_policy: dict, new_policy_name: str = "CI-Least-Privilege") -> dict:
    """Order matters: replace permissions first, rotate keys, and lift the quarantine last."""
    actions = []
    for name in broad_inline_policies(iam, user):
        iam.delete_user_policy(UserName=user, PolicyName=name)
        actions.append(f"removed broad inline policy {name}")
    iam.put_user_policy(UserName=user, PolicyName=new_policy_name, PolicyDocument=json.dumps(replacement_policy))
    actions.append(f"attached least-privilege policy {new_policy_name}")

    for k in iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
        iam.delete_access_key(UserName=user, AccessKeyId=k["AccessKeyId"])
        actions.append(f"deleted old key {k['AccessKeyId']}")
    new = iam.create_access_key(UserName=user)["AccessKey"]
    actions.append(f"issued new key {new['AccessKeyId']} (secret shown once, not logged)")

    iam.delete_user_policy(UserName=user, PolicyName=QUARANTINE_NAME)
    actions.append("lifted quarantine policy")
    return {"phase": "recovery", "user": user, "actions": actions, "new_key_id": new["AccessKeyId"]}
```

</details>

<details>
<summary><code>lab/setup_breached_identity.sh</code> (13 lines) &mdash; click to read the full file</summary>

```bash
#!/usr/bin/env bash
# LAB ONLY. Creates the breached identity from the exercise in a disposable account.
set -euo pipefail
USER=ci-deploy-bot
aws iam create-group --group-name Ops-Support-Group >/dev/null 2>&1 || true
aws iam attach-group-policy --group-name Ops-Support-Group --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam create-user --user-name "$USER"
aws iam add-user-to-group --user-name "$USER" --group-name Ops-Support-Group
aws iam put-user-policy --user-name "$USER" --policy-name Legacy-Bot-Wildcard --policy-document '{
  "Version":"2012-10-17","Statement":[{"Sid":"OverlyBroadBotPermissions","Effect":"Allow","Action":["iam:*","ec2:*"],"Resource":"*"}]}'
echo "creating two keys (printed once; store them only in your password manager for the drill)"
aws iam create-access-key --user-name "$USER"
aws iam create-access-key --user-name "$USER"
```

</details>

<details>
<summary><code>lab/teardown.sh</code> (13 lines) &mdash; click to read the full file</summary>

```bash
#!/usr/bin/env bash
set -uo pipefail
USER=ci-deploy-bot
for k in $(aws iam list-access-keys --user-name "$USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
  aws iam delete-access-key --user-name "$USER" --access-key-id "$k"
done
for p in $(aws iam list-user-policies --user-name "$USER" --query 'PolicyNames[]' --output text); do
  aws iam delete-user-policy --user-name "$USER" --policy-name "$p"
done
aws iam remove-user-from-group --user-name "$USER" --group-name Ops-Support-Group
aws iam delete-user --user-name "$USER"
aws iam detach-group-policy --group-name Ops-Support-Group --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam delete-group --group-name Ops-Support-Group
```

</details>

**Checkpoint 5.** Run `python -m pytest -v` again; the tests that exercise these files must still pass. If a test fails, the failure message names the exact function and the expected value.

### Running the code directly

These modules have a command-line entry point. Run each with `--help` first to see its options (modules without argparse will simply run):

```bash
python -m ir.cli --help
```

## Verify it works

The tests are the executable specification of the behaviour. Run them all, then one file or one test while you work:

```bash
python -m pytest -v
python -m pytest tests/ -k <word-in-test-name> -v
```
| Test file | Test | What it proves |
|---|---|---|
| `tests/test_ir.py` | `test_contain_deactivates_and_quarantines_without_deleting` | Contain deactivates and quarantines without deleting. |
| `tests/test_ir.py` | `test_contain_is_idempotent` | Contain is idempotent. |
| `tests/test_ir.py` | `test_contain_refuses_foreign_key` | Contain refuses foreign key. |
| `tests/test_ir.py` | `test_credential_findings_sorted_by_severity` | Credential findings sorted by severity. |
| `tests/test_ir.py` | `test_blast_radius` | Blast radius. |
| `tests/test_ir.py` | `test_recovery_order_and_result` | Recovery order and result. |
| `tests/test_ir.py` | `test_cli_contain_writes_evidence` | Cli contain writes evidence. |

To see that a test genuinely protects behaviour, break the code on purpose (for example change a threshold constant), run the tests, watch the matching test fail with a clear message, then undo the change.

**Further checks suggested by the project:**

- `python -m pytest` runs the containment, forensics and recovery logic against an in-memory fake IAM.
- After `contain`: calls signed with the leaked key fail, and `iam simulate-principal-policy` reports `explicitDeny` for any action.
- After `recover`: the simulator allows only the actions in `policies/simulator-cases.json` and denies the rest, including `iam:*`.

## How the CI pipeline protects you

`.github/workflows/ci.yml` runs automatically on every push and pull request on GitHub, so nobody can merge code that breaks the checks. Its steps, in order:


Open the **Actions** tab of your fork to watch it run. A red cross means a step failed; click it to read the log, fix the cause locally with the same command, and push again.

<details>
<summary><code>.github/workflows/ci.yml</code> (18 lines) &mdash; click to read the full file</summary>

```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12", cache: pip }
      - run: pip install -r requirements-dev.txt
      - run: python -m pytest -q
```

</details>

## Make it your own

Follow this checklist to turn the project into your own, not a copy of mine:

1. **Fork or copy.** Click *Fork* on GitHub (or `git clone` then delete `.git` and run `git init`) so history starts clean.
2. **Rename identifiers.** Search for the project's resource and package names and replace them with yours: `git grep -n "<old-name>"`.
3. **Swap the inputs.** Replace sample data and config values with your own sources, keeping the data shapes the tests expect.
4. **Change one behaviour at a time.** Write or edit a test first, watch it fail, change the code until it passes.
5. **Keep the tests green.** They are your safety net when you change thresholds, schemas or rules.
6. **Update the diagram** in `docs/architecture.svg` and the notes in `docs/architecture.md` whenever the design changes, so the documentation stays true.
7. **Never commit secrets or account IDs.** Use environment variables or a secret manager; `.gitignore` already excludes common secret files.

### Design decisions you should understand before changing anything

| Challenge | Approach |
|---|---|
| Deleting the user destroys evidence | Contain with Inactive key + explicit Deny; the user, tags and history remain |
| Containing the wrong key | `contain` snapshots every key's status and last-used first, and refuses to act on a key id that does not belong to the user |
| Responder error mid-incident | All steps are idempotent; running `contain` twice is safe and the evidence file records what changed |
| Hidden blast radius | Access Advisor shows what the identity could do but never did; the audit flags that unused permission for removal |
| Other stale credentials | The credential report is scanned account-wide for old keys and users without MFA |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `python` is not recognized | Python not on PATH | Reinstall and tick *Add python.exe to PATH*; or use `py` on Windows |
| `ModuleNotFoundError` when running tests | Virtual environment not active or dependencies not installed | Activate `.venv`, then re-run the install command |
| PowerShell: *running scripts is disabled* | Execution policy | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| `pytest` collects 0 tests | Wrong directory | Run it from the repository root, where `conftest.py` lives |

## Clean up

Leave the Python environment with `deactivate` and delete the `.venv` folder when you no longer need it.

## Further reading

- [pytest documentation](https://docs.pytest.org/)
- [AWS documentation](https://docs.aws.amazon.com/)
- [GitHub Actions documentation](https://docs.github.com/actions)

- Architecture write-up for this repo: [architecture.md](architecture.md)

