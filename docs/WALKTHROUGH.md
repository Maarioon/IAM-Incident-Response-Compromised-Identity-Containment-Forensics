# Hands-on walkthrough: respond to a leaked AWS access key (contain, investigate, recover)

A CI bot's access key has leaked. The bot has wildcard IAM and EC2 permissions. What do you do in the first hour, in what order, and why? This project is a rehearsed playbook as code: three commands (`contain`, `audit`, `recover`) that act safely, leave evidence, and can be run twice without making things worse. You will run the whole drill **offline** against a fake IAM client, then, optionally, against a disposable AWS lab account.

Time: about 90 minutes. Offline part needs only Python 3.11+. The lab part needs an AWS **sandbox** account and the AWS CLI. **Never run the lab scripts in an account that matters.**

---

## The incident, in four phases

| Phase | Goal | Principle |
|---|---|---|
| 1. Contain | Stop the attacker using the key *now* | **Deactivate, never delete**: you need the key's metadata as evidence, and deletion cannot be undone |
| 2. Investigate | Learn what the key was used for and what it *could* have done | Last-used data and unused-permission analysis tell you the blast radius |
| 3. Recover | Replace the over-broad permissions and issue a fresh key | **Order matters**: fix permissions and rotate before lifting the quarantine |
| 4. Learn | Record evidence and fix the root cause | The wildcard policy was the real defect |

---

## Step 1. Install and run the tests

```powershell
git clone https://github.com/Maarioon/IAM-Incident-Response-Compromised-Identity-Containment-Forensics.git
cd IAM-Incident-Response-Compromised-Identity-Containment-Forensics
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest -q
```

The code never imports `boto3` at module level (`ir/cli.py` imports it lazily in `_iam()`), and every function takes the IAM client as a parameter. That lets `tests/fake_iam.py`, a small in-memory fake of the boto3 IAM methods, stand in for AWS. You can rehearse the whole incident with no cloud account.

---

## Step 2. Containment: read it, then run it

`ir/containment.py`:

- `snapshot(iam, user)` records, **before touching anything**, every key (status, creation date, last used date, service and region), the inline policies and the groups. This is the "before" picture for the evidence file.
- `contain(iam, user, key_id)`:
  1. Refuses to act if the key does not belong to that user (`ContainmentError ... refusing to act`): a typo in a key ID in the middle of an incident must not disable somebody else's key.
  2. Sets only the named key `Inactive` (if it is not already).
  3. Attaches an inline policy `Deny-All-Quarantine` (`Effect: Deny, Action: *, Resource: *`) unless already present. An **explicit deny beats every allow**, including permissions inherited from groups, so even the user's other key (and any active session from the leaked one) can do nothing.
  4. Returns an evidence record with the actions taken and the `before` snapshot. If nothing was needed it says `no change (already contained)`: running it twice is safe.

Now run it against the fake. Paste into a Python shell in the repo root:

```python
import sys, tempfile
sys.path.insert(0, "."); sys.path.insert(0, "tests")
from fake_iam import FakeIAM
from ir import cli
iam = FakeIAM(); d = tempfile.mkdtemp()
cli.main(["contain", "--user", "ci-deploy-bot", "--key", "AKIALEAKED", "--evidence", d], iam=iam)
cli.main(["contain", "--user", "ci-deploy-bot", "--key", "AKIALEAKED", "--evidence", d], iam=iam)
```

Real output:

```text
key AKIALEAKED Active -> Inactive
attached inline policy Deny-All-Quarantine
evidence: ...\20261219T031252Z-containment.json
no change (already contained)
evidence: ...\...-containment.json
```

Open the evidence JSON: it has `phase`, `at` (UTC time), `user`, `key`, `actions` and the full `before` snapshot. In a real incident this file goes into the ticket.

Try the safety check: `contain(FakeIAM(), "ci-deploy-bot", "AKIANOTMINE")` raises `ContainmentError: AKIANOTMINE does not belong to ci-deploy-bot; refusing to act`.

---

## Step 3. Investigate: what happened and how bad could it be

`ir/forensics.py` has three tools:

- `last_used_summary(iam, key_ids)`: for each key, when and where it was last used (`when`, `service`, `region`). A key last used from an unexpected region or service is your first clue.
- `credential_findings(rows, now)`: parses the IAM **credential report** and flags the root account without MFA (CRITICAL), console passwords without MFA (HIGH) and active keys unrotated over 90 days (MEDIUM), sorted by severity. This answers "what *else* in the account looks like this?"
- `blast_radius(access_advisor)`: given service-level access data, lists services that were **used** and those **never used**, with `unused_pct`. Example, run for real:

  ```python
  from ir.forensics import blast_radius
  blast_radius([{"ServiceNamespace": "s3",  "LastAuthenticated": 1},
                {"ServiceNamespace": "iam", "LastAuthenticated": None},
                {"ServiceNamespace": "ec2", "LastAuthenticated": None},
                {"ServiceNamespace": "sts", "LastAuthenticated": 1}])
  # {'used': ['s3', 'sts'], 'unused': ['ec2', 'iam'], 'unused_pct': 50.0}
  ```

  The unused services are permissions the bot had and never needed: exactly what an attacker could abuse and what you should remove.

Run the `audit` command against a real account in the lab (Step 6). It prints the key summaries and the credential findings.

CloudTrail is your real source of truth for attacker activity (what API calls, from which IPs). The scripts here deliberately limit themselves to IAM metadata; add a CloudTrail Lake or Athena query for the leaked key ID when you extend the playbook.

---

## Step 4. Recovery: the order is the lesson

`ir/recovery.py` `recover(iam, user, replacement_policy)`:

1. Find **broad inline policies** (an `Allow` with `*`, `iam:*`, `ec2:*` or `s3:*`) with `broad_inline_policies`, skipping the quarantine policy, and delete them.
2. Attach the **least-privilege replacement** from `policies/least-privilege-ci.json`, which allows only `ec2:DescribeInstances`, `ec2:DescribeSecurityGroups`, `sts:GetCallerIdentity`.
3. Delete **all** old keys (both the leaked and the unaffected one, because you cannot be sure which was exposed), then create one new key. The secret is shown once and **never logged** in the evidence.
4. Only now delete the quarantine policy.

Why this order? If you lifted the quarantine first, the leaked key would briefly work with the old wildcard permissions. By the time the deny is gone, the old key no longer exists and the permissions are minimal.

Run it on the same fake object:

```python
cli.main(["recover", "--user", "ci-deploy-bot", "--policy", "policies/least-privilege-ci.json", "--evidence", d], iam=iam)
```

```text
removed broad inline policy Legacy-Bot-Wildcard
attached least-privilege policy CI-Least-Privilege
deleted old key AKIAKEY1
deleted old key AKIALEAKED
issued new key AKIANEW (secret shown once, not logged)
lifted quarantine policy
```

---

## Step 5. Prove the new permissions with the simulator cases

`policies/simulator-cases.json` states what must be true after recovery: `ec2:DescribeInstances` and `sts:GetCallerIdentity` allowed; `iam:CreateUser`, `iam:AttachUserPolicy`, `ec2:RunInstances`, `ec2:TerminateInstances` denied. Check them against the real account with the IAM policy simulator:

```powershell
aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::<ACCOUNT>:user/ci-deploy-bot `
  --action-names ec2:DescribeInstances iam:CreateUser ec2:RunInstances `
  --query "EvaluationResults[].[EvalActionName,EvalDecision]" --output table
```

Allowed actions should show `allowed`, and the others `implicitDeny`.

---

## Step 6. Do it for real in a sandbox account (optional)

```powershell
bash lab/setup_breached_identity.sh      # creates ci-deploy-bot with two keys and a wildcard policy
python -m ir.cli audit   --user ci-deploy-bot
python -m ir.cli contain --user ci-deploy-bot --key <one of the AccessKeyIds printed>
python -m ir.cli recover --user ci-deploy-bot --policy policies/least-privilege-ci.json
bash lab/teardown.sh
```

The setup script prints the two keys once; store them only for the drill and delete them afterwards. `teardown.sh` removes keys, inline policies, the user, the group attachment and the group. Always run it, then check the IAM console to confirm nothing is left.

---

## Step 7. Turn the playbook into your own

- Replace `BROAD_ACTIONS` in `recovery.py` with your organisation's definition of "too broad".
- Replace the replacement policy with the minimum for each service account you own.
- Add steps your runbook needs: revoke sessions of an assumed role (an inline deny on `aws:TokenIssueTime` before the incident time), notify the owner, open a ticket, query CloudTrail for the key.
- Practise as a drill: one person runs the lab, another uses only the evidence files and CloudTrail to reconstruct what happened.

## Common mistakes this playbook avoids

| Mistake | Here |
|---|---|
| Deleting the key first | Deactivate; keep the metadata |
| Acting on the wrong key under pressure | Ownership check before any change |
| Forgetting group-inherited permissions | Explicit deny quarantine overrides everything |
| Lifting containment before the fix | Recovery order: permissions, rotation, then lift |
| No record of what you did | Timestamped JSON evidence for every phase |
| Running a script twice makes it worse | Idempotent: second run reports no change |
