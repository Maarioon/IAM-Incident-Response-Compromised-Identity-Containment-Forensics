# IAM Incident Response: Compromised Identity Containment & Forensics

> **New here? Start with the [step-by-step guide](docs/STEP-BY-STEP.md)** and the **[hands-on walkthrough](docs/WALKTHROUGH.md).** The guide walks through prerequisites, setup, building each component, deploying, verifying, troubleshooting and adapting the project to your own.

A scripted playbook for the "leaked access key" incident: contain the identity without deleting it, assess the blast radius, and recover under least privilege. Every step is a small function you can run, test and audit.

![Architecture](docs/architecture.svg)

## Problem

When an `AKIA...` key lands in a public repo, the panic response is to delete the IAM user. That destroys the attached policies, tags and group history that forensics needs, and breaks every workload using the identity. The correct order is **Contain -> Audit -> Remediate**, and it must be repeatable under stress.

## Architecture

- **Contain**: set the exposed key `Inactive` (not deleted) and attach an inline explicit-Deny policy; an explicit deny overrides every group and managed policy.
- **Audit**: read Access Advisor (service last-accessed) to find used vs. unused permission, `GetAccessKeyLastUsed` for the exact time/region/service of the last call, and the IAM credential report for key age and MFA across the account.
- **Remediate**: remove wildcard policies, require MFA, issue one fresh key, lift the quarantine, then prove with the Policy Simulator that only the intended actions work.
- Every action writes a JSON evidence record (who, what, when, previous state) so the incident timeline is reconstructable.

| Component | Role |
|---|---|
| `ir/containment.py` | Deactivate keys, attach/remove the quarantine policy, snapshot prior state; idempotent |
| `ir/forensics.py` | Credential-report parsing, key-age/MFA findings, unused-service (blast radius) analysis |
| `ir/recovery.py` | Replace wildcard policy with least privilege, rotate to one key, lift quarantine, simulator check |
| `ir/cli.py` | `contain`, `audit`, `recover` subcommands; boto3 client injected so everything is testable offline |
| `lab/` | Scripts to create the breached lab identity (`ci-deploy-bot`, two keys, wildcard policy) and tear it down |
| `policies/` | Quarantine policy, least-privilege replacement, simulator test cases |

## Operational challenges and how this design handles them

| Challenge | Approach |
|---|---|
| Deleting the user destroys evidence | Contain with Inactive key + explicit Deny; the user, tags and history remain |
| Containing the wrong key | `contain` snapshots every key's status and last-used first, and refuses to act on a key id that does not belong to the user |
| Responder error mid-incident | All steps are idempotent; running `contain` twice is safe and the evidence file records what changed |
| Hidden blast radius | Access Advisor shows what the identity could do but never did; the audit flags that unused permission for removal |
| Other stale credentials | The credential report is scanned account-wide for old keys and users without MFA |

## Getting started

```bash
pip install boto3          # only needed for real runs; tests use a fake client
# lab only: create the breached identity (two keys, wildcard policy). Keys are printed once; treat them as secrets.
./lab/setup_breached_identity.sh
python -m ir.cli contain  --user ci-deploy-bot --key AKIA...LEAKED --evidence evidence/
python -m ir.cli audit    --user ci-deploy-bot
python -m ir.cli recover  --user ci-deploy-bot --policy policies/least-privilege-ci.json
./lab/teardown.sh
```

Run everything in a disposable account or sandbox. The lab uses only IAM and CloudShell, so it costs nothing.

## How to prove it works

- `python -m pytest` runs the containment, forensics and recovery logic against an in-memory fake IAM.
- After `contain`: calls signed with the leaked key fail, and `iam simulate-principal-policy` reports `explicitDeny` for any action.
- After `recover`: the simulator allows only the actions in `policies/simulator-cases.json` and denies the rest, including `iam:*`.

## Layout

```
ir/                containment, forensics, recovery, CLI
policies/          quarantine, least-privilege, simulator cases
lab/               setup / teardown scripts
tests/             unit tests with a fake IAM client
docs/              runbook, screenshots
```

## Evidence from the lab

| Screenshot | What it shows |
|---|---|
| ![IAM users](docs/screenshots/01-list-users.png) | The bot user in the account inventory |
| ![Last accessed](docs/screenshots/02-last-accessed-services.png) | Access Advisor: most allowed services never accessed |
| ![Attacker recon](docs/screenshots/03-describe-regions-with-leaked-credentials.png) | Recon with the leaked key, which writes the usage metadata forensics reads |
| ![Placeholders](docs/screenshots/04-exported-leaked-key-placeholders.png) | Key placeholders only; real keys are never committed |
| ![Cleanup](docs/screenshots/05-unset-credentials.png) | Credentials removed from the shell after the drill |

## License

MIT
