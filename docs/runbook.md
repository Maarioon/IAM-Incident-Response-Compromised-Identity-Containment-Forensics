# Runbook: leaked access key

1. **Do not delete the user.** Note the key id and who reported it.
2. `python -m ir.cli contain --user <u> --key <AKIA...>`: key goes Inactive, quarantine policy attached, evidence JSON written.
3. Check CloudTrail for the key id (`LookupEvents` on `AccessKeyId`), focusing on IAM, STS and anything that creates resources.
4. `python -m ir.cli audit --user <u>`: last-used details and the account-wide credential report findings.
5. Rotate or revoke anything the key could have read (secrets, other keys). Check for new users, roles or access keys the attacker may have created.
6. `python -m ir.cli recover --user <u> --policy policies/least-privilege-ci.json`.
7. Validate with the Policy Simulator using `policies/simulator-cases.json`.
8. Write the post-incident note: timeline from the evidence files, root cause (how the key leaked), and the control that would have prevented it (secret scanning, short-lived credentials via OIDC).

Prevention: replace static keys with role assumption (see the keyless-deploy repo) and add secret scanning on push.
