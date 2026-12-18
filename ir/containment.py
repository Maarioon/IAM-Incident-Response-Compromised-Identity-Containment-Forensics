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
