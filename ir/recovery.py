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
