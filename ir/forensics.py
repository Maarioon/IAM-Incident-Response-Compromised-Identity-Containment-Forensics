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
