import datetime as dt
import json

import pytest

from ir import cli, containment, forensics, recovery
from tests.fake_iam import FakeIAM

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)


def test_contain_deactivates_and_quarantines_without_deleting():
    iam = FakeIAM()
    rec = containment.contain(iam, "bot", "AKIALEAKED", now=NOW)
    assert iam.keys["AKIALEAKED"]["Status"] == "Inactive"
    assert iam.keys["AKIAKEY1"]["Status"] == "Active"          # only the leaked key is touched
    assert containment.QUARANTINE_NAME in iam.policies
    assert "Legacy-Bot-Wildcard" in iam.policies                # evidence preserved
    assert not any(c[0].startswith("delete") for c in iam.calls)
    assert rec["before"]["keys"][1]["LastUsedService"] == "iam"


def test_contain_is_idempotent():
    iam = FakeIAM()
    containment.contain(iam, "bot", "AKIALEAKED")
    again = containment.contain(iam, "bot", "AKIALEAKED")
    assert again["actions"] == ["no change (already contained)"]


def test_contain_refuses_foreign_key():
    with pytest.raises(containment.ContainmentError):
        containment.contain(FakeIAM(), "bot", "AKIAOTHER")


REPORT = (
    "user,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated\n"
    "<root_account>,not_supported,false,false,N/A,false,N/A\n"
    "alice,true,false,true,2026-11-20T00:00:00+00:00,false,N/A\n"
    "bot,false,false,true,2026-01-01T00:00:00+00:00,true,2026-11-30T00:00:00+00:00\n"
)


def test_credential_findings_sorted_by_severity():
    f = forensics.credential_findings(forensics.parse_report(REPORT), NOW)
    assert [x["severity"] for x in f] == ["CRITICAL", "HIGH", "MEDIUM"]
    assert f[0]["issue"] == "root account without MFA"
    assert "access key 1 not rotated" in f[2]["issue"] and f[2]["user"] == "bot"


def test_blast_radius():
    r = forensics.blast_radius([
        {"ServiceNamespace": "iam", "LastAuthenticated": NOW},
        {"ServiceNamespace": "ec2", "LastAuthenticated": None},
        {"ServiceNamespace": "s3"},
        {"ServiceNamespace": "rds"},
    ])
    assert r["used"] == ["iam"] and r["unused"] == ["ec2", "rds", "s3"] and r["unused_pct"] == 75.0


def test_recovery_order_and_result():
    iam = FakeIAM()
    containment.contain(iam, "bot", "AKIALEAKED")
    policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]}
    rec = recovery.recover(iam, "bot", policy)
    assert set(iam.keys) == {"AKIANEW"}
    assert "Legacy-Bot-Wildcard" not in iam.policies and containment.QUARANTINE_NAME not in iam.policies
    assert "CI-Least-Privilege" in iam.policies
    assert rec["actions"][-1] == "lifted quarantine policy"      # quarantine is lifted last
    assert all("SecretAccessKey" not in a for a in rec["actions"])


def test_cli_contain_writes_evidence(tmp_path, capsys):
    rc = cli.main(["contain", "--user", "bot", "--key", "AKIALEAKED", "--evidence", str(tmp_path)], iam=FakeIAM())
    assert rc == 0
    files = list(tmp_path.glob("*-containment.json"))
    assert len(files) == 1 and json.loads(files[0].read_text())["key"] == "AKIALEAKED"
