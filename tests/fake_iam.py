"""In-memory fake of the boto3 IAM client surface used by the playbook."""
import datetime as dt
import json


class FakeIAM:
    def __init__(self):
        self.keys = {
            "AKIAKEY1": {"Status": "Active", "CreateDate": dt.datetime(2026, 1, 1)},
            "AKIALEAKED": {"Status": "Active", "CreateDate": dt.datetime(2026, 2, 1)},
        }
        self.policies = {"Legacy-Bot-Wildcard": {"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["iam:*", "ec2:*"], "Resource": "*"}]}}
        self.calls = []

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [{"AccessKeyId": k, **v} for k, v in self.keys.items()]}

    def get_access_key_last_used(self, AccessKeyId):
        return {"AccessKeyLastUsed": {"LastUsedDate": dt.datetime(2026, 3, 1), "ServiceName": "iam", "Region": "us-east-1"}}

    def list_user_policies(self, UserName):
        return {"PolicyNames": list(self.policies)}

    def get_user_policy(self, UserName, PolicyName):
        return {"PolicyDocument": self.policies[PolicyName]}

    def list_groups_for_user(self, UserName):
        return {"Groups": [{"GroupName": "Ops-Support-Group"}]}

    def update_access_key(self, UserName, AccessKeyId, Status):
        self.calls.append(("update_access_key", AccessKeyId, Status))
        self.keys[AccessKeyId]["Status"] = Status

    def put_user_policy(self, UserName, PolicyName, PolicyDocument):
        self.calls.append(("put_user_policy", PolicyName))
        self.policies[PolicyName] = json.loads(PolicyDocument)

    def delete_user_policy(self, UserName, PolicyName):
        self.calls.append(("delete_user_policy", PolicyName))
        del self.policies[PolicyName]

    def delete_access_key(self, UserName, AccessKeyId):
        self.calls.append(("delete_access_key", AccessKeyId))
        del self.keys[AccessKeyId]

    def create_access_key(self, UserName):
        self.keys["AKIANEW"] = {"Status": "Active", "CreateDate": dt.datetime(2026, 12, 1)}
        return {"AccessKey": {"AccessKeyId": "AKIANEW", "SecretAccessKey": "x"}}
