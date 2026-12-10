# Topic: IAM Access Analyzer External Internal Unused Access & Zelkova Check
# Keywords/Synonyms: IAM Access Analyzer, External Access, Internal Access, Unused Access, Zelkova, CheckNoNewAccess, CheckAccessNotGranted
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 17, 33, 69, 76, 80, 87, 91]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAAccessAnalyzerZelkovaGuard",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:CreateAnalyzer",
                "access-analyzer:DeleteAnalyzer",
                "access-analyzer:ListAnalyzers",
                "access-analyzer:CheckAccessNotGranted",
                "organizations:RegisterDelegatedAdministrator",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def enforce_access_analyzers_and_policy_check(aa_client=None, candidate_policy=None):
    verify_account_lock()
    aa = aa_client or boto3.client("accessanalyzer")
    created = []
    specs = [
        ("SRA-Org-External-Analyzer", "ORGANIZATION", None),
        ("SRA-Org-Unused-Analyzer", "ORGANIZATION_UNUSED_ACCESS", {"unusedAccess": {"unusedAccessAge": 90}}),
    ]
    for name, atype, cfg in specs:
        try:
            kwargs = {"analyzerName": name, "type": atype}
            if cfg:
                kwargs["configuration"] = cfg
            res = aa.create_analyzer(**kwargs)
            created.append({"name": name, "arn": res.get("arn", "")})
        except ClientError as err:
            if err.response["Error"]["Code"] != "ConflictException":
                raise
    test_doc = candidate_policy or json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})
    check = aa.check_access_not_granted(
        policyDocument=test_doc,
        policyType="IDENTITY_POLICY",
        access=[{"actions": ["s3:DeleteBucket", "organizations:LeaveOrganization"]}],
    )
    if check.get("result") != "PASS":
        raise RuntimeError(f"Zelkova Policy Violation: {check.get('reasons')}")
    return {"analyzers": created, "zelkova_check": check.get("result")}

def cleanup_resources(aa_client=None, created=None):
    aa = aa_client or boto3.client("accessanalyzer")
    for item in reversed(created or []):
        try:
            aa.delete_analyzer(analyzerName=item["name"])
        except ClientError:
            pass
    return {"status": "CLEANED", "removed_analyzers": len(created or [])}
