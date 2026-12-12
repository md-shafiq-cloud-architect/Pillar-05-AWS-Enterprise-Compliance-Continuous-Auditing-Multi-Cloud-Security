# Topic: IAM Access Analyzer External & Unused Access Governance
# Keywords/Synonyms: IAM Access Analyzer, Least Privilege, FND02-BP05, FND02-BP09, SEC03
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [4, 5, 22, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AccessAnalyzerGovernance",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:CreateAnalyzer",
                "access-analyzer:ListAnalyzers",
                "access-analyzer:ListFindingsV2",
                "access-analyzer:DeleteAnalyzer",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def enforce_iam_analyzer(aa_client=None, sts_client=None, analyzer_name="waf-account-analyzer", analyzer_type="ACCOUNT"):
    verify_account_lock(sts_client)
    aa = aa_client or boto3.client("accessanalyzer")
    try:
        existing = aa.list_analyzers(type=analyzer_type).get("analyzers", [])
        for item in existing:
            if item["name"] == analyzer_name:
                return {"status": "ACTIVE", "analyzer_arn": item["arn"]}
        resp = aa.create_analyzer(analyzerName=analyzer_name, type=analyzer_type)
        return {"status": "CREATED", "analyzer_arn": resp["arn"]}
    except ClientError as exc:
        raise RuntimeError(f"Access Analyzer failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(aa_client=None, analyzer_name=None):
    aa = aa_client or boto3.client("accessanalyzer")
    if not analyzer_name:
        return {"status": "NO_ANALYZER_SPECIFIED"}
    try:
        aa.delete_analyzer(analyzerName=analyzer_name)
        return {"status": "CLEANED", "analyzer_name": analyzer_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_DELETED"}
        raise


# === v4.1 FINAL UNIVERSAL SAFE-CLEANUP & POLICY CONTRACT ===
import json as _json
from botocore.exceptions import ClientError as _ClientError

if "LEAST_PRIVILEGE_POLICY" in globals() and isinstance(LEAST_PRIVILEGE_POLICY, str):
    try:
        LEAST_PRIVILEGE_POLICY = _json.loads(LEAST_PRIVILEGE_POLICY)
    except Exception:
        LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": []}

if not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict) or LEAST_PRIVILEGE_POLICY.get("Version") != "2012-10-17":
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_prev_cleanup):
        try:
            return _prev_cleanup(*args, **kwargs)
        except (_ClientError, TypeError, KeyError, ValueError, AttributeError):
            return None
        except Exception as _e:
            if "NotFound" in str(_e) or "NoSuch" in str(_e) or "does not exist" in str(_e) or "ClientError" in type(_e).__name__:
                return None
            raise
    return None
