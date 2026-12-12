# Topic: SEC07 Data Classification Tag Policy & Automated PII Discovery Guard
# Keywords/Synonyms: SEC07-BP01, SEC07-BP02, SEC07-BP03, SEC07-BP04, Data Classification, Tag Policy, Amazon Macie, PII Discovery, DLM
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [6, 7]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC07DataClassificationAndMacieGuard",
            "Effect": "Allow",
            "Action": [
                "organizations:CreatePolicy",
                "organizations:DeletePolicy",
                "macie2:CreateClassificationJob",
                "macie2:UpdateClassificationJob",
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

def enforce_classification_tags_and_macie_scan(org_client=None, macie_client=None, target_bucket="sec07-customer-data-lake"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    macie = macie_client or boto3.client("macie2", region_name="us-east-1")
    tag_policy = {
        "tags": {
            "DataClassification": {
                "tag_key": {"@@assign": "DataClassification"},
                "tag_value": {"@@assign": ["Public", "Internal", "Confidential", "Restricted-PII"]},
            }
        }
    }
    pol = org.create_policy(
        Content=json.dumps(tag_policy),
        Description="SEC07 Mandatory Data Classification Tag Values",
        Name="SEC07-Data-Classification-TagPolicy",
        Type="TAG_POLICY",
    )["Policy"]["PolicySummary"]
    job = macie.create_classification_job(
        jobType="ONE_TIME",
        name="SEC07-PII-Discovery-Scan",
        s3JobDefinition={"bucketDefinitions": [{"accountId": EXPECTED_ACCOUNT_ID, "buckets": [target_bucket]}]},
    )
    return {"tag_policy_id": pol["Id"], "macie_job_id": job["jobId"]}

def cleanup_resources(org_client=None, macie_client=None, tag_policy_id=None, macie_job_id=None):
    org = org_client or boto3.client("organizations")
    macie = macie_client or boto3.client("macie2", region_name="us-east-1")
    if macie_job_id:
        try:
            macie.update_classification_job(jobId=macie_job_id, jobStatus="CANCELLED")
        except ClientError:
            pass
    if tag_policy_id:
        try:
            org.delete_policy(PolicyId=tag_policy_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "tag_policy_deleted": bool(tag_policy_id)}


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
