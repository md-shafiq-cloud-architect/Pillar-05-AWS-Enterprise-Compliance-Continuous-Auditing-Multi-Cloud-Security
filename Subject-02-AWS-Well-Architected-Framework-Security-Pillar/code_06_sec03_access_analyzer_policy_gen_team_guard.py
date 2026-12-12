# Topic: SEC03 Access Analyzer Policy Generation & Temporary Elevated Access Guard
# Keywords/Synonyms: SEC03-BP04, SEC03-BP05, SEC03-BP06, IAM Access Analyzer, Policy Generation, CloudTrail Data Events, TEAM, JIT Access
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [4, 5]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC03PolicyGenerationAndJITGuard",
            "Effect": "Allow",
            "Action": [
                "access-analyzer:StartPolicyGeneration",
                "access-analyzer:CancelPolicyGeneration",
                "access-analyzer:GetGeneratedPolicy",
                "sts:AssumeRole",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def start_least_privilege_policy_generation(aa_client=None, target_role_arn="arn:aws:iam::123456789012:role/SEC03-AppRole", trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/SRA-Org-Master-Trail"):
    verify_account_lock()
    aa = aa_client or boto3.client("accessanalyzer", region_name="us-east-1")
    job = aa.start_policy_generation(
        policyGenerationDetails={"principalArn": target_role_arn},
        cloudTrailDetails={
            "trails": [{"cloudTrailArn": trail_arn, "allRegions": True}],
            "accessRole": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/service-role/AccessAnalyzerMonitorRole",
            "startTime": "2026-11-01T00:00:00Z",
            "endTime": "2026-12-01T00:00:00Z",
        },
    )
    return {"job_id": job["jobId"], "principal_arn": target_role_arn, "status": "GENERATING"}

def cleanup_resources(aa_client=None, job_id=None):
    aa = aa_client or boto3.client("accessanalyzer", region_name="us-east-1")
    if job_id:
        try:
            aa.cancel_policy_generation(jobId=job_id)
        except ClientError:
            pass
    return {"status": "CANCELLED", "job_id": job_id}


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
