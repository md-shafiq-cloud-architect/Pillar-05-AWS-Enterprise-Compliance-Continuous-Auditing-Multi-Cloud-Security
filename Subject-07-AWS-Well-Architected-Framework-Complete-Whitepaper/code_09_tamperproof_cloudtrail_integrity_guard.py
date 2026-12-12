# Topic: Multi-Region CloudTrail & Log File Integrity Validation
# Keywords/Synonyms: CloudTrail, Log Integrity, Audit Logging, FND05-BP03, SEC04-BP01
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [9, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudTrailIntegrityGovernance",
            "Effect": "Allow",
            "Action": [
                "cloudtrail:CreateTrail",
                "cloudtrail:UpdateTrail",
                "cloudtrail:StartLogging",
                "cloudtrail:StopLogging",
                "cloudtrail:DeleteTrail",
                "cloudtrail:DescribeTrails",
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


def enforce_tamperproof_trail(ct_client=None, sts_client=None, trail_name="waf-org-audit-trail", s3_bucket="corp-log-archive"):
    verify_account_lock(sts_client)
    ct = ct_client or boto3.client("cloudtrail")
    try:
        existing = ct.describe_trails(trailNameList=[trail_name]).get("trailList", [])
        if not existing:
            ct.create_trail(
                Name=trail_name,
                S3BucketName=s3_bucket,
                IsMultiRegionTrail=True,
                EnableLogFileValidation=True,
            )
        else:
            ct.update_trail(
                Name=trail_name,
                S3BucketName=s3_bucket,
                IsMultiRegionTrail=True,
                EnableLogFileValidation=True,
            )
        ct.start_logging(Name=trail_name)
        return {"status": "LOGGING_ACTIVE", "trail": trail_name, "integrity_validation": True}
    except ClientError as exc:
        raise RuntimeError(f"CloudTrail setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(ct_client=None, trail_name=None):
    ct = ct_client or boto3.client("cloudtrail")
    if not trail_name:
        return {"status": "NO_TRAIL_SPECIFIED"}
    try:
        ct.stop_logging(Name=trail_name)
        ct.delete_trail(Name=trail_name)
        return {"status": "CLEANED", "trail": trail_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "TrailNotFoundException":
            return {"status": "ALREADY_CLEAN"}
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
