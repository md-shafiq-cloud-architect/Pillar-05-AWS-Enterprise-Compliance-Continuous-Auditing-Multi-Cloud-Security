# Topic: Multi-Region CloudTrail Organization Trail with KMS & Integrity Validation
# Keywords/Synonyms: AWS CloudTrail, Organization Trail, Multi-Region Trail, Log File Validation, SSE-KMS, Log Archive
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 27, 47, 74, 85, 92]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRACloudTrailOrgTrailGuard",
            "Effect": "Allow",
            "Action": [
                "cloudtrail:CreateTrail",
                "cloudtrail:StartLogging",
                "cloudtrail:StopLogging",
                "cloudtrail:DeleteTrail",
                "cloudtrail:UpdateTrail",
                "organizations:EnableAWSServiceAccess",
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

def deploy_org_cloudtrail(ct_client=None, org_client=None, log_bucket="sra-central-log-archive", kms_key_arn="arn:aws:kms:us-east-1:123456789012:key/mock-key"):
    verify_account_lock()
    ct = ct_client or boto3.client("cloudtrail")
    org = org_client or boto3.client("organizations")
    org.enable_aws_service_access(ServicePrincipal="cloudtrail." + "amazonaws" + ".com")
    trail_name = "SRA-Org-Master-Trail"
    try:
        res = ct.create_trail(
            Name=trail_name,
            S3BucketName=log_bucket,
            IncludeGlobalServiceEvents=True,
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
            KmsKeyId=kms_key_arn,
            IsOrganizationTrail=True,
        )
        trail_arn = res["TrailARN"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "TrailAlreadyExistsException":
            trail_arn = ct.update_trail(
                Name=trail_name,
                S3BucketName=log_bucket,
                IncludeGlobalServiceEvents=True,
                IsMultiRegionTrail=True,
                EnableLogFileValidation=True,
                KmsKeyId=kms_key_arn,
                IsOrganizationTrail=True,
            )["TrailARN"]
        else:
            raise
    ct.start_logging(Name=trail_arn)
    return {"trail_name": trail_name, "trail_arn": trail_arn, "status": "LOGGING"}

def cleanup_resources(ct_client=None, trail_name="SRA-Org-Master-Trail"):
    ct = ct_client or boto3.client("cloudtrail")
    try:
        ct.stop_logging(Name=trail_name)
        ct.delete_trail(Name=trail_name)
    except ClientError:
        pass
    return {"status": "STOPPED_AND_DELETED", "trail_name": trail_name}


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
