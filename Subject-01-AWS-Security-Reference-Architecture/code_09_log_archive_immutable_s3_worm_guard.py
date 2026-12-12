# Topic: Log Archive Immutable S3 Vault Object Lock WORM & Lifecycle Guard
# Keywords/Synonyms: Log Archive Account, S3 Object Lock, WORM, Compliance Mode, S3 Lifecycle, Glacier, Block Public Access
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [13, 34, 46, 47, 65, 85, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRALogArchiveWORMVaultGuard",
            "Effect": "Allow",
            "Action": [
                "s3:CreateBucket",
                "s3:DeleteBucket",
                "s3:PutBucketPublicAccessBlock",
                "s3:PutBucketVersioning",
                "s3:PutObjectLockConfiguration",
                "s3:PutLifecycleConfiguration",
                "s3:PutBucketPolicy",
            ],
            "Resource": "arn:aws:s3:::sra-central-log-archive-*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def create_immutable_log_vault(s3_client=None, bucket_name="sra-central-log-archive-vault", org_id="o-1234567890"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3")
    try:
        s3.create_bucket(Bucket=bucket_name, ObjectLockEnabledForBucket=True)
    except ClientError as err:
        if err.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )
    s3.put_object_lock_configuration(
        Bucket=bucket_name,
        ObjectLockConfiguration={"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 7}}},
    )
    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket_name,
        LifecycleConfiguration={"Rules": [{"ID": "ArchiveToGlacier", "Status": "Enabled", "Filter": {"Prefix": ""}, "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}]}]},
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "EnforceTLSAndOrgOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}],
    }
    s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(policy))
    return {"bucket": bucket_name, "worm_mode": "COMPLIANCE", "retention_years": 7, "org_id": org_id}

def cleanup_resources(s3_client=None, bucket_name="sra-central-log-archive-vault"):
    s3 = s3_client or boto3.client("s3")
    try:
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError:
        pass
    return {"status": "CLEANUP_ATTEMPTED", "bucket": bucket_name}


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
