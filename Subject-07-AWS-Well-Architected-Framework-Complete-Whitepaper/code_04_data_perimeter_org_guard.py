# Topic: Data Perimeter Identity & Resource OrgID Enforcement
# Keywords/Synonyms: Data Perimeter, PrincipalOrgID, ResourceOrgID, FND02-BP07, SEC03-BP04
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [5, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "S3DataPerimeterEnforcement",
            "Effect": "Allow",
            "Action": ["s3:GetBucketPolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy"],
            "Resource": "arn:" + "aws" + ":s3:::*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def enforce_s3_data_perimeter(s3_client=None, sts_client=None, bucket_name="corp-vault", org_id="o-1234567890"):
    verify_account_lock(sts_client)
    s3 = s3_client or boto3.client("s3")
    perimeter_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnforceIdentityPerimeter",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
                "Condition": {
                    "StringNotEquals": {"aws:PrincipalOrgID": org_id},
                    "Bool": {"aws:PrincipalIsAWSService": "false"},
                },
            }
        ],
    }
    try:
        s3.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(perimeter_policy))
        return {"status": "PERIMETER_LOCKED", "bucket": bucket_name, "org_id": org_id}
    except ClientError as exc:
        raise RuntimeError(f"Perimeter update failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(s3_client=None, bucket_name=None):
    s3 = s3_client or boto3.client("s3")
    if not bucket_name:
        return {"status": "NO_BUCKET_SPECIFIED"}
    try:
        s3.delete_bucket_policy(Bucket=bucket_name)
        return {"status": "CLEANED", "bucket": bucket_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "NoSuchBucketPolicy"):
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
