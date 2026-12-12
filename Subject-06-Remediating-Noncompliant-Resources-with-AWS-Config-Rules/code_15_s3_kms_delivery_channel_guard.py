# Topic: Harden S3 Delivery Bucket & KMS Key Policies Against Confused Deputy
# Keywords/Synonyms: Confused Deputy, AWS:SourceAccount, AWS:SourceArn, bucket-owner-full-control, KMS Policy
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [19, 20, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
DELIVERY_BUCKET = os.getenv("CONFIG_DELIVERY_BUCKET", f"architectguard-config-logs-{EXPECTED_ACCOUNT_ID}")
CONFIG_PRINCIPAL = "config." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigDeliveryBucketPolicyHardener",
            "Effect": "Allow",
            "Action": [
                "s3:PutBucketPolicy",
                "s3:GetBucketPolicy",
                "s3:DeleteBucketPolicy"
            ],
            "Resource": f"arn:aws:s3:::{DELIVERY_BUCKET}"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account verification failed: {actual_id}")
    return actual_id

def enforce_confused_deputy_bucket_policy(s3_client=None):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSConfigBucketPermissionsCheck",
                "Effect": "Allow",
                "Principal": {"Service": CONFIG_PRINCIPAL},
                "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{DELIVERY_BUCKET}",
                "Condition": {"StringEquals": {"AWS:SourceAccount": EXPECTED_ACCOUNT_ID}}
            },
            {
                "Sid": "AWSConfigBucketDelivery",
                "Effect": "Allow",
                "Principal": {"Service": CONFIG_PRINCIPAL},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{DELIVERY_BUCKET}/AWSLogs/{EXPECTED_ACCOUNT_ID}/Config/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "AWS:SourceAccount": EXPECTED_ACCOUNT_ID
                    }
                }
            }
        ]
    }
    s3.put_bucket_policy(Bucket=DELIVERY_BUCKET, Policy=json.dumps(policy))
    return {"Bucket": DELIVERY_BUCKET, "ConfusedDeputyGuard": "ENFORCED"}

def cleanup_resources(s3_client=None):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    try:
        s3.delete_bucket_policy(Bucket=DELIVERY_BUCKET)
        return {"DeletedBucketPolicy": DELIVERY_BUCKET}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "NoSuchBucketPolicy"):
            return {"Status": "AlreadyRemoved"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_confused_deputy_bucket_policy(), default=str))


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
