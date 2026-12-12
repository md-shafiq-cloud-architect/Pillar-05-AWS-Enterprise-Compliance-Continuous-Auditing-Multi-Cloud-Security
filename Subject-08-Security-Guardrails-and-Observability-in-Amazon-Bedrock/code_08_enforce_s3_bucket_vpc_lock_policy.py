# Topic: Lock Amazon S3 Bedrock Data Buckets to Specific VPC and ResourceAccount Conditions
# Keywords/Synonyms: S3 Bucket Policy, aws:sourceVpc, aws:ResourceAccount, s3:prefix, Cross-Account S3
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [15, 26, 28]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyNonVPCAccessToBedrockBucket",
        "Effect": "Deny",
        "Principal": "*",
        "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        "Resource": ["arn:aws:s3:::bedrock-vault/*", "arn:aws:s3:::bedrock-vault"],
        "Condition": {"StringNotEquals": {"aws:sourceVpc": "vpc-11223344"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_MISMATCH: {acct}")
    return acct

def apply_bucket_vpc_lock(s3_client, bucket_name, allowed_vpc_id, bedrock_role_arn):
    verify_account_lock()
    if not allowed_vpc_id.startswith("vpc-"):
        raise ValueError(f"INVALID_VPC_ID: {allowed_vpc_id}")
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "DenyOutsideVPC", "Effect": "Deny", "Principal": "*",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
             "Condition": {"StringNotEquals": {"aws:sourceVpc": allowed_vpc_id}}},
            {"Sid": "AllowBedrockServiceRole", "Effect": "Allow", "Principal": {"AWS": bedrock_role_arn},
             "Action": ["s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"]}
        ]
    }
    try:
        s3_client.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        )
        s3_client.put_bucket_policy(Bucket=bucket_name, Policy=json.dumps(bucket_policy))
        return {"status": "VPC_LOCKED", "bucket": bucket_name, "vpcId": allowed_vpc_id}
    except ClientError as err:
        raise RuntimeError(f"BUCKET_POLICY_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(s3_client=None, bucket_name=None):
    if not s3_client or not bucket_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        s3_client.delete_bucket_policy(Bucket=bucket_name)
        return {"status": "POLICY_REMOVED", "bucket": bucket_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("S3 VPC Lock Ready:", verify_account_lock())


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
