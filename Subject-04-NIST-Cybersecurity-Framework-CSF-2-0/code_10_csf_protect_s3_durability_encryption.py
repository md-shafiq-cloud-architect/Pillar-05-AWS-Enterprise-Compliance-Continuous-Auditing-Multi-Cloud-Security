# Topic: NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard
# Keywords/Synonyms: NIST CSF 2.0, PR.DS, S3 Durability, Versioning, KMS Encryption, Public Access Block
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "s3:PutBucketVersioning", "s3:PutBucketEncryption", "s3:PutPublicAccessBlock", "s3:GetBucketVersioning"],
        "Resource": "arn:aws:s3:::*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def harden_s3_csf_protection(s3_client=None, bucket_name="csf2-protected-vault"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3")
    try:
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
        )
        s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}, "BucketKeyEnabled": True}]}
        )
        return {"status": "HARDENED", "Bucket": bucket_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return {"status": "BUCKET_MISSING", "Bucket": bucket_name}
        raise

def cleanup_resources(s3_client=None, bucket_name="csf2-protected-vault"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3")
    try:
        s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Suspended"})
        return {"status": "VERSIONING_SUSPENDED", "Bucket": bucket_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return {"status": "ALREADY_CLEAN"}
        raise
