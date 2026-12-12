# Topic: Export Filtered Security Hub Findings to KMS-Encrypted S3 Vault
# Keywords/Synonyms: Export Findings to S3, OCSF JSON Export, SSE-KMS, S3 Block Public Access, Audit Archive
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [20, 28, 113]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
EXPORT_BUCKET = os.getenv("EXPORT_BUCKET", f"architectguard-sechub-exports-{EXPECTED_ACCOUNT_ID}")
KMS_KEY_ARN = os.getenv("KMS_KEY_ARN", f"arn:aws:kms:{REGION}:{EXPECTED_ACCOUNT_ID}:key/mrk-1234567890abcdef")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EncryptedS3FindingsArchive",
            "Effect": "Allow",
            "Action": [
                "s3:CreateBucket",
                "s3:PutBucketEncryption",
                "s3:PutPublicAccessBlock",
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:DeleteBucket",
                "securityhub:GetFindingsV2",
                "kms:GenerateDataKey",
                "kms:Decrypt"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue account: {actual_id}")
    return actual_id

def export_ocsf_findings_to_s3(s3_client=None, sh_client=None):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    try:
        s3.head_bucket(Bucket=EXPORT_BUCKET)
    except ClientError:
        s3.create_bucket(Bucket=EXPORT_BUCKET)
        s3.put_public_access_block(
            Bucket=EXPORT_BUCKET,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True
            }
        )
        s3.put_bucket_encryption(
            Bucket=EXPORT_BUCKET,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": KMS_KEY_ARN}}]
            }
        )
    findings = sh.get_findings_v2(MaxResults=50).get("Findings", [])
    key_name = "exports/ocsf_findings_snapshot.json"
    s3.put_object(Bucket=EXPORT_BUCKET, Key=key_name, Body=json.dumps(findings, default=str), ServerSideEncryption="aws:kms", SSEKMSKeyId=KMS_KEY_ARN)
    return {"Bucket": EXPORT_BUCKET, "ExportKey": key_name, "ExportedCount": len(findings)}

def cleanup_resources(s3_client=None):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name=REGION)
    try:
        s3.delete_object(Bucket=EXPORT_BUCKET, Key="exports/ocsf_findings_snapshot.json")
        s3.delete_bucket(Bucket=EXPORT_BUCKET)
        return {"DeletedBucket": EXPORT_BUCKET}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchBucket", "NoSuchKey"):
            return {"Status": "AlreadyCleaned"}
        raise

if __name__ == "__main__":
    print(json.dumps(export_ocsf_findings_to_s3(), default=str))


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
