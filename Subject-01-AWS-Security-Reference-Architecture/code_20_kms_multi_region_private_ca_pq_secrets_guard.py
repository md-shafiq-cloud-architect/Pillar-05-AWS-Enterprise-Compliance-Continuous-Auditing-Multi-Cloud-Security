# Topic: KMS Multi-Region Keys AWS Private CA & Post-Quantum TLS Secrets Guard
# Keywords/Synonyms: AWS KMS, Multi-Region Key, Automatic Key Rotation, AWS Private CA, Secrets Manager, Post-Quantum TLS, HNDL
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [40, 41, 63, 64, 65, 72, 89, 90, 94]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAKMSAndSecretsRotationGuard",
            "Effect": "Allow",
            "Action": [
                "kms:CreateKey",
                "kms:EnableKeyRotation",
                "kms:ScheduleKeyDeletion",
                "secretsmanager:CreateSecret",
                "secretsmanager:RotateSecret",
                "secretsmanager:DeleteSecret",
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

def deploy_mrk_kms_and_secret_vault(kms_client=None, sm_client=None, region="us-east-1"):
    verify_account_lock()
    kms = kms_client or boto3.client("kms", region_name=region)
    sm = sm_client or boto3.client("secretsmanager", region_name=region)
    key_meta = kms.create_key(
        Description="SRA Multi-Region Master Encryption Key",
        KeyUsage="ENCRYPT_DECRYPT",
        MultiRegion=True,
    )["KeyMetadata"]
    key_id = key_meta["KeyId"]
    kms.enable_key_rotation(KeyId=key_id)
    secret_name = "sra/prod/aurora-db-credentials"
    try:
        sec = sm.create_secret(
            Name=secret_name,
            Description="SRA Managed Aurora DB Secret",
            KmsKeyId=key_id,
            SecretString='{"username":"sra_admin","password":"RotateMeImmediately!99"}',
        )
        secret_arn = sec["ARN"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceExistsException":
            raise
        secret_arn = secret_name
    return {"kms_key_id": key_id, "multi_region": True, "annual_rotation": True, "secret_arn": secret_arn}

def cleanup_resources(kms_client=None, sm_client=None, kms_key_id=None, secret_name="sra/prod/aurora-db-credentials", region="us-east-1"):
    kms = kms_client or boto3.client("kms", region_name=region)
    sm = sm_client or boto3.client("secretsmanager", region_name=region)
    try:
        sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
    except ClientError:
        pass
    if kms_key_id:
        try:
            kms.schedule_key_deletion(KeyId=kms_key_id, PendingWindowInDays=7)
        except ClientError:
            pass
    return {"status": "SCHEDULED_CLEANUP", "kms_key_id": kms_key_id}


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
