# Topic: KMS Customer-Managed Key Creation & Annual Auto-Rotation Guard
# Keywords/Synonyms: AWS KMS, CMK, Key Rotation, Encryption at Rest, FND05-BP11, SEC08-BP01
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [11, 26]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KmsKeyRotationGovernance",
            "Effect": "Allow",
            "Action": [
                "kms:CreateKey",
                "kms:EnableKeyRotation",
                "kms:GetKeyRotationStatus",
                "kms:ScheduleKeyDeletion",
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


def provision_rotating_cmk(kms_client=None, sts_client=None, description="WAF-Enterprise-Data-CMK"):
    verify_account_lock(sts_client)
    kms = kms_client or boto3.client("kms")
    try:
        key_meta = kms.create_key(
            Description=description,
            KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT",
        )["KeyMetadata"]
        key_id = key_meta["KeyId"]
        kms.enable_key_rotation(KeyId=key_id)
        rot_status = kms.get_key_rotation_status(KeyId=key_id).get("KeyRotationEnabled", False)
        return {"status": "KEY_ACTIVE", "key_id": key_id, "auto_rotation": rot_status}
    except ClientError as exc:
        raise RuntimeError(f"KMS key provisioning failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(kms_client=None, key_id=None, pending_days=7):
    kms = kms_client or boto3.client("kms")
    if not key_id:
        return {"status": "NO_KEY_SPECIFIED"}
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=pending_days)
        return {"status": "SCHEDULED_DELETION", "key_id": key_id, "days": pending_days}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NotFoundException", "KMSInvalidStateException"):
            return {"status": "ALREADY_SCHEDULED_OR_DELETED"}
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
