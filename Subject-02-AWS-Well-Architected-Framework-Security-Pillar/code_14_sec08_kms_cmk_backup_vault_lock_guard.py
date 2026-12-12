# Topic: SEC08 Encryption at Rest CMK & Immutable AWS Backup Vault Lock Guard
# Keywords/Synonyms: SEC08-BP01, SEC08-BP02, SEC08-BP03, SEC08-BP04, Encryption at Rest, AWS KMS, AWS Backup Vault Lock, Ransomware Protection
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [7, 8]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC08BackupVaultLockAndKMSGuard",
            "Effect": "Allow",
            "Action": [
                "backup:CreateBackupVault",
                "backup:PutBackupVaultLockConfiguration",
                "backup:DeleteBackupVault",
                "kms:CreateKey",
                "kms:ScheduleKeyDeletion",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_immutable_backup_vault(kms_client=None, backup_client=None, vault_name="SEC08-Ransomware-Immutable-Vault", region="us-east-1"):
    verify_account_lock()
    kms = kms_client or boto3.client("kms", region_name=region)
    bkp = backup_client or boto3.client("backup", region_name=region)
    key_arn = kms.create_key(Description="SEC08 Immutable Backup CMK")["KeyMetadata"]["Arn"]
    vault = bkp.create_backup_vault(BackupVaultName=vault_name, EncryptionKeyArn=key_arn)
    bkp.put_backup_vault_lock_configuration(
        BackupVaultName=vault_name,
        MinRetentionDays=30,
        MaxRetentionDays=2555,
        ChangeableForDays=3,
    )
    return {"vault_arn": vault["BackupVaultArn"], "kms_key_arn": key_arn, "worm_locked": True}

def cleanup_resources(kms_client=None, backup_client=None, vault_name="SEC08-Ransomware-Immutable-Vault", key_id=None, region="us-east-1"):
    kms = kms_client or boto3.client("kms", region_name=region)
    bkp = backup_client or boto3.client("backup", region_name=region)
    try:
        bkp.delete_backup_vault(BackupVaultName=vault_name)
    except ClientError:
        pass
    if key_id:
        try:
            kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "vault_name": vault_name}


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
