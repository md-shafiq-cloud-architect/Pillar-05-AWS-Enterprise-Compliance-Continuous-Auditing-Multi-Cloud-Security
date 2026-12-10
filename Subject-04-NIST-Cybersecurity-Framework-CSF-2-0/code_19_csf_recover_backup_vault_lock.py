# Topic: NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard
# Keywords/Synonyms: NIST CSF 2.0, RC.RP, AWS Backup, Vault Lock, Immutable Backup, Ransomware Recovery
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "backup:CreateBackupVault", "backup:PutBackupVaultLockConfiguration", "backup:DeleteBackupVaultLockConfiguration", "backup:DeleteBackupVault"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enforce_immutable_backup_vault(backup_client=None, vault_name="NIST-CSF2-Immutable-Vault"):
    verify_account_lock()
    bk = backup_client or boto3.client("backup")
    try:
        bk.create_backup_vault(BackupVaultName=vault_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AlreadyExistsException":
            raise
    bk.put_backup_vault_lock_configuration(BackupVaultName=vault_name, MinRetentionDays=7, MaxRetentionDays=365)
    return {"status": "LOCKED", "BackupVaultName": vault_name, "MinRetentionDays": 7}

def cleanup_resources(backup_client=None, vault_name="NIST-CSF2-Immutable-Vault"):
    verify_account_lock()
    bk = backup_client or boto3.client("backup")
    try:
        bk.delete_backup_vault_lock_configuration(BackupVaultName=vault_name)
        bk.delete_backup_vault(BackupVaultName=vault_name)
        return {"status": "DELETED", "BackupVaultName": vault_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_CLEAN"}
        raise
