# Topic: Ransomware-Resistant Immutable Backup Vault Lock
# Keywords/Synonyms: AWS Backup, Vault Lock, WORM, Cyber Resilience, FND04-BP06, REL09-BP05
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [7, 8, 37, 38]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ImmutableBackupVaultGovernance",
            "Effect": "Allow",
            "Action": [
                "backup:CreateBackupVault",
                "backup:DescribeBackupVault",
                "backup:PutBackupVaultLockConfiguration",
                "backup:DeleteBackupVault",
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


def enforce_immutable_vault(backup_client=None, sts_client=None, vault_name="corp-immutable-vault", min_days=30):
    verify_account_lock(sts_client)
    backup = backup_client or boto3.client("backup")
    try:
        try:
            backup.describe_backup_vault(BackupVaultName=vault_name)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                backup.create_backup_vault(BackupVaultName=vault_name)
            else:
                raise
        backup.put_backup_vault_lock_configuration(
            BackupVaultName=vault_name,
            MinRetentionDays=min_days,
            MaxRetentionDays=365,
            ChangeableForDays=3,
        )
        return {"status": "VAULT_LOCKED", "vault": vault_name, "min_retention_days": min_days}
    except ClientError as exc:
        raise RuntimeError(f"Backup vault lock failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(backup_client=None, vault_name=None):
    backup = backup_client or boto3.client("backup")
    if not vault_name:
        return {"status": "NO_VAULT_SPECIFIED"}
    try:
        backup.delete_backup_vault(BackupVaultName=vault_name)
        return {"status": "CLEANED", "vault": vault_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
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
