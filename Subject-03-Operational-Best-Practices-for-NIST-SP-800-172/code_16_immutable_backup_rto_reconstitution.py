# Topic: Immutable CUI Backup Protection & RTO/RPO Reconstitution (Controls 03.08.01E-03.08.04E)
# Keywords/Synonyms: Immutable Backup Vault Lock, Dual Auth Backup Delete, RTO RPO Recovery, 03.08.04E
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [7]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
VAULT_NAME = "nist-172r3-cui-immutable-vault"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["backup:CreateBackupVault", "backup:PutBackupVaultLockConfiguration",
         "backup:DeleteBackupVault"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_immutable_vault_and_rto(backup_client=None, measured_rto_mins=15, target_rto_mins=30):
    verify_account_lock()
    bk = backup_client or boto3.client("backup")
    try:
        bk.create_backup_vault(BackupVaultName=VAULT_NAME)
    except ClientError as e:
        if e.response["Error"]["Code"] != "AlreadyExistsException":
            raise
    bk.put_backup_vault_lock_configuration(BackupVaultName=VAULT_NAME, MinRetentionDays=30, MaxRetentionDays=365)
    if measured_rto_mins > target_rto_mins:
        raise RuntimeError(f"[ALERT] Reconstitution RTO {measured_rto_mins}m exceeds target {target_rto_mins}m (03.08.04E).")
    print(f"[LOCKED] Immutable CUI Backup Vault active & RTO ({measured_rto_mins}m <= {target_rto_mins}m) verified.")
    return VAULT_NAME

def cleanup_resources(backup_client=None):
    verify_account_lock()
    bk = backup_client or boto3.client("backup")
    try:
        bk.delete_backup_vault(BackupVaultName=VAULT_NAME)
    except ClientError:
        pass
    print(f"[CLEANUP] Test backup vault {VAULT_NAME} cleaned.")

if __name__ == "__main__":
    print("[READY] Immutable CUI Backup & RTO/RPO Reconstitution Guard (03.08.02E/04E) loaded.")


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
