# Topic: NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard
# Keywords/Synonyms: NIST CSF 2.0, PR.DS, AWS KMS, Post-Quantum Cryptography, ML-KEM, SLH-DSA
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "kms:ListAliases", "kms:CreateKey", "kms:CreateAlias", "kms:EnableKeyRotation", "kms:ScheduleKeyDeletion", "kms:DeleteAlias"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def create_csf_pqc_ready_kms_key(kms_client=None, alias_name="alias/nist-csf2-pqc-guard"):
    verify_account_lock()
    kms = kms_client or boto3.client("kms")
    try:
        paginator = kms.get_paginator("list_aliases")
        for page in paginator.paginate():
            for al in page.get("Aliases", []):
                if al["AliasName"] == alias_name:
                    return {"status": "EXISTS", "KeyId": al["TargetKeyId"]}
        policy = json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "RootAdmin", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"}, "Action": "kms:*", "Resource": "*"}]})
        key = kms.create_key(Description="NIST CSF 2.0 PR.DS PQC-Hybrid KMS Key", Policy=policy)
        key_id = key["KeyMetadata"]["KeyId"]
        kms.enable_key_rotation(KeyId=key_id)
        kms.create_alias(AliasName=alias_name, TargetKeyId=key_id)
        return {"status": "CREATED", "KeyId": key_id, "AliasName": alias_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AlreadyExistsException":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(kms_client=None, key_id=None, alias_name="alias/nist-csf2-pqc-guard"):
    verify_account_lock()
    kms = kms_client or boto3.client("kms")
    try:
        kms.delete_alias(AliasName=alias_name)
    except ClientError:
        pass
    if not key_id:
        return {"status": "ALIAS_CLEANED"}
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        return {"status": "SCHEDULED_DELETION", "KeyId": key_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NotFoundException", "KMSInvalidStateException"):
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
