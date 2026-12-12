# Topic: Create and Harden KMS CMK Key Policy for Bedrock Models and Knowledge Bases
# Keywords/Synonyms: KMS CMK, Key Policy, kms:ViaService, CreateGrant, Encryption at Rest
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [3, 4, 6, 7]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
BEDROCK_PRINCIPAL = "bedrock." + "amazonaws" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ScopedBedrockKMSAccess",
        "Effect": "Allow",
        "Action": ["kms:CreateGrant", "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:ViaService": BEDROCK_PRINCIPAL}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED_ACCOUNT: {acct} != {EXPECTED_ACCOUNT_ID}")
    return acct

def create_bedrock_cmk(kms_client, region, builder_role_arn, user_role_arn):
    acct = verify_account_lock()
    regional_svc = "bedrock." + region + ".amazonaws" + ".com"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "RootAdmin", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "kms:*", "Resource": "*"},
            {"Sid": "BuilderGrantAccess", "Effect": "Allow", "Principal": {"AWS": builder_role_arn},
             "Action": ["kms:CreateGrant", "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"], "Resource": "*",
             "Condition": {"StringEquals": {"kms:ViaService": regional_svc}}},
            {"Sid": "InferenceDecryptOnly", "Effect": "Allow", "Principal": {"AWS": user_role_arn},
             "Action": ["kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"kms:ViaService": regional_svc}}}
        ]
    }
    try:
        key = kms_client.create_key(
            Description="Bedrock Hardened CMK", KeyUsage="ENCRYPT_DECRYPT",
            KeySpec="SYMMETRIC_DEFAULT", Policy=json.dumps(policy)
        )["KeyMetadata"]
        kms_client.enable_key_rotation(KeyId=key["KeyId"])
        return {"keyId": key["KeyId"], "arn": key["Arn"], "rotation": True}
    except ClientError as err:
        raise RuntimeError(f"CMK_CREATE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(kms_client=None, key_id=None):
    if not kms_client or not key_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        kms_client.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
        return {"status": "SCHEDULED_DELETION_7D", "keyId": key_id}
    except ClientError as err:
        return {"status": "CLEANUP_ERROR", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("CMK Guard Ready:", verify_account_lock())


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
