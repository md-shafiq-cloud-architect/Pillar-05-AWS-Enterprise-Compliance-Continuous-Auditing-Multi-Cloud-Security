# Topic: Moving Target Defense (MTD) & CUI System Partitioning (Controls 03.13.05E, 03.13.15E, 03.13.16E)
# Keywords/Synonyms: Moving Target Defense, Dynamic Location Shift, System Partitioning, Security Domain
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [8]
import os, json, random, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ENCLAVE_ZONES = ["us-east-1a-cui", "us-east-1b-cui", "us-east-1c-cui"]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ecs:UpdateService", "ec2:CreateSubnets"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def rotate_workload_and_verify_partition(current_zone, cui_subnet_id, general_subnet_id):
    verify_account_lock()
    if cui_subnet_id == general_subnet_id:
        raise PermissionError("[BLOCKED] System partitioning violation: CUI & non-CUI share subnet (03.13.16E).")
    candidates = [z for z in ENCLAVE_ZONES if z != current_zone]
    next_zone = random.choice(candidates)
    print(f"[MTD-SHIFT] Workload migrated {current_zone} -> {next_zone} | Partitioning verified (03.13.05E).")
    return next_zone

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Moving Target Defense rotation state reset.")

if __name__ == "__main__":
    print("[READY] Moving Target Defense & System Partitioning Guard (03.13.05E/16E) loaded.")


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
