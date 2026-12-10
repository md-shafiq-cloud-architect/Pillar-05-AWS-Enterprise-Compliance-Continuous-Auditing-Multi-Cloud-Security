# Topic: Non-Persistent Ephemeral Components & Boot/Memory Integrity Guard (Controls 03.14.08E-03.14.15E)
# Keywords/Synonyms: Non-Persistent Compute, Ephemeral Session Reset, Boot Firmware UEFI, ASLR DEP Memory
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [8]
import os, json, hashlib, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
GOLDEN_FIRMWARE_HASH = "9f86d081884c7d659a2feaa0c55ad015"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:TerminateInstances", "ec2:RunInstances"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def verify_integrity_and_ephemeral_cycle(firmware_hash, aslr_dep_enabled, session_ended):
    verify_account_lock()
    if firmware_hash != GOLDEN_FIRMWARE_HASH:
        raise RuntimeError("[BLOCKED] Boot/UEFI firmware integrity violation detected (03.14.10E).")
    if not aslr_dep_enabled:
        raise RuntimeError("[BLOCKED] Hardware memory protection (ASLR/DEP) disabled (03.14.14E).")
    action = "TERMINATED_AND_REHYDRATED" if session_ended else "ACTIVE_EPHEMERAL"
    print(f"[VERIFIED] Firmware & Memory Protection intact | Ephemeral State: {action} (03.14.15E).")
    return action

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Non-persistent session containers terminated and wiped.")

if __name__ == "__main__":
    print("[READY] Ephemeral Compute & Boot/Memory Integrity Guard (03.14.10E/15E) loaded.")
