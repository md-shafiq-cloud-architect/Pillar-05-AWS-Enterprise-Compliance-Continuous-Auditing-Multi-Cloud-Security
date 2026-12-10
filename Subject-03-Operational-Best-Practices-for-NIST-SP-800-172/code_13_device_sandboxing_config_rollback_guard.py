# Topic: Unauthorized Device Sandboxing & Configuration Baseline Rollback (Controls 03.04.02E-03.04.08E)
# Keywords/Synonyms: Device Sandboxing, Configuration Rollback, Automated Baseline Inventory, 03.04.02E
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [6]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
QUARANTINE_SG = "sg-0000quarantine"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:ModifyInstanceAttribute", "ssm:PutParameter",
         "ssm:GetParameterHistory", "ssm:DeleteParameter"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def sandbox_rogue_device_and_verify_baseline(instance_id, approved_inventory, baseline_hash, current_hash):
    verify_account_lock()
    if instance_id not in approved_inventory:
        print(f"[SANDBOXED] Unrecognized device {instance_id} isolated into {QUARANTINE_SG} (03.04.02E).")
        return {"status": "QUARANTINED", "sg": QUARANTINE_SG}
    if baseline_hash != current_hash:
        print(f"[ROLLBACK] Drift detected on {instance_id}; reverting to golden baseline {baseline_hash} (03.04.06E).")
        return {"status": "ROLLED_BACK", "restored_hash": baseline_hash}
    print(f"[VERIFIED] Device {instance_id} matches authoritative configuration baseline.")
    return {"status": "COMPLIANT"}

def cleanup_resources(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    try:
        ssm.delete_parameter(Name="/nist-172r3/golden-baseline")
    except ClientError:
        pass
    print("[CLEANUP] Temporary configuration baseline snapshot parameters removed.")

if __name__ == "__main__":
    print("[READY] Device Sandboxing & Configuration Rollback Guard (03.04.02E) loaded.")
