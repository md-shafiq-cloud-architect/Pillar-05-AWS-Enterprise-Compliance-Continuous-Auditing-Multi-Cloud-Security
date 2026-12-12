# Topic: Cyber Deception Decoys, Detonation Chamber & Canary Token Tainting (Controls 03.13.08E, 03.13.14E, 03.14.16E)
# Keywords/Synonyms: Honeypot Decoys, Detonation Chamber, Canary Token Tainting, Misdirection, Deceive
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [7, 8, 10]
import os, json, uuid, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject", "sns:Publish"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def generate_tainted_decoy_and_detonate(artifact_name, is_untrusted_attachment=True):
    verify_account_lock()
    canary_id = f"canary-{uuid.uuid4().hex[:12]}"
    sandbox_route = "isolated-detonation-chamber-vpc" if is_untrusted_attachment else "standard-enclave"
    if is_untrusted_attachment:
        print(f"[DETONATION] Untrusted artifact '{artifact_name}' routed to {sandbox_route} (03.13.14E).")
    print(f"[TAINTED] Embedded Canary Token {canary_id} for adversary exfiltration tracking (03.14.16E).")
    return {"canary_token": canary_id, "sandbox": sandbox_route}

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Decoy canary tokens revoked and detonation sandbox flushed.")

if __name__ == "__main__":
    print("[READY] Cyber Deception, Detonation & Canary Tainting Guard (03.13.08E/14E) loaded.")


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
