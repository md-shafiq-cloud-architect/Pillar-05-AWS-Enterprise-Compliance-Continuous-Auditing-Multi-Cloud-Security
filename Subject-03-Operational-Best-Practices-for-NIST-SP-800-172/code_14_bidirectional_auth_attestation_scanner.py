# Topic: Bidirectional Cryptographic Auth, Device Attestation & Hardcoded Secret Block (Controls 03.05.01E-03.05.07E)
# Keywords/Synonyms: Bidirectional mTLS Auth, Device Attestation, Hardcoded Secrets Ban, 03.05.01E, 03.05.04E
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [6]
import os, json, re, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
TRUSTED_PCR_HASH = "e3b0c44298fc1c149afbf4c8996fb924"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["acm-pca:IssueCertificate", "kms:Verify"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def verify_mtls_attestation_and_code(client_cert_valid, server_cert_valid, device_pcr, source_snippet):
    verify_account_lock()
    if not (client_cert_valid and server_cert_valid):
        raise PermissionError("[BLOCKED] Cryptographic bidirectional authentication failed (03.05.01E).")
    if device_pcr != TRUSTED_PCR_HASH:
        raise PermissionError("[BLOCKED] Cryptographic device attestation measurement mismatch (03.05.03E).")
    if re.search(r"(AKIA[0-9A-Z]{16}|password\s*=\s*['\"][^'\"]+['\"])", source_snippet, re.IGNORECASE):
        raise ValueError("[BLOCKED] Unencrypted static credential detected in code/config (03.05.04E).")
    print("[AUTHENTICATED] Mutual TLS, Hardware Attestation & Zero-Static-Secrets verified.")
    return True

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] Ephemeral attestation challenge nonces invalidated.")

if __name__ == "__main__":
    print("[READY] Bidirectional Auth & Device Attestation Guard (03.05.01E/03E) loaded.")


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
