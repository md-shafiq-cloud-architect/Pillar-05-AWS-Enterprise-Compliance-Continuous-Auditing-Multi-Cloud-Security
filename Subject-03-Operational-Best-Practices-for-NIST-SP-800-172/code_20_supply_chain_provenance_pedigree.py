# Topic: Supply Chain Risk Management (SCRM) - Provenance, SBOM Pedigree & Authenticity (Controls 03.17.01E-05E)
# Keywords/Synonyms: Supply Chain Risk Management, SBOM Pedigree, Component Authenticity, Provenance, 03.17.05E
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [9]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
APPROVED_SUPPLIERS = {"AWS-Nitro-Verified", "NIST-FIPS-Hardware-Vendor"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["signer:GetSigningProfile", "ecr:DescribeImages"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def verify_supply_chain_pedigree(supplier_name, sbom_signed, tamper_seal_intact, provenance_chain):
    verify_account_lock()
    if supplier_name not in APPROVED_SUPPLIERS or not tamper_seal_intact:
        raise PermissionError(f"[BLOCKED] Untrusted supplier or tamper seal breach: {supplier_name} (03.17.02E/03E).")
    if not sbom_signed or len(provenance_chain) < 2:
        raise ValueError("[BLOCKED] Incomplete SBOM Pedigree or unverified Provenance chain (03.17.04E/05E).")
    print(f"[VERIFIED] Supply Chain Provenance & SBOM Pedigree validated for {supplier_name}.")
    return True

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] SCRM verification cache cleared.")

if __name__ == "__main__":
    print("[READY] Supply Chain Provenance & Pedigree Guard (03.17.05E) loaded.")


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
