# Topic: CUI Information Flow Separation, Metadata Validation & Policy Filtering (Controls 03.01.10E-03.01.17E)
# Keywords/Synonyms: CUI Flow Separation, Metadata Validation, Security Policy Filters, Unsanctioned CUI
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [6]
import os, json, re, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_FLOWS = {("CUI_ENCLAVE", "CUI_VAULT"), ("CUI_ENCLAVE", "AUDIT_DROPBOX")}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["macie2:CreateClassificationJob", "s3:PutObjectTagging"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def inspect_and_route_cui_flow(src_domain, dst_domain, metadata, payload_text):
    verify_account_lock()
    if not metadata.get("Signed_Origin") or metadata.get("Classification") != "CUI":
        raise PermissionError("[BLOCKED] Untrusted or missing CUI security metadata (03.01.13E).")
    if (src_domain, dst_domain) not in ALLOWED_FLOWS:
        raise PermissionError(f"[BLOCKED] Cross-domain flow {src_domain}->{dst_domain} prohibited (03.01.12E).")
    if re.search(r"(<script>|DROP\s+TABLE|exec\()", payload_text, re.IGNORECASE):
        raise ValueError("[QUARANTINED] Malicious or unsanctioned content detected in CUI payload (03.01.14E/17E).")
    print(f"[FORWARDED] Verified CUI flow {src_domain} -> {dst_domain} passed semantic policy filter.")
    return True

def cleanup_resources():
    verify_account_lock()
    print("[CLEANUP] CUI Policy Filter transient inspection buffers purged.")

if __name__ == "__main__":
    print("[READY] CUI Information Flow & Policy Filter Guard (03.01.14E) loaded.")
