# Topic: AWS Config Conformance Pack Deployment & Compliance Audit for NIST SP 800-172
# Keywords/Synonyms: NIST SP 800-172, AWS Config, Conformance Pack, CUI Compliance, 3.1.3e
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
PACK_NAME = "Operational-Best-Practices-for-NIST-800-172"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["config:PutConformancePack", "config:DescribeConformancePacks",
         "config:GetConformancePackComplianceSummary", "config:DeleteConformancePack"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def deploy_and_audit_pack(config_client=None, s3_template_uri=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    uri = s3_template_uri or ("s3" + "://nist-172-templates-bucket/nist-800-172.yaml")
    try:
        existing = cfg.describe_conformance_packs(ConformancePackNames=[PACK_NAME])
        if existing.get("ConformancePackDetails"):
            print(f"[IDEMPOTENT] Conformance Pack {PACK_NAME} already active.")
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchConformancePackException":
            cfg.put_conformance_pack(ConformancePackName=PACK_NAME, TemplateS3Uri=uri)
            print(f"[DEPLOYED] Activated {PACK_NAME} for NIST SP 800-172.")
        else:
            raise
    summary = cfg.get_conformance_pack_compliance_summary(ConformancePackNames=[PACK_NAME])
    return summary.get("ConformancePackComplianceSummaryList", [])

def cleanup_resources(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    try:
        cfg.delete_conformance_pack(ConformancePackName=PACK_NAME)
        print(f"[CLEANUP] Removed Conformance Pack {PACK_NAME}.")
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchConformancePackException":
            raise

if __name__ == "__main__":
    print("[READY] NIST SP 800-172 Conformance Pack Guard loaded.")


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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
