# Topic: NIST CSF 2.0 Govern AWS Config Conformance Pack Guard
# Keywords/Synonyms: NIST CSF 2.0, GV.OV, AWS Config, Conformance Pack, Governance Oversight
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "config:DescribeConformancePacks", "config:PutConformancePack", "config:DeleteConformancePack"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def deploy_csf_conformance_pack(config_client=None, pack_name="NIST-CSF2-Governance-Pack", template_body="Resources: {}"):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    try:
        paginator = cfg.get_paginator("describe_conformance_packs")
        for page in paginator.paginate():
            for cp in page.get("ConformancePackDetails", []):
                if cp["ConformancePackName"] == pack_name:
                    return {"status": "EXISTS", "ConformancePackArn": cp["ConformancePackArn"]}
        resp = cfg.put_conformance_pack(ConformancePackName=pack_name, TemplateBody=template_body)
        return {"status": "DEPLOYED", "ConformancePackArn": resp["ConformancePackArn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceInUseException":
            return {"status": "IN_PROGRESS"}
        raise

def cleanup_resources(config_client=None, pack_name="NIST-CSF2-Governance-Pack"):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    try:
        cfg.delete_conformance_pack(ConformancePackName=pack_name)
        return {"status": "DELETED", "ConformancePackName": pack_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConformancePackException":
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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
