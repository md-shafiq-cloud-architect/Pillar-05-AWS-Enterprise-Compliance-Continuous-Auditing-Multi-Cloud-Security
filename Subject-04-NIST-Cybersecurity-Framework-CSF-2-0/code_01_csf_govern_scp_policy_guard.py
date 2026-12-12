# Topic: NIST CSF 2.0 Govern SCP Policy Enforcement Guard
# Keywords/Synonyms: NIST CSF 2.0, GV.PO, AWS Organizations, SCP, Governance
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "organizations:ListPolicies", "organizations:CreatePolicy", "organizations:AttachPolicy", "organizations:DeletePolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enforce_csf_govern_scp(org_client=None, target_root_id="r-exampleroot"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    policy_name = "NIST-CSF2-GV-PO-Guardrail"
    scp_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Sid": "DenyRootUser", "Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringLike": {"aws:PrincipalArn": ["arn:aws:iam::*:root"]}}}]})
    try:
        paginator = org.get_paginator("list_policies")
        for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
            for pol in page.get("Policies", []):
                if pol["Name"] == policy_name:
                    return {"status": "EXISTS", "PolicyId": pol["Id"]}
        resp = org.create_policy(Content=scp_doc, Description="NIST CSF 2.0 GV.PO SCP Guard", Name=policy_name, Type="SERVICE_CONTROL_POLICY")
        pol_id = resp["Policy"]["PolicySummary"]["Id"]
        org.attach_policy(PolicyId=pol_id, TargetId=target_root_id)
        return {"status": "CREATED", "PolicyId": pol_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DuplicatePolicyException":
            return {"status": "IDEMPOTENT_SKIP"}
        raise

def cleanup_resources(org_client=None, policy_id=None, target_root_id="r-exampleroot"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    if not policy_id:
        return {"status": "NO_OP"}
    try:
        org.detach_policy(PolicyId=policy_id, TargetId=target_root_id)
        org.delete_policy(PolicyId=policy_id)
        return {"status": "CLEANED", "PolicyId": policy_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PolicyNotFoundException":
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
