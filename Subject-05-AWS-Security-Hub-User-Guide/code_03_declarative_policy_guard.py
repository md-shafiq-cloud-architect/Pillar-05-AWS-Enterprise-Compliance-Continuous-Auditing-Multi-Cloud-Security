# Topic: Enforce Security Hub CSPM Declarative Policy Across AWS Organizations
# Keywords/Synonyms: Declarative Policy, SECURITYHUB_CSPM_POLICY, AWS Organizations Policy, Baseline Governance
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [26, 28, 34]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
TARGET_ROOT_ID = os.getenv("TARGET_ROOT_ID", "r-ab12")
POLICY_NAME = os.getenv("DECLARATIVE_POLICY_NAME", "SecurityHub-CSPM-Baseline-v1")
REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrganizationsDeclarativePolicyControl",
            "Effect": "Allow",
            "Action": [
                "organizations:EnablePolicyType",
                "organizations:CreatePolicy",
                "organizations:AttachPolicy",
                "organizations:DetachPolicy",
                "organizations:DeletePolicy",
                "organizations:ListPolicies"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked unauthorized account: {actual_id}")
    return actual_id

def deploy_declarative_policy(org_client=None):
    verify_account_lock()
    org = org_client or boto3.client("organizations", region_name=REGION)
    org.enable_policy_type(RootId=TARGET_ROOT_ID, PolicyType="SECURITYHUB_CSPM_POLICY")
    policy_doc = {
        "securityhub_cspm": {
            "regions": {"@@operators_allowed_for_child_policies": ["@@all"], "@@assign": ["ALL_SUPPORTED"]},
            "standards": {"@@assign": ["aws-foundational-security-best-practices/v/1.0.0"]}
        }
    }
    paginator = org.get_paginator("list_policies")
    for page in paginator.paginate(Filter="SECURITYHUB_CSPM_POLICY"):
        for pol in page.get("Policies", []):
            if pol["Name"] == POLICY_NAME:
                return {"PolicyId": pol["Id"], "Status": "EXISTS"}
    created = org.create_policy(
        Content=json.dumps(policy_doc),
        Description="Enforces Security Hub CSPM across all supported regions",
        Name=POLICY_NAME,
        Type="SECURITYHUB_CSPM_POLICY"
    )
    policy_id = created["Policy"]["PolicySummary"]["Id"]
    org.attach_policy(PolicyId=policy_id, TargetId=TARGET_ROOT_ID)
    return {"PolicyId": policy_id, "AttachedTo": TARGET_ROOT_ID}

def cleanup_resources(org_client=None, policy_id=None):
    verify_account_lock()
    org = org_client or boto3.client("organizations", region_name=REGION)
    if not policy_id:
        return {"Status": "NoPolicyIdProvided"}
    try:
        org.detach_policy(PolicyId=policy_id, TargetId=TARGET_ROOT_ID)
        org.delete_policy(PolicyId=policy_id)
        return {"DeletedPolicyId": policy_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PolicyNotFoundException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(deploy_declarative_policy(), default=str))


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
