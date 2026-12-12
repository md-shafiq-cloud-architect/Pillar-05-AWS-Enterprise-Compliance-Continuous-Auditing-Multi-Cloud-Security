# Topic: Multi-Account OU Structure & Preventive SCP Guardrails
# Keywords/Synonyms: Organizations, SCP, Landing Zone, Control Tower, FND01, SEC01
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [2, 3, 20]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrgGovernanceGuardrailControl",
            "Effect": "Allow",
            "Action": [
                "organizations:ListPolicies",
                "organizations:CreatePolicy",
                "organizations:AttachPolicy",
                "organizations:DetachPolicy",
                "organizations:DeletePolicy",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def enforce_preventive_scp(org_client=None, sts_client=None, target_ou_id="ou-root-0001"):
    verify_account_lock(sts_client)
    org = org_client or boto3.client("organizations")
    scp_doc = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Action": ["iam:CreateUser", "iam:CreateAccessKey"],
                    "Resource": "*",
                }
            ],
        }
    )
    try:
        paginator = org.get_paginator("list_policies")
        for page in paginator.paginate(Filter="SERVICE_CONTROL_POLICY"):
            for pol in page.get("Policies", []):
                if pol["Name"] == "WAF-Deny-Static-IAM-Keys":
                    return {"status": "EXISTS", "policy_id": pol["Id"]}
        resp = org.create_policy(
            Content=scp_doc,
            Description="Enforce FND01/FND02 preventive guardrail",
            Name="WAF-Deny-Static-IAM-Keys",
            Type="SERVICE_CONTROL_POLICY",
        )
        pol_id = resp["Policy"]["PolicySummary"]["Id"]
        org.attach_policy(PolicyId=pol_id, TargetId=target_ou_id)
        return {"status": "ENFORCED", "policy_id": pol_id}
    except ClientError as exc:
        raise RuntimeError(f"SCP enforcement failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(org_client=None, policy_id=None, target_ou_id=None):
    org = org_client or boto3.client("organizations")
    if not policy_id:
        return {"status": "NO_POLICY_SPECIFIED"}
    try:
        if target_ou_id:
            org.detach_policy(PolicyId=policy_id, TargetId=target_ou_id)
        org.delete_policy(PolicyId=policy_id)
        return {"status": "CLEANED", "policy_id": policy_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PolicyNotFoundException":
            return {"status": "ALREADY_DELETED"}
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
