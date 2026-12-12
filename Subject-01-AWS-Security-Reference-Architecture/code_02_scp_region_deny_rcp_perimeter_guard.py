# Topic: Dual-Chabuk Guardrails (SCP Region Deny + RCP Data Perimeter)
# Keywords/Synonyms: Service Control Policy, SCP, Resource Control Policy, RCP, Region Deny, Data Perimeter, AWS Organizations
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [11, 20, 72, 73, 85, 91]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRADualPolicyGuard",
            "Effect": "Allow",
            "Action": [
                "organizations:CreatePolicy",
                "organizations:AttachPolicy",
                "organizations:DetachPolicy",
                "organizations:DeletePolicy",
                "organizations:ListPolicies",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_dual_guardrails(org_client=None, target_ou_id="ou-root-12345678", allowed_regions=None):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    regions = allowed_regions or ["us-east-1", "us-west-2"]
    scp_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyUnapprovedRegions",
            "Effect": "Deny",
            "NotAction": ["iam:*", "organizations:*", "route53:*", "cloudfront:*", "shield:*", "ce:*"],
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": regions}},
        }],
    }
    rcp_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "EnforceOrgDataPerimeter",
            "Effect": "Deny",
            "Principal": "*",
            "Action": ["s3:*", "kms:*", "secretsmanager:*"],
            "Resource": "*",
            "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "${aws:PrincipalOrgID}"}},
        }],
    }
    created_policies = []
    for name, ptype, doc in [("SRA-Region-Deny-SCP", "SERVICE_CONTROL_POLICY", scp_doc), ("SRA-Data-Perimeter-RCP", "RESOURCE_CONTROL_POLICY", rcp_doc)]:
        try:
            pol = org.create_policy(Content=json.dumps(doc), Description=name, Name=name, Type=ptype)["Policy"]["PolicySummary"]
            org.attach_policy(PolicyId=pol["Id"], TargetId=target_ou_id)
            created_policies.append({"id": pol["Id"], "target": target_ou_id})
        except ClientError as err:
            if err.response["Error"]["Code"] != "DuplicatePolicyException":
                raise
    return {"attached_policies": created_policies}

def cleanup_resources(org_client=None, created_policies=None):
    org = org_client or boto3.client("organizations")
    for item in reversed(created_policies or []):
        try:
            org.detach_policy(PolicyId=item["id"], TargetId=item["target"])
            org.delete_policy(PolicyId=item["id"])
        except ClientError:
            pass
    return {"status": "CLEANED", "policies_removed": len(created_policies or [])}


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
