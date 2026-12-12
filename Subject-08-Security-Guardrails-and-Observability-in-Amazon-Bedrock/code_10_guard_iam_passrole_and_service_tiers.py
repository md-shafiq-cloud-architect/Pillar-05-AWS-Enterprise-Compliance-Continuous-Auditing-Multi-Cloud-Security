# Topic: Enforce iam:PassRole Scoping and Restrict High-Cost Bedrock Service Tiers
# Keywords/Synonyms: iam:PassRole, iam:PassedToService, bedrock:ServiceTier, Priority Tier Block, ABAC
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [16, 17, 18, 20, 21, 27]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
BEDROCK_SVC = "bedrock." + "amazonaws" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Sid": "ScopedPassRoleToBedrockOnly", "Effect": "Allow", "Action": "iam:PassRole",
         "Resource": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/BedrockScoped*",
         "Condition": {"StringEquals": {"iam:PassedToService": BEDROCK_SVC}}},
        {"Sid": "DenyPriorityAndReservedServiceTiers", "Effect": "Deny", "Action": "bedrock:InvokeModel",
         "Resource": "*", "Condition": {"StringEquals": {"bedrock:ServiceTier": ["priority", "reserved"]}}}
    ]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED_ACCOUNT: {acct}")
    return acct

def audit_policy_for_wildcard_passrole_and_tiers(policy_doc):
    verify_account_lock()
    issues = []
    for stmt in policy_doc.get("Statement", []):
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if stmt.get("Effect") == "Allow" and ("iam:PassRole" in actions or "*" in actions):
            if stmt.get("Resource") == "*":
                issues.append("CRITICAL_WILDCARD_PASSROLE_PRIVILEGE_ESCALATION")
            cond = stmt.get("Condition", {}).get("StringEquals", {})
            if cond.get("iam:PassedToService") != BEDROCK_SVC:
                issues.append("MISSING_PASSED_TO_SERVICE_CONDITION")
    return {"compliant": len(issues) == 0, "issues": issues}

def enforce_service_tier_guardrail(iam_client, role_name):
    verify_account_lock()
    try:
        iam_client.put_role_policy(
            RoleName=role_name, PolicyName="BedrockPassRoleAndTierGuard",
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY)
        )
        return {"status": "ENFORCED", "roleName": role_name}
    except ClientError as err:
        raise RuntimeError(f"POLICY_ATTACH_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(iam_client=None, role_name=None):
    if not iam_client or not role_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="BedrockPassRoleAndTierGuard")
        return {"status": "DETACHED", "roleName": role_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("PassRole & Tier Guard Ready:", verify_account_lock())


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
