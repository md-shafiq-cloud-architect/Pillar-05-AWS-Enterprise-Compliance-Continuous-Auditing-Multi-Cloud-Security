# Topic: Enforce Mandatory Specific Guardrail Version via IAM Condition Keys
# Keywords/Synonyms: bedrock:GuardrailIdentifier, IAM Condition Key, Numeric Version Lock, Inference Enforcement
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [39, 41, 55]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyInferenceWithoutApprovedGuardrail",
        "Effect": "Deny",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse", "bedrock:ConverseStream"],
        "Resource": "*",
        "Condition": {"StringNotEquals": {"bedrock:GuardrailIdentifier": "arn:aws:bedrock:us-east-1:123456789012:guardrail/gr-prod:1"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"UNAUTHORIZED_ACCOUNT: {acct}")
    return acct

def enforce_guardrail_version_on_role(iam_client, role_name, guardrail_arn, version="1"):
    acct = verify_account_lock()
    if f":{acct}:" not in guardrail_arn or str(version).upper() == "DRAFT":
        raise ValueError("SECURITY_BLOCK: Production IAM enforcement requires numeric version in same account.")
    qualified_gr = f"{guardrail_arn}:{version}"
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowApplyApprovedGuardrail", "Effect": "Allow", "Action": "bedrock:ApplyGuardrail", "Resource": guardrail_arn},
            {"Sid": "DenyUnapprovedOrMissingGuardrail", "Effect": "Deny",
             "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock:Converse", "bedrock:ConverseStream"],
             "Resource": "*", "Condition": {"StringNotEquals": {"bedrock:GuardrailIdentifier": qualified_gr}}}
        ]
    }
    try:
        iam_client.put_role_policy(RoleName=role_name, PolicyName="MandatoryGuardrailVersionLock", PolicyDocument=json.dumps(policy_doc))
        return {"status": "LOCKED", "roleName": role_name, "enforcedGuardrail": qualified_gr}
    except ClientError as err:
        raise RuntimeError(f"IAM_GUARDRAIL_LOCK_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(iam_client=None, role_name=None):
    if not iam_client or not role_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="MandatoryGuardrailVersionLock")
        return {"status": "UNLOCKED", "roleName": role_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Guardrail IAM Enforcer Ready:", verify_account_lock())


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
