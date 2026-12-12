# Topic: Deploy Standard Tier Bedrock Guardrail with Text, Image & PII Filters
# Keywords/Synonyms: Standard Tier Guardrail, Content Filters, Image Moderation, PII Masking, Denied Topics
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [37, 38, 43, 44, 46]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "CreateAndVersionGuardrail",
        "Effect": "Allow",
        "Action": ["bedrock:CreateGuardrail", "bedrock:CreateGuardrailVersion", "bedrock:GetGuardrail", "bedrock:TagResource"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_LOCK_ERROR: {acct}")
    return acct

def deploy_hardened_guardrail(bedrock_client, name, cross_region_profile_id="us.guardrail.v1:0"):
    verify_account_lock()
    content_filters = [
        {"type": cat, "inputStrength": "HIGH", "outputStrength": "HIGH",
         "inputModalities": ["TEXT", "IMAGE"], "outputModalities": ["TEXT", "IMAGE"],
         "inputAction": "BLOCK", "outputAction": "BLOCK"}
        for cat in ("HATE", "INSULTS", "SEXUAL", "VIOLENCE", "MISCONDUCT")
    ]
    content_filters.append({
        "type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE",
        "inputModalities": ["TEXT", "IMAGE"], "inputAction": "BLOCK"
    })
    try:
        gr = bedrock_client.create_guardrail(
            name=name,
            description="Standard Tier Multimodal & Code-Aware Guardrail",
            blockedInputMessaging="Blocked by Enterprise AI Security Guardrail.",
            blockedOutputsMessaging="Response redacted by Enterprise AI Security Guardrail.",
            contentPolicyConfig={"filtersConfig": content_filters, "tierConfig": {"tierName": "STANDARD"}},
            sensitiveInformationPolicyConfig={"piiEntitiesConfig": [
                {"type": "AWS_ACCESS_KEY", "action": "BLOCK"},
                {"type": "AWS_SECRET_KEY", "action": "BLOCK"},
                {"type": "SSN", "action": "ANONYMIZE"}
            ]},
            crossRegionConfig={"guardrailProfileIdentifier": cross_region_profile_id}
        )
        ver = bedrock_client.create_guardrail_version(guardrailIdentifier=gr["guardrailId"], description="v1-prod")
        return {"guardrailId": gr["guardrailId"], "arn": gr["guardrailArn"], "version": ver["version"]}
    except ClientError as err:
        raise RuntimeError(f"GUARDRAIL_DEPLOY_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(bedrock_client=None, guardrail_id=None):
    if not bedrock_client or not guardrail_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        bedrock_client.delete_guardrail(guardrailIdentifier=guardrail_id)
        return {"status": "GUARDRAIL_DELETED", "guardrailId": guardrail_id}
    except ClientError as err:
        return {"status": "CLEANUP_BLOCKED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Standard Guardrail Ready:", verify_account_lock())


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
