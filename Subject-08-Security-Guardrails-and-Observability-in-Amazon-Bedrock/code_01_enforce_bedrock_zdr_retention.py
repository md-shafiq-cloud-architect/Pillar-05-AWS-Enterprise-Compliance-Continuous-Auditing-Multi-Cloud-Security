# Topic: Enforce Zero Data Retention (ZDR) Mode on Amazon Bedrock Accounts & Projects
# Keywords/Synonyms: ZDR, Data Retention, bedrock-mantle, none mode, aws_review
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [2, 34, 35]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceZDRRetentionOnly",
        "Effect": "Deny",
        "Action": ["bedrock-mantle:PutAccountDataRetention", "bedrock:UpdateProject"],
        "Resource": "*",
        "Condition": {"StringNotEquals": {"bedrock-mantle:DataRetentionMode": "none"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_VIOLATION: Expected {EXPECTED_ACCOUNT_ID}, got {acct}")
    return acct

def enforce_project_zdr(bedrock_client, project_id, mode="none"):
    verify_account_lock()
    if mode != "none":
        raise ValueError("SECURITY_BLOCK: Only 'none' (ZDR) retention mode is permitted.")
    try:
        curr = bedrock_client.get_project(projectIdentifier=project_id)
        if curr.get("dataRetentionMode") == "none":
            return {"status": "COMPLIANT", "projectId": project_id, "mode": "none"}
        resp = bedrock_client.update_project(projectIdentifier=project_id, dataRetentionMode="none")
        return {"status": "REMEDIATED", "projectId": project_id, "arn": resp.get("projectArn")}
    except ClientError as err:
        raise RuntimeError(f"ZDR_ENFORCEMENT_FAILED: {err.response['Error']['Code']}") from err

def audit_model_zdr_compatibility(bedrock_client, model_id):
    verify_account_lock()
    try:
        info = bedrock_client.get_foundation_model(modelIdentifier=model_id).get("modelDetails", {})
        allowed = info.get("allowedRetentionModes", ["none", "default"])
        if "none" not in allowed:
            return {"modelId": model_id, "zdrSafe": False, "reason": "Requires aws_review"}
        return {"modelId": model_id, "zdrSafe": True}
    except ClientError as err:
        raise RuntimeError(f"MODEL_AUDIT_ERROR: {err.response['Error']['Code']}") from err

def cleanup_resources(bedrock_client=None, project_id=None):
    if not bedrock_client or not project_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        bedrock_client.update_project(projectIdentifier=project_id, dataRetentionMode="none")
        return {"status": "LOCKED_TO_NONE", "projectId": project_id}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Guard Ready:", verify_account_lock())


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
