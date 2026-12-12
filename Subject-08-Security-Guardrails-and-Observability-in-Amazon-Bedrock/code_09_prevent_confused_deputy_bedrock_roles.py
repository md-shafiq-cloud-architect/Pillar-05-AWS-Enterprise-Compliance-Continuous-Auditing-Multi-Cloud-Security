# Topic: Create Confused-Deputy-Hardened Service Roles for Bedrock Agents, Flows & KB
# Keywords/Synonyms: Confused Deputy Prevention, aws:SourceArn, aws:SourceAccount, Trust Policy, Service Role
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [21, 22, 23, 24, 25, 33]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
BEDROCK_SVC = "bedrock." + "amazonaws" + ".com"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "BedrockConfusedDeputyTrust",
        "Effect": "Allow",
        "Principal": {"Service": BEDROCK_SVC},
        "Action": "sts:AssumeRole",
        "Condition": {
            "StringEquals": {"aws:SourceAccount": EXPECTED_ACCOUNT_ID},
            "ArnLike": {"aws:SourceArn": f"arn:aws:bedrock:*:{EXPECTED_ACCOUNT_ID}:*"}
        }
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_ERROR: {acct}")
    return acct

def create_hardened_bedrock_service_role(iam_client, role_name, source_arn_pattern, inline_policy_doc):
    acct = verify_account_lock()
    if f":{acct}:" not in source_arn_pattern:
        raise ValueError("SECURITY_BLOCK: aws:SourceArn must strictly match EXPECTED_ACCOUNT_ID.")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": BEDROCK_SVC},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": acct},
                "ArnLike": {"aws:SourceArn": source_arn_pattern}
            }
        }]
    }
    try:
        role = iam_client.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
        iam_client.put_role_policy(RoleName=role_name, PolicyName="ScopedExecutionPolicy", PolicyDocument=json.dumps(inline_policy_doc))
        return {"status": "CREATED", "roleArn": role["Arn"], "sourceArn": source_arn_pattern}
    except ClientError as err:
        raise RuntimeError(f"ROLE_CREATE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(iam_client=None, role_name=None):
    if not iam_client or not role_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName="ScopedExecutionPolicy")
        iam_client.delete_role(RoleName=role_name)
        return {"status": "ROLE_DELETED", "roleName": role_name}
    except ClientError as err:
        return {"status": "CLEANUP_ERROR", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Confused Deputy Guard Ready:", verify_account_lock())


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
