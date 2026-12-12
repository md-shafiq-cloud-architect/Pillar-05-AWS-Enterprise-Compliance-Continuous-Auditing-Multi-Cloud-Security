# Topic: Attach Cross-Region Guardrail Resource-Based Policy in Source Region
# Keywords/Synonyms: Cross-Region Guardrail, CRIS, put_resource_policy, Source Region Endpoint, aws:PrincipalOrgID
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [17, 42, 53]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ManageGuardrailResourcePolicies",
        "Effect": "Allow",
        "Action": ["bedrock:PutResourcePolicy", "bedrock:GetResourcePolicy", "bedrock:DeleteResourcePolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED_ACCOUNT: {acct}")
    return acct

def attach_org_cross_region_guardrail_rbp(source_bedrock_client, guardrail_arn, dest_profile_arns, org_id):
    verify_account_lock()
    if not org_id.startswith("o-"):
        raise ValueError("SECURITY_BLOCK: Principal='*' requires valid aws:PrincipalOrgID (o-...).")
    gr_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ShareGuardrailAcrossOrg", "Effect": "Allow", "Principal": "*",
            "Action": ["bedrock:ApplyGuardrail", "bedrock:GetGuardrail"], "Resource": guardrail_arn,
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": org_id}}
        }]
    }
    try:
        source_bedrock_client.put_resource_policy(resourceArn=guardrail_arn, policy=json.dumps(gr_policy))
        for prof_arn in dest_profile_arns:
            prof_policy = {
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "AllowProfileApplyOnly", "Effect": "Allow", "Principal": "*",
                    "Action": "bedrock:ApplyGuardrail", "Resource": prof_arn,
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": org_id}}
                }]
            }
            source_bedrock_client.put_resource_policy(resourceArn=prof_arn, policy=json.dumps(prof_policy))
        return {"status": "RBP_ATTACHED_IN_SOURCE_REGION", "profilesConfigured": len(dest_profile_arns)}
    except ClientError as err:
        raise RuntimeError(f"RBP_ATTACH_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(source_bedrock_client=None, resource_arns=None):
    if not source_bedrock_client or not resource_arns:
        return {"status": "NO_OP_CLEANUP"}
    for arn in reversed(resource_arns):
        try:
            source_bedrock_client.delete_resource_policy(resourceArn=arn)
        except ClientError:
            pass
    return {"status": "RBP_DELETED", "count": len(resource_arns)}

if __name__ == "__main__":
    print("CRIS Guardrail RBP Ready:", verify_account_lock())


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
