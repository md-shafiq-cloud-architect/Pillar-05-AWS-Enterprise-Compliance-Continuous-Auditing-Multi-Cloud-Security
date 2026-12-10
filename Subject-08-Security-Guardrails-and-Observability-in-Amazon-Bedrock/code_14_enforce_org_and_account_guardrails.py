# Topic: Apply Organization-Level and Account-Level Bedrock Guardrail Enforcements
# Keywords/Synonyms: Organization Enforcement, Account Enforcement, PutEnforcedGuardrailConfiguration, BEDROCK_POLICY
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [54]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "EnforceAccountAndOrgGuardrails",
        "Effect": "Allow",
        "Action": ["bedrock:PutEnforcedGuardrailConfiguration", "bedrock:ListEnforcedGuardrailsConfiguration",
                   "bedrock:DeleteEnforcedGuardrailConfiguration", "organizations:EnablePolicyType", "organizations:CreatePolicy"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_VIOLATION: {acct}")
    return acct

def enable_account_enforced_guardrail(bedrock_client, guardrail_arn, version="1", selective_guarding=False):
    verify_account_lock()
    mode = "SELECTIVE" if selective_guarding else "COMPREHENSIVE"
    try:
        resp = bedrock_client.put_enforced_guardrail_configuration(
            guardrailInferenceConfig={
                "guardrailIdentifier": guardrail_arn,
                "guardrailVersion": str(version),
                "selectiveContentGuarding": {"system": mode, "messages": mode}
            }
        )
        return {"status": "ACCOUNT_ENFORCED", "configId": resp.get("configId"), "mode": mode}
    except ClientError as err:
        raise RuntimeError(f"ENFORCEMENT_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(bedrock_client=None, config_id=None):
    if not bedrock_client or not config_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        bedrock_client.delete_enforced_guardrail_configuration(configId=config_id)
        return {"status": "ENFORCEMENT_REMOVED", "configId": config_id}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Org/Account Enforcer Ready:", verify_account_lock())
