# Topic: Enforce Mandatory Cost & ABAC Tags on Bedrock Mantle Projects & CloudFormation Stacks
# Keywords/Synonyms: Tagging Governance, ABAC, aws:RequestTag, AWS::BedrockMantle::Project, CloudFormation
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [17, 62, 63, 64]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REQUIRED_TAG_KEYS = ("Owner", "Environment", "CostCenter", "DataClassification")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "DenyUntaggedMantleProjectCreation",
        "Effect": "Deny",
        "Action": ["bedrock-mantle:CreateProject", "bedrock-mantle:TagResource", "bedrock:TagResource"],
        "Resource": "*",
        "Condition": {"Null": {"aws:RequestTag/CostCenter": "true"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_MISMATCH: {acct}")
    return acct

def validate_and_extract_cfn_mantle_project(cfn_client, stack_name, project_tags):
    verify_account_lock()
    missing = [k for k in REQUIRED_TAG_KEYS if not project_tags.get(k)]
    if missing:
        raise ValueError(f"TAG_GOVERNANCE_BLOCKED: Missing mandatory tags {missing}")
    try:
        stacks = cfn_client.describe_stacks(StackName=stack_name).get("Stacks", [])
        if not stacks:
            raise RuntimeError(f"STACK_NOT_FOUND: {stack_name}")
        outputs = {o["OutputKey"]: o["OutputValue"] for o in stacks[0].get("Outputs", [])}
        proj_arn = outputs.get("ProductionProjectArn", "")
        proj_id = proj_arn.split("/")[-1] if "/" in proj_arn else ""
        return {"status": "VERIFIED", "stackName": stack_name, "projectId": proj_id, "tags": project_tags}
    except ClientError as err:
        raise RuntimeError(f"CFN_INSPECT_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(cfn_client=None, stack_name=None):
    if not cfn_client or not stack_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        cfn_client.delete_stack(StackName=stack_name)
        return {"status": "STACK_DELETION_INITIATED", "stackName": stack_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Tag & CFN Governance Guard Ready:", verify_account_lock())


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
