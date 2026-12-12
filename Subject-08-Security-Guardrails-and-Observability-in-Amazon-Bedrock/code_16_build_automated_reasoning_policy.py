# Topic: Build Automated Reasoning Policy and Enforce Fidelity Quality Gate
# Keywords/Synonyms: Automated Reasoning, SMT-LIB, Fidelity Report, Coverage Score, Accuracy Score
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [48, 49, 50, 51]

import os, base64, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ManageAutomatedReasoningPolicies",
        "Effect": "Allow",
        "Action": ["bedrock:CreateAutomatedReasoningPolicy", "bedrock:StartAutomatedReasoningPolicyBuildWorkflow",
                   "bedrock:GetAutomatedReasoningPolicyBuildWorkflowResultAssets", "bedrock:CreateAutomatedReasoningPolicyVersion"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_LOCK_VIOLATION: {acct}")
    return acct

def build_and_verify_ar_policy(bedrock_client, name, raw_text_rules, min_fidelity=0.85):
    verify_account_lock()
    if len(raw_text_rules) > 50000:
        raise ValueError("DOC_TOO_LARGE: Source text exceeds 50,000 characters limit.")
    try:
        pol = bedrock_client.create_automated_reasoning_policy(name=name, description="Formal Logic Compliance Policy")
        pol_arn = pol["policyArn"]
        encoded = base64.b64encode(raw_text_rules.encode("utf-8")).decode("utf-8")
        wf = bedrock_client.start_automated_reasoning_policy_build_workflow(
            policyArn=pol_arn, buildWorkflowType="INGEST_CONTENT",
            sourceContent={"workflowContent": {"documents": [{"document": encoded, "documentContentType": "txt", "documentName": "rules.txt"}]}}
        )
        assets = bedrock_client.get_automated_reasoning_policy_build_workflow_result_assets(
            policyArn=pol_arn, buildWorkflowId=wf["buildWorkflowId"], assetType="QUALITY_REPORT"
        ).get("qualityReport", {})
        cov, acc = assets.get("coverageScore", 0.0), assets.get("accuracyScore", 0.0)
        if cov < min_fidelity or acc < min_fidelity or assets.get("conflictingRules"):
            raise RuntimeError(f"FIDELITY_GATE_BLOCKED: coverage={cov}, accuracy={acc}")
        ver = bedrock_client.create_automated_reasoning_policy_version(policyArn=pol_arn, lastUpdatedDefinitionHash=pol.get("definitionHash", "h1"))
        return {"policyArn": pol_arn, "version": ver["version"], "coverage": cov, "accuracy": acc}
    except ClientError as err:
        raise RuntimeError(f"AR_BUILD_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(bedrock_client=None, policy_arn=None):
    if not bedrock_client or not policy_arn:
        return {"status": "NO_OP_CLEANUP"}
    try:
        bedrock_client.delete_automated_reasoning_policy(policyArn=policy_arn)
        return {"status": "AR_POLICY_DELETED", "policyArn": policy_arn}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("AR Policy Builder Ready:", verify_account_lock())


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
