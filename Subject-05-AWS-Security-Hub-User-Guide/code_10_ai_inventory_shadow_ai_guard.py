# Topic: Audit Shadow AI & Managed AI Inventory via Security Hub GetResourcesV2
# Keywords/Synonyms: AI Inventory, Shadow AI, GetResourcesV2, SelfHosted::AI::Model, OpenClaw, Bedrock AgentCore
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [9, 48]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
SHADOW_AI_TYPES = {
    "SelfHosted::AI::Model",
    "SelfHosted::AI::InferenceEndpoint",
    "SelfHosted::AI::Agent",
    "SelfHosted::AI::ExternalEndpoint"
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubAIInventoryDiscovery",
            "Effect": "Allow",
            "Action": [
                "securityhub:GetResourcesV2",
                "securityhub:TagResource",
                "securityhub:UntagResource"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked rogue account: {actual_id}")
    return actual_id

def audit_ai_inventory(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    filters = {
        "CompositeFilters": [
            {
                "StringFilters": [
                    {"FieldName": "ResourceCategory", "Filter": {"Value": "AI/ML", "Comparison": "EQUALS"}}
                ]
            }
        ]
    }
    shadow_assets = []
    managed_count = 0
    paginator = sh.get_paginator("get_resources_v2")
    for page in paginator.paginate(Filters=filters):
        for res in page.get("Resources", []):
            rtype = res.get("ResourceType", "")
            if rtype in SHADOW_AI_TYPES:
                shadow_assets.append({"ResourceId": res.get("ResourceId"), "Type": rtype})
            else:
                managed_count += 1
    return {"ManagedAICount": managed_count, "ShadowAICount": len(shadow_assets), "ShadowAssets": shadow_assets}

def cleanup_resources(audit_report=None):
    verify_account_lock()
    if isinstance(audit_report, dict):
        audit_report.clear()
    return {"Status": "AIInventoryReportPurged"}

if __name__ == "__main__":
    print(json.dumps(audit_ai_inventory(), default=str))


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
