# Topic: Configure CloudTrail Advanced Event Selectors for Bedrock Data Events & Stream Tokens
# Keywords/Synonyms: CloudTrail Data Events, Advanced Event Selectors, AwsServiceEvent, AdditionalEventData, GuardDuty
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [30, 59, 60]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ManageBedrockCloudTrailSelectors",
        "Effect": "Allow",
        "Action": ["cloudtrail:PutEventSelectors", "cloudtrail:GetEventSelectors", "guardduty:ListDetectors"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_VIOLATION: {acct}")
    return acct

def enable_bedrock_data_event_selectors(ct_client, trail_name):
    verify_account_lock()
    selectors = [{
        "Name": "BedrockAndMantleDataPlaneAudit",
        "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": [
                "AWS::Bedrock::AgentAlias", "AWS::Bedrock::KnowledgeBase",
                "AWS::Bedrock::FlowAlias", "AWS::Bedrock::Guardrail", "AWS::BedrockMantle::Project"
            ]}
        ]
    }]
    try:
        ct_client.put_event_selectors(TrailName=trail_name, AdvancedEventSelectors=selectors)
        return {"status": "DATA_EVENTS_ENABLED", "trail": trail_name, "selectorCount": len(selectors)}
    except ClientError as err:
        raise RuntimeError(f"CLOUDTRAIL_SELECTOR_FAILED: {err.response['Error']['Code']}") from err

def parse_stream_completion_tokens(ct_event):
    if ct_event.get("eventType") != "AwsServiceEvent":
        return {"isStreamCompletion": False, "countableApiCall": ct_event.get("eventType") == "AwsApiCall"}
    details = ct_event.get("serviceEventDetails", {}).get("AdditionalEventData", {})
    return {
        "isStreamCompletion": True, "countableApiCall": False,
        "parentRequestId": ct_event.get("parentRequestId"),
        "inputTokens": details.get("inputTokens", 0), "outputTokens": details.get("outputTokens", 0)
    }

def cleanup_resources(ct_client=None, trail_name=None):
    if not ct_client or not trail_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        ct_client.put_event_selectors(TrailName=trail_name, AdvancedEventSelectors=[])
        return {"status": "SELECTORS_CLEARED", "trail": trail_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("CloudTrail Bedrock Guard Ready:", verify_account_lock())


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
