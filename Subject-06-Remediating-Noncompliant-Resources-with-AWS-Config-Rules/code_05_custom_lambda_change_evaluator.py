# Topic: Custom Lambda Change-Triggered Evaluator with Oversized & Deleted Resource Guard
# Keywords/Synonyms: ConfigurationItemChangeNotification, OversizedConfigurationItemChangeNotification, NOT_APPLICABLE
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [4, 5, 10, 11]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
ALLOWED_INSTANCE_TYPES = {"t3.micro", "t3.small", "m6i.large"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ChangeTriggeredLambdaConfigEvaluator",
            "Effect": "Allow",
            "Action": [
                "config:GetResourceConfigHistory",
                "config:PutEvaluations"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked rogue account: {actual_id}")
    return actual_id

def evaluate_config_change(event, cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    invoking = json.loads(event.get("invokingEvent", "{}"))
    msg_type = invoking.get("messageType")
    if msg_type == "OversizedConfigurationItemChangeNotification":
        summary = invoking["configurationItemSummary"]
        hist = cfg.get_resource_config_history(resourceType=summary["resourceType"], resourceId=summary["resourceId"], limit=1)
        ci = hist["configurationItems"][0]
    else:
        ci = invoking.get("configurationItem", {})
    status = ci.get("configurationItemStatus", "ResourceDeleted")
    if event.get("eventLeftScope") or status in ("ResourceDeleted", "ResourceDeletedNotRecorded"):
        comp_type = "NOT_APPLICABLE"
    elif ci.get("resourceType") != "AWS::EC2::Instance":
        comp_type = "NOT_APPLICABLE"
    else:
        inst_type = ci.get("configuration", {}).get("instanceType")
        comp_type = "COMPLIANT" if inst_type in ALLOWED_INSTANCE_TYPES else "NON_COMPLIANT"
    evaluation = {
        "ComplianceResourceType": ci.get("resourceType", "AWS::EC2::Instance"),
        "ComplianceResourceId": ci.get("resourceId", "i-unknown"),
        "ComplianceType": comp_type,
        "OrderingTimestamp": ci.get("configurationItemCaptureTime", "2026-12-10T00:00:00Z")
    }
    cfg.put_evaluations(Evaluations=[evaluation], ResultToken=event.get("resultToken", "TEST_TOKEN"))
    return {"ComplianceType": comp_type, "ResourceId": evaluation["ComplianceResourceId"]}

def cleanup_resources(eval_cache=None):
    verify_account_lock()
    if isinstance(eval_cache, dict):
        eval_cache.clear()
    return {"Status": "ChangeEvaluatorCachePurged"}

if __name__ == "__main__":
    evt = {"invokingEvent": json.dumps({"messageType": "ConfigurationItemChangeNotification", "configurationItem": {"resourceType": "AWS::EC2::Instance", "resourceId": "i-123", "configurationItemStatus": "OK", "configuration": {"instanceType": "t3.micro"}}}), "resultToken": "LOCAL"}
    print(json.dumps(evaluate_config_change(evt), default=str))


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
