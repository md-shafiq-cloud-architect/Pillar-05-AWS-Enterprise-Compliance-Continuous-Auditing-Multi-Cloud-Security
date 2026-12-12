# Topic: Trigger Real-Time SNS Alerts on Bedrock Customization & Batch Job State Changes
# Keywords/Synonyms: EventBridge, aws.bedrock, Model Customization Job State Change, Batch Inference, SNS Alert
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [62]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ManageBedrockEventBridgeAlerts",
        "Effect": "Allow",
        "Action": ["events:PutRule", "events:PutTargets", "events:RemoveTargets", "events:DeleteRule", "sns:Publish"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED_ACCOUNT: {acct}")
    return acct

def deploy_bedrock_job_alert_rule(events_client, rule_name, sns_topic_arn):
    verify_account_lock()
    pattern = {
        "source": ["aws.bedrock"],
        "detail-type": ["Model Customization Job State Change", "Batch Inference Job State Change"],
        "detail": {"status": ["Failed", "Stopped", "Completed"]}
    }
    try:
        rule = events_client.put_rule(
            Name=rule_name, EventPattern=json.dumps(pattern),
            State="ENABLED", Description="Alert SecOps on Bedrock Job State Transitions"
        )
        events_client.put_targets(Rule=rule_name, Targets=[{"Id": "SecOpsSNSTarget", "Arn": sns_topic_arn}])
        return {"status": "RULE_ENABLED", "ruleArn": rule["RuleArn"], "target": sns_topic_arn}
    except ClientError as err:
        raise RuntimeError(f"EVENTBRIDGE_RULE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(events_client=None, rule_name=None):
    if not events_client or not rule_name:
        return {"status": "NO_OP_CLEANUP"}
    try:
        events_client.remove_targets(Rule=rule_name, Ids=["SecOpsSNSTarget"])
        events_client.delete_rule(Name=rule_name)
        return {"status": "RULE_DELETED", "ruleName": rule_name}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("EventBridge Bedrock Guard Ready:", verify_account_lock())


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
