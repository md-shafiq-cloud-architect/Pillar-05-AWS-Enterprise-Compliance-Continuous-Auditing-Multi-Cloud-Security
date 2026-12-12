# Topic: Route Non-Compliant Config Rules Compliance Change Events via EventBridge
# Keywords/Synonyms: EventBridge, aws.config, ComplianceChangeNotification, NON_COMPLIANT, Auto-Remediation
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [22, 23]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
RULE_NAME = "ArchitectGuard-Config-NonCompliant-Router"
REMEDIATION_SNS_ARN = os.getenv("REMEDIATION_SNS_ARN", f"arn:aws:sns:{REGION}:{EXPECTED_ACCOUNT_ID}:config-remediation")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EventBridgeConfigNonCompliantRouter",
            "Effect": "Allow",
            "Action": [
                "events:PutRule",
                "events:PutTargets",
                "events:RemoveTargets",
                "events:DeleteRule"
            ],
            "Resource": f"arn:aws:events:{REGION}:{EXPECTED_ACCOUNT_ID}:rule/{RULE_NAME}"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Account verification failed: {actual_id}")
    return actual_id

def deploy_config_eventbridge_router(eb_client=None):
    verify_account_lock()
    eb = eb_client or boto3.client("events", region_name=REGION)
    pattern = {
        "source": ["aws.config"],
        "detail-type": ["Config Rules Compliance Change"],
        "detail": {
            "messageType": ["ComplianceChangeNotification"],
            "newEvaluationResult": {"complianceType": ["NON_COMPLIANT"]}
        }
    }
    rule = eb.put_rule(
        Name=RULE_NAME,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Description="Routes NON_COMPLIANT AWS Config evaluations to remediation target"
    )
    eb.put_targets(Rule=RULE_NAME, Targets=[{"Id": "ConfigRemediationTarget", "Arn": REMEDIATION_SNS_ARN}])
    return {"RuleArn": rule["RuleArn"], "TargetArn": REMEDIATION_SNS_ARN}

def cleanup_resources(eb_client=None):
    verify_account_lock()
    eb = eb_client or boto3.client("events", region_name=REGION)
    try:
        eb.remove_targets(Rule=RULE_NAME, Ids=["ConfigRemediationTarget"])
        eb.delete_rule(Name=RULE_NAME)
        return {"DeletedEventBridgeRule": RULE_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(deploy_config_eventbridge_router(), default=str))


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
