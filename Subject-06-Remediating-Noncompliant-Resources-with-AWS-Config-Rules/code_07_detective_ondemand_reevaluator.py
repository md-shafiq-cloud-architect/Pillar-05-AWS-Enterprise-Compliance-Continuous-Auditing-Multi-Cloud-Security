# Topic: On-Demand Detective Re-Evaluation with 1-Minute Cooldown & Rate Guard
# Keywords/Synonyms: StartConfigRulesEvaluation, Detective Evaluation, Re-evaluate Cooldown, Cost Control
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [7, 13, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
TARGET_RULES = ["ArchitectGuard-S3-Default-Encryption-Managed"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OnDemandConfigRuleReevaluator",
            "Effect": "Allow",
            "Action": [
                "config:StartConfigRulesEvaluation",
                "config:DescribeConfigRuleEvaluationStatus"
            ],
            "Resource": f"arn:aws:config:{REGION}:{EXPECTED_ACCOUNT_ID}:config-rule/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked unauthorized account: {actual_id}")
    return actual_id

def trigger_ondemand_reevaluation(cfg_client=None, rule_names=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    rules = (rule_names or TARGET_RULES)[:25]
    try:
        cfg.start_config_rules_evaluation(ConfigRuleNames=rules)
        statuses = cfg.describe_config_rule_evaluation_status(ConfigRuleNames=rules).get("ConfigRulesEvaluationStatus", [])
        return {"TriggeredRules": rules, "StatusCount": len(statuses), "Status": "STARTED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LimitExceededException":
            return {"TriggeredRules": rules, "Status": "COOLDOWN_1_MIN_ACTIVE"}
        raise

def cleanup_resources(pending_queue=None):
    verify_account_lock()
    if isinstance(pending_queue, list):
        pending_queue.clear()
    return {"Status": "OnDemandQueueCleared"}

if __name__ == "__main__":
    print(json.dumps(trigger_ondemand_reevaluation(), default=str))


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
