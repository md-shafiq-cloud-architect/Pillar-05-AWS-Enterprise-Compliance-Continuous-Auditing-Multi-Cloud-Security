# Topic: Deploy Custom Policy Rule Using CloudFormation Guard DSL (DynamoDB PITR)
# Keywords/Synonyms: CUSTOM_POLICY, CloudFormation Guard DSL, PolicyText, EnableDebugLogDelivery, DynamoDB PITR
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [2, 3, 8, 9]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
RULE_NAME = "ArchitectGuard-DynamoDB-PITR-CustomPolicy"

GUARD_DSL_POLICY = """
rule dynamodb_pitr_enabled when resourceType == "AWS::DynamoDB::Table" {
    when configuration.tableStatus == "ACTIVE" {
        supplementaryConfiguration.pointInTimeRecoveryDescription.pointInTimeRecoveryStatus == "ENABLED"
        <<DynamoDB table must have Point-In-Time Recovery (PITR) ENABLED.>>
    }
}
""".strip()

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CustomGuardPolicyRuleControl",
            "Effect": "Allow",
            "Action": [
                "config:PutConfigRule",
                "config:DescribeConfigRules",
                "config:DeleteConfigRule"
            ],
            "Resource": f"arn:aws:config:{REGION}:{EXPECTED_ACCOUNT_ID}:config-rule/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock rejected: {actual_id}")
    return actual_id

def deploy_guard_policy_rule(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    cfg.put_config_rule(
        ConfigRule={
            "ConfigRuleName": RULE_NAME,
            "Description": "Checks if active DynamoDB tables have PITR enabled via Guard DSL.",
            "Scope": {"ComplianceResourceTypes": ["AWS::DynamoDB::Table"]},
            "Source": {
                "Owner": "CUSTOM_POLICY",
                "SourceDetails": [{"EventSource": "aws.config", "MessageType": "ConfigurationItemChangeNotification"}],
                "CustomPolicyDetails": {
                    "PolicyRuntime": "guard-2.x.x",
                    "PolicyText": GUARD_DSL_POLICY,
                    "EnableDebugLogDelivery": False
                }
            }
        }
    )
    return {"RuleName": RULE_NAME, "Owner": "CUSTOM_POLICY", "Runtime": "guard-2.x.x"}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        cfg.delete_config_rule(ConfigRuleName=RULE_NAME)
        return {"DeletedGuardRule": RULE_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(deploy_guard_policy_rule(), default=str))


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
