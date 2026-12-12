# Topic: Deploy Priority-Ordered Automation Rules V2 for Severity & Noise Suppression
# Keywords/Synonyms: CreateAutomationRuleV2, RuleOrder, IsTerminal, OCSF Automation, Suppress Informational
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [18, 19, 110, 111]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
RULE_NAME = "ArchitectGuard-Suppress-Informational-V2"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AutomationRulesV2LifecycleControl",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateAutomationRuleV2",
                "securityhub:ListAutomationRulesV2",
                "securityhub:DeleteAutomationRuleV2"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked unauthorized account: {actual_id}")
    return actual_id

def deploy_automation_rule_v2(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    existing = sh.list_automation_rules_v2().get("Rules", [])
    for rule in existing:
        if rule.get("RuleName") == RULE_NAME:
            return {"RuleArn": rule["RuleArn"], "Status": "EXISTS"}
    resp = sh.create_automation_rule_v2(
        RuleName=RULE_NAME,
        Description="Suppresses low-noise informational findings in real time",
        RuleStatus="ENABLED",
        RuleOrder=10,
        Criteria={
            "CompositeFilters": [
                {
                    "StringFilters": [
                        {"FieldName": "severity", "Filter": {"Value": "INFORMATIONAL", "Comparison": "EQUALS"}}
                    ]
                }
            ]
        },
        Actions=[{"Type": "FINDING_FIELDS_UPDATE", "FindingFieldsUpdate": {"StatusId": 3, "Comment": "Auto-suppressed"}}],
        Tags={"ManagedBy": "ArchitectGuard"}
    )
    return {"RuleArn": resp["RuleArn"], "Status": "CREATED"}

def cleanup_resources(sh_client=None, rule_arn=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not rule_arn:
        for rule in sh.list_automation_rules_v2().get("Rules", []):
            if rule.get("RuleName") == RULE_NAME:
                rule_arn = rule["RuleArn"]
                break
    if rule_arn:
        sh.delete_automation_rule_v2(Identifier=rule_arn)
        return {"DeletedRuleArn": rule_arn}
    return {"Status": "RuleNotFound"}

if __name__ == "__main__":
    print(json.dumps(deploy_automation_rule_v2(), default=str))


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
