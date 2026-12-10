# Topic: Cost-Safe AWS Config Rule Deletion via ResourceCompliance Exclusion
# Keywords/Synonyms: Cost Optimization, AWS::Config::ResourceCompliance, PutConfigurationRecorder, DeleteConfigRule
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [1, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
RECORDER_NAME = os.getenv("CONFIG_RECORDER_NAME", "default")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CostSafeConfigRuleCleanup",
            "Effect": "Allow",
            "Action": [
                "config:DescribeConfigurationRecorders",
                "config:PutConfigurationRecorder",
                "config:DeleteConfigRule",
                "iam:PassRole"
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

def cost_safe_delete_rule(cfg_client=None, target_rule_name="Deprecated-Rule"):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    recorders = cfg.describe_configuration_recorders(ConfigurationRecorderNames=[RECORDER_NAME]).get("ConfigurationRecorders", [])
    if recorders:
        rec = recorders[0]
        rec["recordingGroup"] = {
            "allSupported": False,
            "includeGlobalResourceTypes": False,
            "exclusionByResourceTypes": {"resourceTypes": ["AWS::Config::ResourceCompliance"]},
            "recordingStrategy": {"useOnly": "EXCLUSION_BY_RESOURCE_TYPES"}
        }
        cfg.put_configuration_recorder(ConfigurationRecorder=rec)
    try:
        cfg.delete_config_rule(ConfigRuleName=target_rule_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchConfigRuleException":
            raise
    return {"DeletedRule": target_rule_name, "ExcludedComplianceRecording": True}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    recorders = cfg.describe_configuration_recorders(ConfigurationRecorderNames=[RECORDER_NAME]).get("ConfigurationRecorders", [])
    if recorders:
        rec = recorders[0]
        rec["recordingGroup"] = {
            "allSupported": True,
            "includeGlobalResourceTypes": True,
            "recordingStrategy": {"useOnly": "ALL_SUPPORTED_RESOURCE_TYPES"}
        }
        cfg.put_configuration_recorder(ConfigurationRecorder=rec)
    return {"RestoredAllSupportedRecording": True}

if __name__ == "__main__":
    print(json.dumps(cost_safe_delete_rule(), default=str))
