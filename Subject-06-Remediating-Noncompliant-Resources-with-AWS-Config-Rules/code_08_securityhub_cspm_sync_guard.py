# Topic: Audit Service-Linked Config Rules & Security Hub CSPM Evaluation Sync
# Keywords/Synonyms: Service-Linked Config Rules, INSUFFICIENT_SLCR_PERMISSIONS, Security Hub CSPM Sync
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [5, 6, 11, 12, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ServiceLinkedRulesAndSecurityHubAudit",
            "Effect": "Allow",
            "Action": [
                "config:DescribeConfigRules",
                "securityhub:DescribeHub"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {actual_id}")
    return actual_id

def audit_slcr_and_securityhub_sync(cfg_client=None, sh_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    slcr_rules = []
    paginator = cfg.get_paginator("describe_config_rules")
    for page in paginator.paginate():
        for rule in page.get("ConfigRules", []):
            if rule.get("CreatedBy") or rule.get("ConfigRuleName", "").startswith("securityhub-"):
                slcr_rules.append(rule["ConfigRuleName"])
    try:
        hub = sh.describe_hub()
        hub_arn = hub.get("HubArn", "ENABLED")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidAccessException":
            hub_arn = "NOT_ENABLED"
        else:
            raise
    return {"SecurityHubStatus": hub_arn, "ServiceLinkedRuleCount": len(slcr_rules), "SampleRules": slcr_rules[:5]}

def cleanup_resources(audit_snapshot=None):
    verify_account_lock()
    if isinstance(audit_snapshot, dict):
        audit_snapshot.clear()
    return {"Status": "ReadOnlySLCRAuditCleared"}

if __name__ == "__main__":
    print(json.dumps(audit_slcr_and_securityhub_sync(), default=str))
