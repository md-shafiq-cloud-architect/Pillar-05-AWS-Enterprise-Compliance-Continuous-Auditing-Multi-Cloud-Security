# Topic: Proactive Compliance & AWS Config Managed Rule Guard
# Keywords/Synonyms: AWS Config, Shift Left, Proactive Controls, FND05-BP01, SEC01-BP05
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [8, 9, 20, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigProactiveComplianceGuard",
            "Effect": "Allow",
            "Action": [
                "config:PutConfigRule",
                "config:DescribeConfigRules",
                "config:DeleteConfigRule",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def deploy_s3_public_read_guard(config_client=None, sts_client=None, rule_name="waf-s3-public-read-prohibited"):
    verify_account_lock(sts_client)
    cfg = config_client or boto3.client("config")
    rule_payload = {
        "ConfigRuleName": rule_name,
        "Description": "Block public S3 read access per Well-Architected SEC08/FND05",
        "Scope": {"ComplianceResourceTypes": ["AWS::S3::Bucket"]},
        "Source": {
            "Owner": "AWS",
            "SourceIdentifier": "S3_BUCKET_PUBLIC_READ_PROHIBITED",
        },
    }
    try:
        cfg.put_config_rule(ConfigRule=rule_payload)
        return {"status": "ENFORCED", "rule_name": rule_name}
    except ClientError as exc:
        raise RuntimeError(f"Config rule deployment failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(config_client=None, rule_name=None):
    cfg = config_client or boto3.client("config")
    if not rule_name:
        return {"status": "NO_RULE_SPECIFIED"}
    try:
        cfg.delete_config_rule(ConfigRuleName=rule_name)
        return {"status": "CLEANED", "rule_name": rule_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConfigRuleException":
            return {"status": "ALREADY_DELETED"}
        raise
