# Topic: Central Observability Sink & Log Retention Governance
# Keywords/Synonyms: CloudWatch OAM, Observability, OpenTelemetry, FND03, OPS01, OPS02
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [6, 14, 15]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ObservabilityLogGovernance",
            "Effect": "Allow",
            "Action": [
                "logs:DescribeLogGroups",
                "logs:CreateLogGroup",
                "logs:PutRetentionPolicy",
                "logs:DeleteLogGroup",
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


def enforce_central_log_standards(logs_client=None, sts_client=None, log_group="/aws/waf/central-otel", retention_days=365):
    verify_account_lock(sts_client)
    logs = logs_client or boto3.client("logs")
    try:
        paginator = logs.get_paginator("describe_log_groups")
        exists = False
        for page in paginator.paginate(logGroupNamePrefix=log_group):
            if any(lg["logGroupName"] == log_group for lg in page.get("logGroups", [])):
                exists = True
                break
        if not exists:
            logs.create_log_group(logGroupName=log_group)
        logs.put_retention_policy(logGroupName=log_group, retentionInDays=retention_days)
        return {"status": "ENFORCED", "log_group": log_group, "retention_days": retention_days}
    except ClientError as exc:
        raise RuntimeError(f"Log governance failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(logs_client=None, log_group=None):
    logs = logs_client or boto3.client("logs")
    if not log_group:
        return {"status": "NO_LOG_GROUP"}
    try:
        logs.delete_log_group(logGroupName=log_group)
        return {"status": "CLEANED", "log_group": log_group}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_DELETED"}
        raise
