# Topic: Enable AWS Security Hub V2 & Verify Service-Linked Config/Analyzer
# Keywords/Synonyms: Security Hub V2, EnableSecurityHubV2, AWSServiceRoleForSecurityHubV2, Access Analyzer
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 2, 23, 24]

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
            "Sid": "SecurityHubV2EnableAndVerify",
            "Effect": "Allow",
            "Action": [
                "securityhub:EnableSecurityHubV2",
                "securityhub:DescribeHubV2",
                "securityhub:DisableSecurityHubV2",
                "iam:CreateServiceLinkedRole",
                "accessanalyzer:ListAnalyzers"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: expected {EXPECTED_ACCOUNT_ID}, got {actual_id}")
    return actual_id

def enforce_securityhub_unified(sh_client=None, aa_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    aa = aa_client or boto3.client("accessanalyzer", region_name=REGION)
    try:
        hub = sh.describe_hub_v2()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InvalidAccessException", "ResourceNotFoundException"):
            hub = sh.enable_security_hub_v2(Tags={"ManagedBy": "ArchitectGuard", "Pillar": "05"})
        else:
            raise
    analyzers = []
    paginator = aa.get_paginator("list_analyzers")
    for page in paginator.paginate():
        analyzers.extend([a["name"] for a in page.get("analyzers", [])])
    return {"HubArn": hub.get("HubV2Arn", "enabled"), "Analyzers": analyzers}

def cleanup_resources(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    try:
        sh.disable_security_hub_v2()
        return {"Status": "DisabledV2"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"Status": "AlreadyDisabled"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_securityhub_unified(), default=str))
