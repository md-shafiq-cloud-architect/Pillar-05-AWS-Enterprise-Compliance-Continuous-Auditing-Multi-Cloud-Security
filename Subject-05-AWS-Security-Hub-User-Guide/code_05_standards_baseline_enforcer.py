# Topic: Enable FSBP & CIS v5.0.0 Standards with Consolidated Control Findings
# Keywords/Synonyms: BatchEnableStandards, FSBP v1.0.0, CIS AWS Foundations Benchmark v5.0.0, SECURITY_CONTROL
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [2, 31, 32, 33, 34]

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
            "Sid": "SecurityStandardsBaselineEnforcer",
            "Effect": "Allow",
            "Action": [
                "securityhub:BatchEnableStandards",
                "securityhub:BatchDisableStandards",
                "securityhub:GetEnabledStandards",
                "securityhub:UpdateSecurityHubConfiguration"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Account verification failed: {actual_id}")
    return actual_id

def enforce_standards_and_consolidation(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    sh.update_security_hub_configuration(
        AutoEnableControls=True,
        ControlFindingGenerator="SECURITY_CONTROL"
    )
    standards = [
        f"arn:aws:securityhub:{REGION}::standards/aws-foundational-security-best-practices/v/1.0.0",
        f"arn:aws:securityhub:{REGION}::standards/cis-aws-foundations-benchmark/v/5.0.0"
    ]
    requests = [{"StandardsArn": arn} for arn in standards]
    resp = sh.batch_enable_standards(StandardsSubscriptionRequests=requests)
    subs = [s["StandardsSubscriptionArn"] for s in resp.get("StandardsSubscriptions", [])]
    return {"ConsolidatedMode": "SECURITY_CONTROL", "EnabledSubscriptions": subs}

def cleanup_resources(sh_client=None, subscription_arns=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not subscription_arns:
        paginator = sh.get_paginator("get_enabled_standards")
        subscription_arns = []
        for page in paginator.paginate():
            subscription_arns.extend([s["StandardsSubscriptionArn"] for s in page.get("StandardsSubscriptions", [])])
    if subscription_arns:
        sh.batch_disable_standards(StandardsSubscriptionArns=subscription_arns)
    return {"DisabledSubscriptions": subscription_arns}

if __name__ == "__main__":
    print(json.dumps(enforce_standards_and_consolidation(), default=str))
