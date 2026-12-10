# Topic: Enable External Network Scanning V2 & Enforce Exclusion Tag Governance
# Keywords/Synonyms: Network Scanning, EnableSecurityHubFeatureV2, SecurityHubNetworkScanExclusion, Port Probe
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [18]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
EXCLUSION_TAG_KEY = "SecurityHubNetworkScanExclusion"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NetworkScanningV2FeatureControl",
            "Effect": "Allow",
            "Action": [
                "securityhub:EnableSecurityHubFeatureV2",
                "securityhub:DisableSecurityHubFeatureV2",
                "securityhub:GetSecurityHubFeatureV2",
                "tag:GetResources"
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

def enforce_network_scanning(sh_client=None, tag_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    tag_api = tag_client or boto3.client("resourcegroupstaggingapi", region_name=REGION)
    sh.enable_security_hub_feature_v2(Feature="NETWORK_SCANNING")
    excluded_arns = []
    paginator = tag_api.get_paginator("get_resources")
    for page in paginator.paginate(TagFilters=[{"Key": EXCLUSION_TAG_KEY}]):
        excluded_arns.extend([r["ResourceARN"] for r in page.get("ResourceTagMappingList", [])])
    return {"Feature": "NETWORK_SCANNING", "Status": "ENABLED", "ExcludedResources": excluded_arns}

def cleanup_resources(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    try:
        sh.disable_security_hub_feature_v2(Feature="NETWORK_SCANNING")
        return {"Feature": "NETWORK_SCANNING", "Status": "DISABLED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"Status": "AlreadyDisabled"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_network_scanning(), default=str))
