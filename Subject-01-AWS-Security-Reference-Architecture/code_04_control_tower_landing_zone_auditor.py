# Topic: AWS Control Tower Landing Zone & CfCT/AFT Baseline Auditor
# Keywords/Synonyms: AWS Control Tower, Landing Zone, Drift Detection, CfCT, Account Factory for Terraform, AFT, Guardrails
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [5, 11, 14, 20, 24, 31, 81, 94]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAControlTowerAuditGuard",
            "Effect": "Allow",
            "Action": [
                "controltower:ListLandingZones",
                "controltower:GetLandingZone",
                "controltower:ListEnabledControls",
                "cloudformation:DescribeStacks",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def audit_landing_zone_and_extensions(ct_client=None, cfn_client=None):
    verify_account_lock()
    ct = ct_client or boto3.client("controltower")
    cfn = cfn_client or boto3.client("cloudformation")
    zones = ct.list_landing_zones().get("landingZones", [])
    if not zones:
        raise ValueError("CRITICAL: No AWS Control Tower Landing Zone detected.")
    lz_arn = zones[0]["arn"]
    details = ct.get_landing_zone(landingZoneIdentifier=lz_arn)["landingZone"]
    drift = details.get("driftStatus", {}).get("status", "UNKNOWN")
    if drift != "IN_SYNC":
        raise RuntimeError(f"Landing Zone Drift Detected: {drift}")
    paginator = cfn.get_paginator("describe_stacks")
    extensions = []
    for page in paginator.paginate():
        for stack in page["Stacks"]:
            if any(k in stack["StackName"] for k in ["CustomControlTower", "aft-account-request"]):
                extensions.append(stack["StackName"])
    return {"landing_zone_arn": lz_arn, "drift_status": drift, "extensions": extensions}

def cleanup_resources(cfn_client=None, temp_stacks=None):
    cfn = cfn_client or boto3.client("cloudformation")
    removed = []
    for stack_name in reversed(temp_stacks or []):
        try:
            cfn.delete_stack(StackName=stack_name)
            removed.append(stack_name)
        except ClientError:
            pass
    return {"status": "AUDITED_AND_CLEANED", "removed_stacks": removed}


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
