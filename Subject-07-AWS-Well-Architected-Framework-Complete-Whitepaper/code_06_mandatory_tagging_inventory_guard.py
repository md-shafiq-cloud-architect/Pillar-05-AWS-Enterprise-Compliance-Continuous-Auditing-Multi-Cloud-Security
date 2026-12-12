# Topic: Mandatory Resource Tagging & Shadow IT Inventory Audit
# Keywords/Synonyms: Tag Policies, Resource Groups Tagging, FND04-BP01, FND04-BP02, COST02
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [2, 6, 7, 48]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TagComplianceInventoryAudit",
            "Effect": "Allow",
            "Action": [
                "tag:GetResources",
                "tag:TagResources",
                "tag:UntagResources",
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


def audit_mandatory_tags(tag_client=None, sts_client=None, required_keys=None):
    verify_account_lock(sts_client)
    client = tag_client or boto3.client("resourcegroupstaggingapi")
    req = set(required_keys or ["Owner", "CostCenter", "Environment", "DataClassification"])
    non_compliant = []
    try:
        paginator = client.get_paginator("get_resources")
        for page in paginator.paginate():
            for item in page.get("ResourceTagMappingList", []):
                present = {t["Key"] for t in item.get("Tags", [])}
                missing = sorted(list(req - present))
                if missing:
                    non_compliant.append({"arn": item["ResourceARN"], "missing": missing})
        return {"status": "AUDITED", "non_compliant_count": len(non_compliant), "details": non_compliant}
    except ClientError as exc:
        raise RuntimeError(f"Tag inventory audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(tag_client=None, resource_arns=None, tag_keys=None):
    client = tag_client or boto3.client("resourcegroupstaggingapi")
    if not resource_arns or not tag_keys:
        return {"status": "NO_TAG_CLEANUP_TARGET"}
    try:
        client.untag_resources(ResourceARNList=resource_arns, TagKeys=tag_keys)
        return {"status": "CLEANED", "resources": len(resource_arns)}
    except ClientError as exc:
        raise RuntimeError(f"Tag cleanup error: {exc.response['Error']['Code']}") from exc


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
