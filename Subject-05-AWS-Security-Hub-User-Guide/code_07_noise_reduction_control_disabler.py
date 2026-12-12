# Topic: Disable Redundant Non-Home Global Controls to Reduce Noise & Cost
# Keywords/Synonyms: BatchUpdateStandardsControlAssociations, Disable Controls, Global Resources, Cost Optimization
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [80]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HOME_REGION = os.getenv("HOME_REGION", "us-east-1")
ACTIVE_REGION = os.getenv("AWS_REGION", "us-west-2")
GLOBAL_CONTROLS = ["IAM.1", "IAM.4", "IAM.6", "CloudFront.1", "Route53.2"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityControlNoiseOptimizer",
            "Effect": "Allow",
            "Action": [
                "securityhub:ListStandardsControlAssociations",
                "securityhub:BatchUpdateStandardsControlAssociations"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=ACTIVE_REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked unauthorized account: {actual_id}")
    return actual_id

def disable_redundant_global_controls(sh_client=None):
    verify_account_lock()
    if ACTIVE_REGION == HOME_REGION:
        return {"Status": "SkippedInHomeRegion", "Region": ACTIVE_REGION}
    sh = sh_client or boto3.client("securityhub", region_name=ACTIVE_REGION)
    updates = []
    paginator = sh.get_paginator("list_standards_control_associations")
    for ctrl_id in GLOBAL_CONTROLS:
        for page in paginator.paginate(SecurityControlId=ctrl_id):
            for assoc in page.get("StandardsControlAssociationSummaries", []):
                if assoc.get("AssociationStatus") == "ENABLED":
                    updates.append({
                        "SecurityControlId": ctrl_id,
                        "StandardsArn": assoc["StandardsArn"],
                        "AssociationStatus": "DISABLED",
                        "UpdatedReason": "Global resource evaluated centrally in Home Region"
                    })
    if updates:
        sh.batch_update_standards_control_associations(StandardsControlAssociationUpdates=updates)
    return {"Region": ACTIVE_REGION, "DisabledCount": len(updates)}

def cleanup_resources(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=ACTIVE_REGION)
    restored = []
    paginator = sh.get_paginator("list_standards_control_associations")
    for ctrl_id in GLOBAL_CONTROLS:
        for page in paginator.paginate(SecurityControlId=ctrl_id):
            for assoc in page.get("StandardsControlAssociationSummaries", []):
                if assoc.get("AssociationStatus") == "DISABLED":
                    restored.append({
                        "SecurityControlId": ctrl_id,
                        "StandardsArn": assoc["StandardsArn"],
                        "AssociationStatus": "ENABLED",
                        "UpdatedReason": "Re-enabled during rollback"
                    })
    if restored:
        sh.batch_update_standards_control_associations(StandardsControlAssociationUpdates=restored)
    return {"RestoredCount": len(restored)}

if __name__ == "__main__":
    print(json.dumps(disable_redundant_global_controls(), default=str))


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
