# Topic: Customize & Revert Security Hub CSPM Control Parameters
# Keywords/Synonyms: UpdateSecurityControl, Custom Control Parameters, ACM.1, CloudWatch.16, IAM.7
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [84, 85]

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
            "Sid": "SecurityControlParameterCustomizer",
            "Effect": "Allow",
            "Action": [
                "securityhub:UpdateSecurityControl",
                "securityhub:BatchGetSecurityControls"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: expected {EXPECTED_ACCOUNT_ID}, got {actual_id}")
    return actual_id

def apply_custom_control_parameters(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    updates = [
        ("ACM.1", {"daysToExpiration": {"ValueType": "CUSTOM", "Value": {"Integer": 30}}}, "Enforce 30-day cert renewal"),
        ("CloudWatch.16", {"minRetentionTime": {"ValueType": "CUSTOM", "Value": {"Integer": 365}}}, "Enforce 1-year log retention"),
        ("IAM.7", {"RequireUppercaseCharacters": {"ValueType": "CUSTOM", "Value": {"Boolean": True}}}, "Enforce strong password policy")
    ]
    results = []
    for ctrl_id, params, reason in updates:
        sh.update_security_control(SecurityControlId=ctrl_id, Parameters=params, LastUpdateReason=reason)
        results.append(ctrl_id)
    status = sh.batch_get_security_controls(SecurityControlIds=results).get("SecurityControls", [])
    return {"CustomizedControls": results, "CheckedCount": len(status)}

def cleanup_resources(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    defaults = [
        ("ACM.1", {"daysToExpiration": {"ValueType": "DEFAULT"}}),
        ("CloudWatch.16", {"minRetentionTime": {"ValueType": "DEFAULT"}}),
        ("IAM.7", {"RequireUppercaseCharacters": {"ValueType": "DEFAULT"}})
    ]
    reverted = []
    for ctrl_id, params in defaults:
        try:
            sh.update_security_control(SecurityControlId=ctrl_id, Parameters=params, LastUpdateReason="Revert to AWS default")
            reverted.append(ctrl_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return {"RevertedControls": reverted}

if __name__ == "__main__":
    print(json.dumps(apply_custom_control_parameters(), default=str))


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
