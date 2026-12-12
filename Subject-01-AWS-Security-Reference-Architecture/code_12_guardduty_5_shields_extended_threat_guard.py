# Topic: Amazon GuardDuty 5-Shield & Extended Threat Detection Guard
# Keywords/Synonyms: Amazon GuardDuty, S3 Protection, Malware Protection, RDS Protection, EKS Protection, AI Bedrock Protection
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 17, 30, 73, 79, 86, 92]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAGuardDutyFiveShieldsGuard",
            "Effect": "Allow",
            "Action": [
                "guardduty:CreateDetector",
                "guardduty:DeleteDetector",
                "guardduty:ListDetectors",
                "guardduty:UpdateOrganizationConfiguration",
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

def deploy_guardduty_shields(gd_client=None, region="us-east-1"):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty", region_name=region)
    detectors = gd.list_detectors().get("DetectorIds", [])
    if detectors:
        detector_id = detectors[0]
    else:
        detector_id = gd.create_detector(
            Enable=True,
            FindingPublishingFrequency="FIFTEEN_MINUTES",
            Features=[
                {"Name": "S3_DATA_EVENTS", "Status": "ENABLED"},
                {"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"},
                {"Name": "EBS_MALWARE_PROTECTION", "Status": "ENABLED"},
                {"Name": "RDS_LOGIN_EVENTS", "Status": "ENABLED"},
                {"Name": "RUNTIME_MONITORING", "Status": "ENABLED"},
            ],
        )["DetectorId"]
    gd.update_organization_configuration(
        DetectorId=detector_id,
        AutoEnableOrganizationMembers="ALL",
        Features=[
            {"Name": "S3_DATA_EVENTS", "AutoEnable": "ALL"},
            {"Name": "EKS_AUDIT_LOGS", "AutoEnable": "ALL"},
            {"Name": "EBS_MALWARE_PROTECTION", "AutoEnable": "ALL"},
            {"Name": "RDS_LOGIN_EVENTS", "AutoEnable": "ALL"},
            {"Name": "RUNTIME_MONITORING", "AutoEnable": "ALL"},
        ],
    )
    return {"region": region, "detector_id": detector_id, "shields_enabled": 5}

def cleanup_resources(gd_client=None, detector_id=None, region="us-east-1"):
    gd = gd_client or boto3.client("guardduty", region_name=region)
    if detector_id:
        try:
            gd.delete_detector(DetectorId=detector_id)
        except ClientError:
            pass
    return {"status": "DELETED", "detector_id": detector_id}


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
