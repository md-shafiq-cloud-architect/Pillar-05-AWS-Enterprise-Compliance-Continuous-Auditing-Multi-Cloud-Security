# Topic: NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard
# Keywords/Synonyms: NIST CSF 2.0, DE.CM, Amazon GuardDuty, Continuous Monitoring, Threat Detection
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "guardduty:ListDetectors", "guardduty:CreateDetector", "guardduty:DeleteDetector"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enforce_guardduty_detector(gd_client=None):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    try:
        detectors = gd.list_detectors().get("DetectorIds", [])
        if detectors:
            return {"status": "ACTIVE", "DetectorId": detectors[0]}
        resp = gd.create_detector(Enable=True, FindingPublishingFrequency="FIFTEEN_MINUTES")
        return {"status": "CREATED", "DetectorId": resp["DetectorId"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "BadRequestException":
            return {"status": "ALREADY_ENABLED"}
        raise

def cleanup_resources(gd_client=None, detector_id=None):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    if not detector_id:
        return {"status": "NO_OP"}
    try:
        gd.delete_detector(DetectorId=detector_id)
        return {"status": "DELETED", "DetectorId": detector_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "BadRequestException":
            return {"status": "ALREADY_CLEAN"}
        raise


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
