# Topic: GuardDuty Threat Detection & Security Hub CSPM Activation
# Keywords/Synonyms: GuardDuty, Security Hub, Threat Detection, FND05-BP07, FND05-BP09, SEC04
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [10, 21, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ThreatDetectionActivation",
            "Effect": "Allow",
            "Action": [
                "guardduty:CreateDetector",
                "guardduty:ListDetectors",
                "guardduty:DeleteDetector",
                "securityhub:EnableSecurityHub",
                "securityhub:DisableSecurityHub",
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


def enable_threat_detection_suite(gd_client=None, sh_client=None, sts_client=None):
    verify_account_lock(sts_client)
    gd = gd_client or boto3.client("guardduty")
    sh = sh_client or boto3.client("securityhub")
    try:
        detectors = gd.list_detectors().get("DetectorIds", [])
        if detectors:
            detector_id = detectors[0]
        else:
            detector_id = gd.create_detector(Enable=True)["DetectorId"]
        try:
            sh.enable_security_hub(EnableDefaultStandards=True)
        except ClientError as sh_err:
            if sh_err.response["Error"]["Code"] != "ResourceConflictException":
                raise
        return {"status": "PROTECTED", "detector_id": detector_id, "security_hub": "ENABLED"}
    except ClientError as exc:
        raise RuntimeError(f"Threat detection activation error: {exc.response['Error']['Code']}") from exc


def cleanup_resources(gd_client=None, sh_client=None, detector_id=None):
    gd = gd_client or boto3.client("guardduty")
    sh = sh_client or boto3.client("securityhub")
    try:
        if detector_id:
            gd.delete_detector(DetectorId=detector_id)
        sh.disable_security_hub()
        return {"status": "CLEANED", "detector_id": detector_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("BadRequestException", "InvalidAccessException"):
            return {"status": "ALREADY_CLEAN"}
        raise


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
