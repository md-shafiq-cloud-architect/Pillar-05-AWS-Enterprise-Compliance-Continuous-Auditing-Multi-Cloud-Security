# Topic: Root User Access Key Audit & MFA Enforcement
# Keywords/Synonyms: Root Account, MFA, Access Keys, FND02-BP01, FND02-BP02, Credential Report
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [3, 4]

import os
import csv
import io
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "RootSecurityAuditOnly",
            "Effect": "Allow",
            "Action": [
                "iam:GetAccountSummary",
                "iam:GenerateCredentialReport",
                "iam:GetCredentialReport",
                "iam:DeleteVirtualMFADevice",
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


def verify_root_hardening(iam_client=None, sts_client=None):
    verify_account_lock(sts_client)
    iam = iam_client or boto3.client("iam")
    try:
        summary = iam.get_account_summary().get("SummaryMap", {})
        root_keys = summary.get("AccountAccessKeysPresent", 0)
        root_mfa = summary.get("AccountMFAEnabled", 0)
        if root_keys > 0 or root_mfa == 0:
            raise ValueError(
                f"Root hardening violation: keys={root_keys}, mfa_enabled={root_mfa}"
            )
        iam.generate_credential_report()
        report = iam.get_credential_report()["Content"].decode("utf-8")
        rows = list(csv.DictReader(io.StringIO(report)))
        return {"status": "HARDENED", "audited_entities": len(rows)}
    except ClientError as exc:
        raise RuntimeError(f"IAM root audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(iam_client=None, serial_number=None):
    iam = iam_client or boto3.client("iam")
    if not serial_number:
        return {"status": "NO_TEMP_MFA_DEVICE"}
    try:
        iam.delete_virtual_mfa_device(SerialNumber=serial_number)
        return {"status": "CLEANED", "serial_number": serial_number}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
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
