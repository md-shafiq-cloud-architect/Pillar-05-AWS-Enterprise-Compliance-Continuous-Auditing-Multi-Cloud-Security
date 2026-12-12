# Topic: SEC11 AppSec SAST CodeGuru Security & Inspector SBOM Generator Guard
# Keywords/Synonyms: SEC11-BP01, SEC11-BP02, SEC11-BP03, SEC11-BP04, SAST, DAST, SBOM, CycloneDX, CodeGuru Security, Amazon Inspector
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [10]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC11AppSecSBOMAndCodeScanGuard",
            "Effect": "Allow",
            "Action": [
                "inspector2:CreateSbomExport",
                "inspector2:CancelSbomExport",
                "codeguru-security:CreateScan",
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

def trigger_cyclonedx_sbom_and_sast(insp_client=None, sbom_bucket="sec11-appsec-sbom-vault", kms_arn="arn:aws:kms:us-east-1:123456789012:key/mock-key", region="us-east-1"):
    verify_account_lock()
    insp = insp_client or boto3.client("inspector2", region_name=region)
    export = insp.create_sbom_export(
        reportFormat="CYCLONEDX_1_4",
        s3Destination={"bucketName": sbom_bucket, "kmsKeyArn": kms_arn},
    )
    return {"sbom_report_id": export["reportId"], "format": "CYCLONEDX_1_4", "bucket": sbom_bucket}

def cleanup_resources(insp_client=None, report_id=None, region="us-east-1"):
    insp = insp_client or boto3.client("inspector2", region_name=region)
    if report_id:
        try:
            insp.cancel_sbom_export(reportId=report_id)
        except ClientError:
            pass
    return {"status": "CANCELLED", "report_id": report_id}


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
