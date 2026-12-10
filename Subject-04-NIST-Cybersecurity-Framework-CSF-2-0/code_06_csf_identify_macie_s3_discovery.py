# Topic: NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard
# Keywords/Synonyms: NIST CSF 2.0, ID.AM, Amazon Macie, S3 Data Discovery, PII Classification
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "macie2:GetMacieSession", "macie2:EnableMacie", "macie2:DisableMacie"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enable_csf_macie_discovery(macie_client=None):
    verify_account_lock()
    macie = macie_client or boto3.client("macie2")
    try:
        session = macie.get_macie_session()
        if session.get("status") == "ENABLED":
            return {"status": "ACTIVE", "findingPublishingFrequency": session.get("findingPublishingFrequency")}
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    macie.enable_macie(findingPublishingFrequency="FIFTEEN_MINUTES", status="ENABLED")
    return {"status": "ENABLED", "findingPublishingFrequency": "FIFTEEN_MINUTES"}

def cleanup_resources(macie_client=None):
    verify_account_lock()
    macie = macie_client or boto3.client("macie2")
    try:
        macie.disable_macie()
        return {"status": "DISABLED"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "AccessDeniedException"):
            return {"status": "ALREADY_CLEAN"}
        raise
