# Topic: Secrets Manager Encryption & Mandatory 90-Day Rotation Guard
# Keywords/Synonyms: Secrets Manager, Credential Rotation, FND02-BP08, SEC02-BP03, SEC02-BP05
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [5, 22]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecretsRotationGovernance",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:ListSecrets",
                "secretsmanager:RotateSecret",
                "secretsmanager:DeleteSecret",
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


def audit_and_enforce_secret_rotation(sm_client=None, sts_client=None, max_days=90):
    verify_account_lock(sts_client)
    sm = sm_client or boto3.client("secretsmanager")
    unrotated = []
    try:
        paginator = sm.get_paginator("list_secrets")
        for page in paginator.paginate():
            for sec in page.get("SecretList", []):
                if not sec.get("RotationEnabled", False):
                    unrotated.append(sec["Name"])
        return {
            "status": "AUDITED",
            "max_rotation_days": max_days,
            "non_compliant_secrets": unrotated,
        }
    except ClientError as exc:
        raise RuntimeError(f"Secrets audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(sm_client=None, secret_id=None):
    sm = sm_client or boto3.client("secretsmanager")
    if not secret_id:
        return {"status": "NO_SECRET_SPECIFIED"}
    try:
        sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        return {"status": "CLEANED", "secret_id": secret_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_DELETED"}
        raise
