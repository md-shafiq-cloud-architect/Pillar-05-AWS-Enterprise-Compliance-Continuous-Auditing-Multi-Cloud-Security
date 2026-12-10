# Topic: SEC01 Account Separation & Root User MFA Hardware Lock Guard
# Keywords/Synonyms: SEC01-BP01, SEC01-BP02, AWS Organizations, Account Separation, Root User MFA, Access Key Removal, Two-Person Rule
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [1]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC01AccountAndRootHygieneGuard",
            "Effect": "Allow",
            "Action": [
                "iam:GetAccountSummary",
                "iam:ListVirtualMFADevices",
                "organizations:DescribeOrganization",
                "organizations:CreateOrganizationalUnit",
                "organizations:DeleteOrganizationalUnit",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def enforce_sec01_root_and_env_isolation(iam_client=None, org_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    org = org_client or boto3.client("organizations")
    summary = iam.get_account_summary().get("SummaryMap", {})
    if summary.get("AccountAccessKeysPresent", 0) > 0:
        raise PermissionError("SEC01-BP02 Violation: Active Root Access Keys detected!")
    if summary.get("AccountMFAEnabled", 0) != 1:
        raise RuntimeError("SEC01-BP02 Violation: Root MFA is NOT enabled!")
    root_id = org.list_roots()["Roots"][0]["Id"]
    created_envs = []
    for env_name in ["Prod-Workloads", "Staging-Workloads", "Dev-Sandbox"]:
        try:
            ou = org.create_organizational_unit(ParentId=root_id, Name=env_name)["OrganizationalUnit"]
            created_envs.append(ou["Id"])
        except ClientError as err:
            if err.response["Error"]["Code"] != "DuplicateOrganizationalUnitException":
                raise
    return {"root_mfa_enabled": True, "root_keys": 0, "created_env_ous": created_envs}

def cleanup_resources(org_client=None, created_env_ous=None):
    org = org_client or boto3.client("organizations")
    for ou_id in reversed(created_env_ous or []):
        try:
            org.delete_organizational_unit(OrganizationalUnitId=ou_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "removed_ous": len(created_env_ous or [])}
