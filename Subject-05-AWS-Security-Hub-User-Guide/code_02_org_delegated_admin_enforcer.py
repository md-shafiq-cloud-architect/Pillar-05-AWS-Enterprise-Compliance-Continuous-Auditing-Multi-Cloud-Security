# Topic: Enforce Security Hub Organization Delegated Administrator & Trusted Access
# Keywords/Synonyms: Delegated Administrator, AWS Organizations, Trusted Access, EnableOrganizationAdminAccount
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [2, 3, 25, 27]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DELEGATED_ADMIN_ID = os.getenv("DELEGATED_ADMIN_ID", "210987654321")
REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubOrgAdminGovernance",
            "Effect": "Allow",
            "Action": [
                "organizations:EnableAWSServiceAccess",
                "organizations:RegisterDelegatedAdministrator",
                "organizations:DeregisterDelegatedAdministrator",
                "securityhub:EnableOrganizationAdminAccount",
                "securityhub:DisableOrganizationAdminAccount",
                "securityhub:ListOrganizationAdminAccounts"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Management account mismatch: {actual_id}")
    return actual_id

def enforce_delegated_admin(org_client=None, sh_client=None, admin_id=DELEGATED_ADMIN_ID):
    verify_account_lock()
    org = org_client or boto3.client("organizations", region_name=REGION)
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    org.enable_aws_service_access(ServicePrincipal="securityhub." + "amazonaws" + ".com")
    admins = []
    paginator = sh.get_paginator("list_organization_admin_accounts")
    for page in paginator.paginate():
        admins.extend(page.get("AdminAccounts", []))
    if not any(a.get("AccountId") == admin_id for a in admins):
        sh.enable_organization_admin_account(AdminAccountId=admin_id)
    return {"DelegatedAdminId": admin_id, "Status": "ENABLED"}

def cleanup_resources(sh_client=None, admin_id=DELEGATED_ADMIN_ID):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    try:
        sh.disable_organization_admin_account(AdminAccountId=admin_id)
        return {"RevokedAdminId": admin_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "InvalidInputException"):
            return {"RevokedAdminId": "None"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_delegated_admin(), default=str))
