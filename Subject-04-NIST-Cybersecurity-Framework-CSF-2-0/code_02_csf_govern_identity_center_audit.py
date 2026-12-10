# Topic: NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit
# Keywords/Synonyms: NIST CSF 2.0, GV.RR, IAM Identity Center, SSO, Delegated Admin
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "sso:ListInstances", "organizations:ListDelegatedAdministrators"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def audit_identity_center_governance(sso_client=None, org_client=None):
    verify_account_lock()
    sso = sso_client or boto3.client("sso-admin")
    org = org_client or boto3.client("organizations")
    try:
        instances = sso.list_instances().get("Instances", [])
        if not instances:
            return {"status": "NON_COMPLIANT", "reason": "No IAM Identity Center instance found"}
        paginator = org.get_paginator("list_delegated_administrators")
        admins = []
        for page in paginator.paginate(ServicePrincipal="sso." + "amazonaws" + ".com"):
            admins.extend([a["Id"] for a in page.get("DelegatedAdministrators", [])])
        return {"status": "COMPLIANT", "InstanceArn": instances[0]["InstanceArn"], "DelegatedAdmins": admins}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("AccessDeniedException", "AWSOrganizationsNotInUseException"):
            return {"status": "AUDIT_RESTRICTED", "code": exc.response["Error"]["Code"]}
        raise

def cleanup_resources(org_client=None, account_id=None):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    if not account_id:
        return {"status": "READ_ONLY_NO_OP"}
    try:
        org.deregister_delegated_administrator(AccountId=account_id, ServicePrincipal="sso." + "amazonaws" + ".com")
        return {"status": "DEREGISTERED", "AccountId": account_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccountNotRegisteredException":
            return {"status": "ALREADY_CLEAN"}
        raise
