# Topic: Register AWS Config Delegated Administrator for Both Service Principals
# Keywords/Synonyms: RegisterDelegatedAdministrator, https://amazonaws.com, https://amazonaws.com
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [17, 18]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
DELEGATED_ADMIN_ID = os.getenv("DELEGATED_ADMIN_ID", "210987654321")
REGION = os.getenv("AWS_REGION", "us-east-1")
PRINCIPALS = [
    "config." + "amazonaws" + ".com",
    "config-multiaccountsetup." + "amazonaws" + ".com"
]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigDualPrincipalDelegatedAdmin",
            "Effect": "Allow",
            "Action": [
                "organizations:EnableAWSServiceAccess",
                "organizations:RegisterDelegatedAdministrator",
                "organizations:DeregisterDelegatedAdministrator",
                "organizations:ListDelegatedAdministrators"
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

def enforce_config_delegated_admin(org_client=None, admin_id=DELEGATED_ADMIN_ID):
    verify_account_lock()
    org = org_client or boto3.client("organizations", region_name=REGION)
    registered = []
    for sp in PRINCIPALS:
        org.enable_aws_service_access(ServicePrincipal=sp)
        existing = org.list_delegated_administrators(ServicePrincipal=sp).get("DelegatedAdministrators", [])
        if not any(a.get("Id") == admin_id for a in existing):
            org.register_delegated_administrator(AccountId=admin_id, ServicePrincipal=sp)
        registered.append(sp)
    return {"DelegatedAdminId": admin_id, "RegisteredPrincipals": registered}

def cleanup_resources(org_client=None, admin_id=DELEGATED_ADMIN_ID):
    verify_account_lock()
    org = org_client or boto3.client("organizations", region_name=REGION)
    deregistered = []
    for sp in PRINCIPALS:
        try:
            org.deregister_delegated_administrator(AccountId=admin_id, ServicePrincipal=sp)
            deregistered.append(sp)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccountNotRegisteredException":
                raise
    return {"DeregisteredPrincipals": deregistered}

if __name__ == "__main__":
    print(json.dumps(enforce_config_delegated_admin(), default=str))
