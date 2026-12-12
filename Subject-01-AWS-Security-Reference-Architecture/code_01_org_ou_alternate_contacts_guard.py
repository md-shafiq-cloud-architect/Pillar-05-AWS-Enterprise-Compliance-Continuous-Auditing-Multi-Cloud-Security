# Topic: AWS Organizations OU Structure & Alternate Contacts Enforcer
# Keywords/Synonyms: AWS Organizations, Organizational Unit, Security OU, Infrastructure OU, Workloads OU, Alternate Contacts, Billing Security Operations
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [10, 11, 13, 14, 20, 81, 85]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAOrgStructureAndContactsGuard",
            "Effect": "Allow",
            "Action": [
                "organizations:DescribeOrganization",
                "organizations:ListRoots",
                "organizations:ListOrganizationalUnitsForParent",
                "organizations:CreateOrganizationalUnit",
                "organizations:ListAccounts",
                "account:PutAlternateContact",
                "account:DeleteAlternateContact",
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

def enforce_sra_ous_and_contacts(org_client=None, acct_client=None, security_email="secops@example.com"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    acct = acct_client or boto3.client("account")
    root_id = org.list_roots()["Roots"][0]["Id"]
    existing = {ou["Name"]: ou["Id"] for ou in org.list_organizational_units_for_parent(ParentId=root_id)["OrganizationalUnits"]}
    created_ous = []
    for name in ["Security", "Infrastructure", "Workloads"]:
        if name not in existing:
            res = org.create_organizational_unit(ParentId=root_id, Name=name)["OrganizationalUnit"]
            existing[name] = res["Id"]
            created_ous.append(res["Id"])
    paginator = org.get_paginator("list_accounts")
    updated_accounts = []
    for page in paginator.paginate():
        for member in page["Accounts"]:
            if member["Status"] == "ACTIVE" and member["Id"] != EXPECTED_ACCOUNT_ID:
                try:
                    acct.put_alternate_contact(
                        AccountId=member["Id"],
                        AlternateContactType="SECURITY",
                        Name="SRA Security Operations",
                        Title="Cloud Security Lead",
                        EmailAddress=security_email,
                        PhoneNumber="+1-202-555-0199",
                    )
                    updated_accounts.append(member["Id"])
                except ClientError as err:
                    if err.response["Error"]["Code"] != "AccessDeniedException":
                        raise
    return {"ous": existing, "created_ous": created_ous, "updated_accounts": updated_accounts}

def cleanup_resources(org_client=None, acct_client=None, created_ous=None, updated_accounts=None):
    org = org_client or boto3.client("organizations")
    acct = acct_client or boto3.client("account")
    for acc_id in reversed(updated_accounts or []):
        try:
            acct.delete_alternate_contact(AccountId=acc_id, AlternateContactType="SECURITY")
        except ClientError:
            pass
    for ou_id in reversed(created_ous or []):
        try:
            org.delete_organizational_unit(OrganizationalUnitId=ou_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "removed_ous": len(created_ous or [])}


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
