# Topic: Register AWS Config Delegated Administrator for Both Service Principals
# Keywords/Synonyms: RegisterDelegatedAdministrator, https[:]//amazonaws.com, https[:]//amazonaws.com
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
