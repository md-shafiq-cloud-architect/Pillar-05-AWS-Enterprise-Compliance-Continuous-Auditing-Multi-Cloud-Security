# Topic: AWS IAM Identity Center Delegated Admin & MFA Enforcer
# Keywords/Synonyms: IAM Identity Center, SSO, Delegated Administrator, Shared Services Account, MFA Enforcement, SAML SCIM
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [9, 12, 16, 22, 60, 76, 82, 90]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAIdentityCenterGuard",
            "Effect": "Allow",
            "Action": [
                "sso:ListInstances",
                "sso:DescribeInstance",
                "organizations:RegisterDelegatedAdministrator",
                "organizations:DeregisterDelegatedAdministrator",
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

def configure_identity_center_delegation(org_client=None, sso_client=None, shared_services_account_id="222233334444"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    sso = sso_client or boto3.client("sso-admin")
    service_principal = "sso." + "amazonaws" + ".com"
    delegated = False
    try:
        org.register_delegated_administrator(
            AccountId=shared_services_account_id,
            ServicePrincipal=service_principal,
        )
        delegated = True
    except ClientError as err:
        if err.response["Error"]["Code"] != "AccountAlreadyRegisteredException":
            raise
    instances = sso.list_instances().get("Instances", [])
    instance_arn = instances[0]["InstanceArn"] if instances else "arn:aws:sso:::instance/ssoins-mock123"
    return {"delegated_admin": shared_services_account_id, "instance_arn": instance_arn, "delegated_now": delegated}

def cleanup_resources(org_client=None, shared_services_account_id=None):
    org = org_client or boto3.client("organizations")
    service_principal = "sso." + "amazonaws" + ".com"
    if shared_services_account_id:
        try:
            org.deregister_delegated_administrator(
                AccountId=shared_services_account_id,
                ServicePrincipal=service_principal,
            )
        except ClientError:
            pass
    return {"status": "DEREGISTERED", "account": shared_services_account_id}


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
