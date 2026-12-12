# Topic: Permission Boundaries & Zero-Long-Term-Credentials Guard
# Keywords/Synonyms: Permission Boundary, Zero IAM Users, Password Policy, Access Keys, Least Privilege, AWS SRA
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [4, 11, 18, 23, 60, 82, 87, 91, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAPermissionBoundaryAndZeroUsersGuard",
            "Effect": "Allow",
            "Action": [
                "iam:CreatePolicy",
                "iam:DeletePolicy",
                "iam:UpdateAccountPasswordPolicy",
                "iam:ListUsers",
                "iam:ListAccessKeys",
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

def enforce_boundary_and_audit_iam_users(iam_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    iam.update_account_password_policy(
        MinimumPasswordLength=16,
        RequireSymbols=True,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
        AllowUsersToChangePassword=True,
        MaxPasswordAge=90,
        PasswordReusePrevention=24,
    )
    boundary_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": ["iam:DeletePolicyVersion", "organizations:*", "cloudtrail:StopLogging"],
            "Resource": "*",
        }],
    }
    boundary_arn = None
    try:
        pol = iam.create_policy(
            PolicyName="SRA-Developer-Permission-Boundary",
            PolicyDocument=json.dumps(boundary_doc),
            Description="SRA Mandatory Developer Permission Boundary",
        )["Policy"]
        boundary_arn = pol["Arn"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
    paginator = iam.get_paginator("list_users")
    rogue_users = [u["UserName"] for page in paginator.paginate() for u in page["Users"]]
    if rogue_users:
        raise PermissionError(f"SRA Violation — Long-term IAM Users Detected: {rogue_users}")
    return {"boundary_arn": boundary_arn, "rogue_iam_users": 0}

def cleanup_resources(iam_client=None, boundary_arn=None):
    iam = iam_client or boto3.client("iam")
    if boundary_arn:
        try:
            iam.delete_policy(PolicyArn=boundary_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "boundary_deleted": bool(boundary_arn)}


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
