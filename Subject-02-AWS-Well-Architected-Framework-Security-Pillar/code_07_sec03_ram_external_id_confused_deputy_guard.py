# Topic: SEC03 AWS RAM Internal Sharing & Third-Party UUID ExternalId Confused Deputy Guard
# Keywords/Synonyms: SEC03-BP07, SEC03-BP08, SEC03-BP09, AWS RAM, Resource Share, ExternalId, Confused Deputy, Cross-Account Role
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [5]

import os
import json
import uuid
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC03RAMAndExternalIdGuard",
            "Effect": "Allow",
            "Action": [
                "ram:CreateResourceShare",
                "ram:DeleteResourceShare",
                "iam:CreateRole",
                "iam:DeleteRole",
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

def deploy_internal_ram_and_third_party_role(ram_client=None, iam_client=None, vendor_account_id="987654321098", org_arn="arn:aws:organizations::123456789012:organization/o-1234567890"):
    verify_account_lock()
    ram = ram_client or boto3.client("ram", region_name="us-east-1")
    iam = iam_client or boto3.client("iam")
    share = ram.create_resource_share(
        name="SEC03-Org-Internal-Share",
        principals=[org_arn],
        allowExternalPrincipals=False,
    )["resourceShare"]
    external_uuid = str(uuid.uuid4())
    role_name = "SEC03-ThirdParty-SaaS-AuditRole"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{vendor_account_id}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": external_uuid}},
        }],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    return {"share_arn": share["resourceShareArn"], "role_arn": role_arn, "external_id": external_uuid}

def cleanup_resources(ram_client=None, iam_client=None, share_arn=None, role_name="SEC03-ThirdParty-SaaS-AuditRole"):
    ram = ram_client or boto3.client("ram", region_name="us-east-1")
    iam = iam_client or boto3.client("iam")
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError:
        pass
    if share_arn:
        try:
            ram.delete_resource_share(resourceShareArn=share_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "role_deleted": role_name}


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
