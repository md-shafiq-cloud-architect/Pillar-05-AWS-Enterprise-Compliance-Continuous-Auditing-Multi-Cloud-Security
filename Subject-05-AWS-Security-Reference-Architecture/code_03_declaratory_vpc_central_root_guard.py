# Topic: Declaratory VPC Encryption Policy & Centralized Root Access Guard
# Keywords/Synonyms: Declaratory Policy, VPC Encryption Controls, Centralized Root Access, Root Credentials Management, sts AssumeRoot
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Reference-Architecture
# Linked Notes: Subject-05 -> Notes [11, 18, 21, 27, 87, 91]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRADeclaratoryAndCentralRootGuard",
            "Effect": "Allow",
            "Action": [
                "organizations:EnableAWSServiceAccess",
                "organizations:CreatePolicy",
                "organizations:AttachPolicy",
                "organizations:DetachPolicy",
                "organizations:DeletePolicy",
                "iam:EnableOrganizationsRootCredentialsManagement",
                "iam:EnableOrganizationsRootSessions",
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

def enforce_declaratory_and_central_root(org_client=None, iam_client=None, root_target_id="r-1234"):
    verify_account_lock()
    org = org_client or boto3.client("organizations")
    iam = iam_client or boto3.client("iam")
    org.enable_aws_service_access(ServicePrincipal="vpc." + "amazonaws" + ".com")
    org.enable_aws_service_access(ServicePrincipal="iam." + "amazonaws" + ".com")
    iam.enable_organizations_root_credentials_management()
    iam.enable_organizations_root_sessions()
    decl_doc = {
        "ec2_attributes": {
            "vpc_encryption_control": {
                "mode": {"@@assign": "enforce"}
            }
        }
    }
    policy_id = None
    try:
        res = org.create_policy(
            Content=json.dumps(decl_doc),
            Description="SRA Enforce VPC Encryption Controls",
            Name="SRA-VPC-Encryption-Declaratory",
            Type="DECLARATORY_POLICY_EC2",
        )["Policy"]["PolicySummary"]
        policy_id = res["Id"]
        org.attach_policy(PolicyId=policy_id, TargetId=root_target_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "DuplicatePolicyException":
            raise
    return {"policy_id": policy_id, "target_id": root_target_id, "central_root_enabled": True}

def cleanup_resources(org_client=None, iam_client=None, policy_id=None, target_id=None):
    org = org_client or boto3.client("organizations")
    iam = iam_client or boto3.client("iam")
    if policy_id and target_id:
        try:
            org.detach_policy(PolicyId=policy_id, TargetId=target_id)
            org.delete_policy(PolicyId=policy_id)
        except ClientError:
            pass
    for fn in [iam.disable_organizations_root_sessions, iam.disable_organizations_root_credentials_management]:
        try:
            fn()
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "policy_removed": bool(policy_id)}
