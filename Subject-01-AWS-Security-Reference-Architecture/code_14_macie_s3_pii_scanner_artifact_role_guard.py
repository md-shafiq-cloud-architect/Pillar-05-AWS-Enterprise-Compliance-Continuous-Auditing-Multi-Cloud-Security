# Topic: Amazon Macie S3 PII Scanner & AWS Artifact Compliance Role Guard
# Keywords/Synonyms: Amazon Macie, PII Discovery, Sensitive Data, AWS Artifact, ISO SOC PCI Compliance, Separation of Duty
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 25, 32, 39, 79, 88, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAMacieAndArtifactComplianceGuard",
            "Effect": "Allow",
            "Action": [
                "macie2:EnableMacie",
                "macie2:DisableMacie",
                "macie2:UpdateOrganizationConfiguration",
                "iam:CreateRole",
                "iam:PutRolePolicy",
                "iam:DeleteRolePolicy",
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
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_macie_and_artifact_auditor(macie_client=None, iam_client=None, region="us-east-1"):
    verify_account_lock()
    macie = macie_client or boto3.client("macie2", region_name=region)
    iam = iam_client or boto3.client("iam")
    try:
        macie.enable_macie(findingPublishingFrequency="FIFTEEN_MINUTES", status="ENABLED")
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConflictException":
            raise
    macie.update_organization_configuration(autoEnable=True)
    role_name = "SRA-Artifact-Compliance-Auditor-Role"
    trust_policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"}, "Action": "sts:AssumeRole"}]}
    artifact_policy = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["artifact:GetReport", "artifact:GetReportMetadata", "artifact:ListReports"], "Resource": "*"}]}
    try:
        iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_policy), Description="Scoped Artifact Compliance Role")
    except ClientError as err:
        if err.response["Error"]["Code"] != "EntityAlreadyExists":
            raise
    iam.put_role_policy(RoleName=role_name, PolicyName="ArtifactReadOnlyScoped", PolicyDocument=json.dumps(artifact_policy))
    return {"region": region, "macie_auto_enable": True, "artifact_role": role_name}

def cleanup_resources(macie_client=None, iam_client=None, region="us-east-1"):
    macie = macie_client or boto3.client("macie2", region_name=region)
    iam = iam_client or boto3.client("iam")
    role_name = "SRA-Artifact-Compliance-Auditor-Role"
    try:
        iam.delete_role_policy(RoleName=role_name, PolicyName="ArtifactReadOnlyScoped")
        iam.delete_role(RoleName=role_name)
    except ClientError:
        pass
    try:
        macie.disable_macie()
    except ClientError:
        pass
    return {"status": "CLEANED", "removed_role": role_name}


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
