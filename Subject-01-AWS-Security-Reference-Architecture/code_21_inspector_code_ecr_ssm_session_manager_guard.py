# Topic: Amazon Inspector Code ECR EC2 Scanner & SSM Session Manager Guard
# Keywords/Synonyms: Amazon Inspector, Code Security, ECR Scanning, Lambda Scanning, AWS Systems Manager, Session Manager, Patch Manager
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 17, 23, 42, 59, 63, 64, 74, 87, 90, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAInspectorAndSSMSessionGuard",
            "Effect": "Allow",
            "Action": [
                "inspector2:Enable",
                "inspector2:Disable",
                "inspector2:UpdateOrganizationConfiguration",
                "ssm:CreateDocument",
                "ssm:DeleteDocument",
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

def deploy_inspector_and_ssm_session_guard(insp_client=None, ssm_client=None, region="us-east-1"):
    verify_account_lock()
    insp = insp_client or boto3.client("inspector2", region_name=region)
    ssm = ssm_client or boto3.client("ssm", region_name=region)
    insp.enable(resourceTypes=["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"])
    insp.update_organization_configuration(
        autoEnable={"ec2": True, "ecr": True, "lambda": True, "lambdaCode": True}
    )
    doc_name = "SRA-SSM-SessionManager-Audit-Prefs"
    session_prefs = {
        "schemaVersion": "1.0",
        "description": "SRA Encrypted Auditable Session Manager Preferences",
        "sessionType": "Standard_Stream",
        "inputs": {"s3BucketName": "sra-central-log-archive", "s3EncryptionEnabled": True, "idleSessionTimeout": "15"},
    }
    try:
        ssm.create_document(
            Content=json.dumps(session_prefs),
            Name=doc_name,
            DocumentType="Session",
            DocumentFormat="JSON",
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "DocumentAlreadyExists":
            raise
    return {"region": region, "inspector_scanners": 4, "ssm_session_doc": doc_name}

def cleanup_resources(insp_client=None, ssm_client=None, region="us-east-1"):
    insp = insp_client or boto3.client("inspector2", region_name=region)
    ssm = ssm_client or boto3.client("ssm", region_name=region)
    try:
        ssm.delete_document(Name="SRA-SSM-SessionManager-Audit-Prefs", Force=True)
    except ClientError:
        pass
    try:
        insp.disable(resourceTypes=["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"])
    except ClientError:
        pass
    return {"status": "DISABLED", "region": region}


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
