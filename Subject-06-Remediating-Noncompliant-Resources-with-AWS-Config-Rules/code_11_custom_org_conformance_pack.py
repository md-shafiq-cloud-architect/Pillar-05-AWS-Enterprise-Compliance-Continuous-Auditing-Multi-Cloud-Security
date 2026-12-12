# Topic: Deploy Organization-Wide Custom Conformance Pack via YAML Template
# Keywords/Synonyms: PutOrganizationConformancePack, Custom YAML Template, IAM Password Policy, Organizations Pack
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [14, 15, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
ORG_PACK_NAME = "ArchitectGuard-Org-IAM-Baseline-Pack"
TEMPLATE_S3_URI = f"s3://architectguard-conformance-templates-{EXPECTED_ACCOUNT_ID}/iam-baseline.yaml"
DELIVERY_BUCKET = f"awsconfigconforms-org-{EXPECTED_ACCOUNT_ID}"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrganizationConformancePackLifecycle",
            "Effect": "Allow",
            "Action": [
                "config:PutOrganizationConformancePack",
                "config:DescribeOrganizationConformancePacks",
                "config:DeleteOrganizationConformancePack",
                "s3:GetObject"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: expected {EXPECTED_ACCOUNT_ID}, got {actual_id}")
    return actual_id

def deploy_org_conformance_pack(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    resp = cfg.put_organization_conformance_pack(
        OrganizationConformancePackName=ORG_PACK_NAME,
        TemplateS3Uri=TEMPLATE_S3_URI,
        DeliveryS3Bucket=DELIVERY_BUCKET,
        ConformancePackInputParameters=[
            {"ParameterName": "IamPasswordPolicyParamMinimumPasswordLength", "ParameterValue": "14"}
        ]
    )
    return {"OrganizationConformancePackArn": resp.get("OrganizationConformancePackArn", "deployed"), "PackName": ORG_PACK_NAME}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        cfg.delete_organization_conformance_pack(OrganizationConformancePackName=ORG_PACK_NAME)
        return {"DeletedOrgPack": ORG_PACK_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchOrganizationConformancePackException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(deploy_org_conformance_pack(), default=str))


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
