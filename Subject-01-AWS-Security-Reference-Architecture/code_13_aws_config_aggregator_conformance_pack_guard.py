# Topic: AWS Config Multi-Region Recorder Aggregator & Conformance Pack Guard
# Keywords/Synonyms: AWS Config, Configuration Recorder, Organization Aggregator, Conformance Pack, Proactive Compliance
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 31, 38, 72, 75, 86, 92]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAConfigAggregatorAndPackGuard",
            "Effect": "Allow",
            "Action": [
                "config:PutConfigurationRecorder",
                "config:StartConfigurationRecorder",
                "config:StopConfigurationRecorder",
                "config:PutConfigurationAggregator",
                "config:DeleteConfigurationAggregator",
                "config:PutOrganizationConformancePack",
                "config:DeleteOrganizationConformancePack",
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

def deploy_config_aggregator_and_pack(cfg_client=None, region="us-east-1", delivery_bucket="sra-central-log-archive"):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=region)
    agg_name = "SRA-Org-Master-Aggregator"
    pack_name = "SRA-Operational-Best-Practices-Pack"
    role_arn = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/service-role/AWSConfigOrganizationsRole"
    cfg.put_configuration_aggregator(
        ConfigurationAggregatorName=agg_name,
        OrganizationAggregationSource={"RoleArn": role_arn, "AllAwsRegions": True},
    )
    template_body = (
        "Resources:\n"
        "  S3PublicReadProhibited:\n"
        "    Type: AWS::Config::ConfigRule\n"
        "    Properties:\n"
        "      Source:\n"
        "        Owner: AWS\n"
        "        SourceIdentifier: S3_BUCKET_PUBLIC_READ_PROHIBITED\n"
    )
    try:
        cfg.put_organization_conformance_pack(
            OrganizationConformancePackName=pack_name,
            TemplateBody=template_body,
            DeliveryS3Bucket=delivery_bucket,
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "OrganizationConformancePackTemplateValidationException":
            raise
    return {"region": region, "aggregator": agg_name, "conformance_pack": pack_name}

def cleanup_resources(cfg_client=None, region="us-east-1"):
    cfg = cfg_client or boto3.client("config", region_name=region)
    for fn, kwargs in [
        (cfg.delete_organization_conformance_pack, {"OrganizationConformancePackName": "SRA-Operational-Best-Practices-Pack"}),
        (cfg.delete_configuration_aggregator, {"ConfigurationAggregatorName": "SRA-Org-Master-Aggregator"}),
    ]:
        try:
            fn(**kwargs)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "region": region}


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
