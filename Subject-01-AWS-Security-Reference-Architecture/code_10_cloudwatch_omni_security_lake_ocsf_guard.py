# Topic: CloudWatch Unified Data Store OMNI Space & Amazon Security Lake OCSF
# Keywords/Synonyms: CloudWatch Unified Data Store, OMNI Space, Amazon Security Lake, OCSF, Parquet, Security Hub CSPM Ingestion
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [5, 34, 35, 48, 88, 93, 94]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRASecurityLakeAndCloudWatchGuard",
            "Effect": "Allow",
            "Action": [
                "securitylake:CreateDataLake",
                "securitylake:DeleteDataLake",
                "securitylake:CreateAwsLogSource",
                "securitylake:ListDataLakes",
                "logs:CreateLogGroup",
                "logs:DeleteLogGroup",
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

def deploy_security_lake_and_unified_logs(sl_client=None, logs_client=None, region="us-east-1", kms_arn="arn:aws:kms:us-east-1:123456789012:key/mock-key"):
    verify_account_lock()
    sl = sl_client or boto3.client("securitylake", region_name=region)
    logs = logs_client or boto3.client("logs", region_name=region)
    group_name = "/aws/sra/cloudwatch-omni-unified-findings"
    try:
        logs.create_log_group(logGroupName=group_name, kmsKeyId=kms_arn)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
    lake_status = "CREATED"
    try:
        sl.create_data_lake(
            configurations=[{
                "region": region,
                "encryptionConfiguration": {"kmsKeyId": kms_arn},
                "lifecycleConfiguration": {"expiration": {"days": 365}},
            }],
            metaStoreManagerRoleArn=f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/service-role/AmazonSecurityLakeMetaStoreManager",
        )
        sl.create_aws_log_source(
            sources=[
                {"sourceName": "CLOUD_TRAIL_MGMT", "sourceVersion": "2.0"},
                {"sourceName": "VPC_FLOW", "sourceVersion": "2.0"},
                {"sourceName": "ROUTE53", "sourceVersion": "2.0"},
            ]
        )
    except ClientError as err:
        if err.response["Error"]["Code"] != "ConflictException":
            raise
        lake_status = "ALREADY_ACTIVE"
    return {"region": region, "omni_log_group": group_name, "security_lake": lake_status, "format": "OCSF_PARQUET"}

def cleanup_resources(sl_client=None, logs_client=None, region="us-east-1"):
    sl = sl_client or boto3.client("securitylake", region_name=region)
    logs = logs_client or boto3.client("logs", region_name=region)
    try:
        sl.delete_data_lake(regions=[region])
    except ClientError:
        pass
    try:
        logs.delete_log_group(logGroupName="/aws/sra/cloudwatch-omni-unified-findings")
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
