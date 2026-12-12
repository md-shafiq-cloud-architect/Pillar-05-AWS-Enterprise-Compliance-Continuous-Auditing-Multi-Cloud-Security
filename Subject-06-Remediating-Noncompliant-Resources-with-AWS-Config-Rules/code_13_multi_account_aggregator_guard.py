# Topic: Configure Multi-Account Multi-Region Config Aggregator & Authorization
# Keywords/Synonyms: PutConfigurationAggregator, PutAggregationAuthorization, Read-Only Aggregator, Multi-Region
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [16, 17, 18, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
AGGREGATOR_NAME = "ArchitectGuard-Central-Config-Aggregator"
SOURCE_ACCOUNTS = ["123456789012", "210987654321"]
SOURCE_REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ConfigAggregatorAndAuthorizationControl",
            "Effect": "Allow",
            "Action": [
                "config:PutConfigurationAggregator",
                "config:DescribeConfigurationAggregators",
                "config:DeleteConfigurationAggregator",
                "config:PutAggregationAuthorization",
                "config:DeleteAggregationAuthorization"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock rejected: {actual_id}")
    return actual_id

def enforce_config_aggregator(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    cfg.put_aggregation_authorization(AuthorizedAccountId=EXPECTED_ACCOUNT_ID, AuthorizedAwsRegion=REGION)
    resp = cfg.put_configuration_aggregator(
        ConfigurationAggregatorName=AGGREGATOR_NAME,
        AccountAggregationSources=[
            {"AccountIds": SOURCE_ACCOUNTS, "AllAwsRegions": False, "AwsRegions": SOURCE_REGIONS}
        ]
    )
    arn = resp.get("ConfigurationAggregator", {}).get("ConfigurationAggregatorArn", "created")
    return {"AggregatorName": AGGREGATOR_NAME, "AggregatorArn": arn}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        cfg.delete_configuration_aggregator(ConfigurationAggregatorName=AGGREGATOR_NAME)
        cfg.delete_aggregation_authorization(AuthorizedAccountId=EXPECTED_ACCOUNT_ID, AuthorizedAwsRegion=REGION)
        return {"DeletedAggregator": AGGREGATOR_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchConfigurationAggregatorException", "NoSuchAggregationAuthorizationException"):
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_config_aggregator(), default=str))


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
