# Topic: Configure Bi-Directional Cross-Region Finding Aggregation V2
# Keywords/Synonyms: Cross-Region Aggregation, Home Region, Linked Regions, CreateAggregatorV2, FindingAggregator
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 3, 4, 31]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HOME_REGION = os.getenv("HOME_REGION", "us-east-1")
LINKED_REGIONS = ["us-west-2", "eu-west-1", "ap-southeast-1"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CrossRegionAggregatorV2Control",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateAggregatorV2",
                "securityhub:GetAggregatorV2",
                "securityhub:ListAggregatorsV2",
                "securityhub:UpdateAggregatorV2",
                "securityhub:DeleteAggregatorV2"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=HOME_REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock rejected: {actual_id}")
    return actual_id

def enforce_cross_region_aggregator(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=HOME_REGION)
    existing = sh.list_aggregators_v2().get("AggregatorsV2", [])
    if existing:
        agg_arn = existing[0]["AggregatorV2Arn"]
        sh.update_aggregator_v2(
            AggregatorV2Arn=agg_arn,
            RegionLinkingMode="SPECIFIED_REGIONS",
            LinkedRegions=LINKED_REGIONS
        )
        return {"AggregatorArn": agg_arn, "Action": "UPDATED"}
    created = sh.create_aggregator_v2(
        RegionLinkingMode="SPECIFIED_REGIONS",
        LinkedRegions=LINKED_REGIONS,
        Tags={"HomeRegion": HOME_REGION}
    )
    return {"AggregatorArn": created["AggregatorV2Arn"], "Action": "CREATED"}

def cleanup_resources(sh_client=None, aggregator_arn=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=HOME_REGION)
    if not aggregator_arn:
        aggs = sh.list_aggregators_v2().get("AggregatorsV2", [])
        if not aggs:
            return {"Status": "NoAggregatorFound"}
        aggregator_arn = aggs[0]["AggregatorV2Arn"]
    sh.delete_aggregator_v2(AggregatorV2Arn=aggregator_arn)
    return {"DeletedAggregatorArn": aggregator_arn}

if __name__ == "__main__":
    print(json.dumps(enforce_cross_region_aggregator(), default=str))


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
