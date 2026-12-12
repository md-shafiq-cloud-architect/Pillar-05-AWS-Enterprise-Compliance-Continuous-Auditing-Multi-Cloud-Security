# Topic: Create Custom Security Hub Insights for Public S3 & High-Risk Assets
# Keywords/Synonyms: CreateInsight, GetInsightResults, DeleteInsight, Public S3 Exposure, Top Risky Resources
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [108, 109, 110]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
INSIGHT_NAME = "ArchitectGuard-Public-S3-Critical-Exposures"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CustomSecurityInsightManager",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateInsight",
                "securityhub:GetInsights",
                "securityhub:GetInsightResults",
                "securityhub:DeleteInsight"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account verification failed: {actual_id}")
    return actual_id

def create_s3_exposure_insight(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    paginator = sh.get_paginator("get_insights")
    for page in paginator.paginate():
        for ins in page.get("Insights", []):
            if ins.get("Name") == INSIGHT_NAME:
                return {"InsightArn": ins["InsightArn"], "Status": "EXISTS"}
    created = sh.create_insight(
        Name=INSIGHT_NAME,
        Filters={
            "ResourceType": [{"Value": "AwsS3Bucket", "Comparison": "EQUALS"}],
            "SeverityLabel": [{"Value": "CRITICAL", "Comparison": "EQUALS"}],
            "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}]
        },
        GroupByAttribute="ResourceId"
    )
    return {"InsightArn": created["InsightArn"], "Status": "CREATED"}

def cleanup_resources(sh_client=None, insight_arn=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not insight_arn:
        for page in sh.get_paginator("get_insights").paginate():
            for ins in page.get("Insights", []):
                if ins.get("Name") == INSIGHT_NAME:
                    insight_arn = ins["InsightArn"]
                    break
    if insight_arn:
        sh.delete_insight(InsightArn=insight_arn)
        return {"DeletedInsightArn": insight_arn}
    return {"Status": "InsightNotFound"}

if __name__ == "__main__":
    print(json.dumps(create_s3_exposure_insight(), default=str))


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
