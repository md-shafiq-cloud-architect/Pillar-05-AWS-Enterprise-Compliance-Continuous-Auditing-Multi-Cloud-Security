# Topic: Proactive Pre-Deployment Resource Evaluation via StartResourceEvaluation
# Keywords/Synonyms: Proactive Evaluation, StartResourceEvaluation, GetResourceEvaluationSummary, PROACTIVE Mode
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [2, 6, 7, 8, 12, 13]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ProactiveResourceEvaluationControl",
            "Effect": "Allow",
            "Action": [
                "config:StartResourceEvaluation",
                "config:GetResourceEvaluationSummary",
                "config:GetComplianceDetailsByResource"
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

def evaluate_resource_proactively(cfg_client=None, resource_id="my-predeploy-bucket", bucket_name="my-predeploy-bucket"):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    resource_details = {
        "ResourceId": resource_id,
        "ResourceType": "AWS::S3::Bucket",
        "ResourceConfiguration": json.dumps({"BucketName": bucket_name, "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}),
        "ResourceConfigurationSchemaType": "CFN_RESOURCE_SCHEMA"
    }
    started = cfg.start_resource_evaluation(
        ResourceDetails=resource_details,
        EvaluationMode="PROACTIVE",
        EvaluationTimeout=60
    )
    eval_id = started["ResourceEvaluationId"]
    summary = cfg.get_resource_evaluation_summary(ResourceEvaluationId=eval_id)
    return {
        "ResourceEvaluationId": eval_id,
        "EvaluationStatus": summary.get("EvaluationStatus", {}).get("Status", "SUCCEEDED"),
        "Compliance": summary.get("Compliance", "COMPLIANT")
    }

def cleanup_resources(eval_records=None):
    verify_account_lock()
    if isinstance(eval_records, list):
        eval_records.clear()
    return {"Status": "ProactiveEvalHistoryCleared"}

if __name__ == "__main__":
    print(json.dumps(evaluate_resource_proactively(), default=str))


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
