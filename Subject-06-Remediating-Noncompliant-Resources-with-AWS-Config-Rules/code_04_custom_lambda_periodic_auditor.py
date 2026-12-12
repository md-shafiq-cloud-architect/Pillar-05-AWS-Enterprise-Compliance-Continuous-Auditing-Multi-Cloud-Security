# Topic: Custom Lambda Periodic Rule Evaluator with ListDiscoveredResources Pagination
# Keywords/Synonyms: ScheduledNotification, ListDiscoveredResources, PutEvaluations, Periodic Quota Guard
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [3, 4, 9, 10]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
MAX_ALLOWED_BUCKETS = int(os.getenv("MAX_ALLOWED_BUCKETS", "50"))

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PeriodicLambdaConfigEvaluator",
            "Effect": "Allow",
            "Action": [
                "config:ListDiscoveredResources",
                "config:PutEvaluations"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Account verification failed: {actual_id}")
    return actual_id

def evaluate_periodic_resource_quota(event, cfg_client=None):
    account_id = verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    invoking = json.loads(event.get("invokingEvent", "{}"))
    if invoking.get("messageType") != "ScheduledNotification":
        return {"Status": "IgnoredNonPeriodicEvent"}
    total_count = 0
    paginator = cfg.get_paginator("list_discovered_resources")
    for page in paginator.paginate(resourceType="AWS::S3::Bucket"):
        total_count += len(page.get("resourceIdentifiers", []))
    compliance = "COMPLIANT" if total_count <= MAX_ALLOWED_BUCKETS else "NON_COMPLIANT"
    evaluation = {
        "ComplianceResourceType": "AWS::::Account",
        "ComplianceResourceId": account_id,
        "ComplianceType": compliance,
        "Annotation": f"Discovered {total_count} buckets (max allowed: {MAX_ALLOWED_BUCKETS})",
        "OrderingTimestamp": invoking.get("notificationCreationTime", "2026-12-10T00:00:00Z")
    }
    cfg.put_evaluations(Evaluations=[evaluation], ResultToken=event.get("resultToken", "TEST_TOKEN"))
    return {"ComplianceType": compliance, "DiscoveredCount": total_count}

def cleanup_resources(eval_buffer=None):
    verify_account_lock()
    if isinstance(eval_buffer, list):
        eval_buffer.clear()
    return {"Status": "PeriodicEvaluationBufferCleared"}

if __name__ == "__main__":
    sample_evt = {"invokingEvent": json.dumps({"messageType": "ScheduledNotification"}), "resultToken": "LOCAL_TEST"}
    print(json.dumps(evaluate_periodic_resource_quota(sample_evt), default=str))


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
