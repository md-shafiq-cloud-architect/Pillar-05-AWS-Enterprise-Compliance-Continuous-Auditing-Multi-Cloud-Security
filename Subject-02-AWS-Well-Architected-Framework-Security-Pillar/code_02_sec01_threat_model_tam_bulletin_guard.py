# Topic: SEC01 Threat Bulletins AWS Health Lifecycle & STRIDE Baseline Guard
# Keywords/Synonyms: SEC01-BP03, SEC01-BP04, SEC01-BP05, SEC01-BP07, SEC01-BP08, AWS Health, Security Bulletins, STRIDE, Threat Composer
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [1, 2]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC01HealthAndBulletinAlertsGuard",
            "Effect": "Allow",
            "Action": [
                "health:DescribeEvents",
                "sns:CreateTopic",
                "sns:Subscribe",
                "sns:DeleteTopic",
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

def deploy_sec01_bulletin_and_health_watch(sns_client=None, health_client=None, secops_email="secops@example.com"):
    verify_account_lock()
    sns = sns_client or boto3.client("sns", region_name="us-east-1")
    health = health_client or boto3.client("health", region_name="us-east-1")
    topic_arn = sns.create_topic(Name="SEC01-Security-Bulletins-And-Health-Alerts")["TopicArn"]
    sns.subscribe(TopicArn=topic_arn, Protocol="email", Endpoint=secops_email)
    open_issues = []
    try:
        events = health.describe_events(filter={"eventTypeCategories": ["issue", "scheduledChange"], "eventStatusCodes": ["open"]}).get("events", [])
        open_issues = [e["arn"] for e in events]
    except ClientError as err:
        if err.response["Error"]["Code"] != "SubscriptionRequiredException":
            raise
    stride_categories = ["Spoofing", "Tampering", "Repudiation", "InformationDisclosure", "DoS", "ElevationOfPrivilege"]
    return {"topic_arn": topic_arn, "open_health_events": len(open_issues), "stride_baseline": stride_categories}

def cleanup_resources(sns_client=None, topic_arn=None):
    sns = sns_client or boto3.client("sns", region_name="us-east-1")
    if topic_arn:
        try:
            sns.delete_topic(TopicArn=topic_arn)
        except ClientError:
            pass
    return {"status": "CLEANED", "topic_deleted": bool(topic_arn)}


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
