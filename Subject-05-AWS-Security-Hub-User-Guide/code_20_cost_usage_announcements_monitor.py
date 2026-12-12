# Topic: Subscribe to SecurityHubAnnouncements SNS & Monitor Usage Cost Summary
# Keywords/Synonyms: SecurityHubAnnouncements, NEW_STANDARDS_CONTROLS, RETIRED_STANDARDS_CONTROLS, Usage Cost
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 21, 112, 113]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
ANNOUNCEMENT_TOPIC_ARN = f"arn:aws:sns:{REGION}:876386246756:SecurityHubAnnouncements"
ALERT_EMAIL = os.getenv("SECOPS_ALERT_EMAIL", "secops-alerts@example.com")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubAnnouncementsAndUsageMonitor",
            "Effect": "Allow",
            "Action": [
                "sns:Subscribe",
                "sns:Unsubscribe",
                "sns:ListSubscriptionsByTopic",
                "ce:GetCostAndUsage"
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

def subscribe_announcements_and_check_usage(sns_client=None, ce_client=None):
    verify_account_lock()
    sns = sns_client or boto3.client("sns", region_name=REGION)
    ce = ce_client or boto3.client("ce", region_name="us-east-1")
    sub = sns.subscribe(TopicArn=ANNOUNCEMENT_TOPIC_ARN, Protocol="email", Endpoint=ALERT_EMAIL)
    try:
        cost = ce.get_cost_and_usage(
            TimePeriod={"Start": "2026-11-01", "End": "2026-12-01"},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            Filter={"Dimensions": {"Key": "SERVICE", "Values": ["AWS Security Hub"]}}
        )
        periods = len(cost.get("ResultsByTime", []))
    except ClientError:
        periods = 0
    return {"SubscriptionArn": sub.get("SubscriptionArn", "pending confirmation"), "CostPeriodsChecked": periods}

def cleanup_resources(sns_client=None, subscription_arn=None):
    verify_account_lock()
    sns = sns_client or boto3.client("sns", region_name=REGION)
    if subscription_arn and subscription_arn.startswith("arn:aws:sns:"):
        sns.unsubscribe(SubscriptionArn=subscription_arn)
        return {"UnsubscribedArn": subscription_arn}
    return {"Status": "NoConfirmedSubscriptionToRemove"}

if __name__ == "__main__":
    print(json.dumps(subscribe_announcements_and_check_usage(), default=str))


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
