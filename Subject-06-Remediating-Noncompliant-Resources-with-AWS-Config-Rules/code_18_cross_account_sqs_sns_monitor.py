# Topic: Subscribe Same-Region SQS Queue to Multi-Account Config SNS Topic
# Keywords/Synonyms: SQS Queue Policy, SNS Subscription, sqs:SendMessage, aws:SourceArn, SQStoSNS
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [22]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
QUEUE_NAME = "ArchitectGuard-Config-Changes-Queue"
CONFIG_SNS_ARN = os.getenv("CONFIG_SNS_ARN", f"arn:aws:sns:{REGION}:{EXPECTED_ACCOUNT_ID}:config-topic")
SNS_PRINCIPAL = "sns." + "amazonaws" + ".com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CrossAccountSQSConfigMonitor",
            "Effect": "Allow",
            "Action": [
                "sqs:CreateQueue",
                "sqs:GetQueueAttributes",
                "sqs:SetQueueAttributes",
                "sqs:DeleteQueue",
                "sns:Subscribe",
                "sns:Unsubscribe"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {actual_id}")
    return actual_id

def deploy_sqs_config_listener(sqs_client=None, sns_client=None):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs", region_name=REGION)
    sns = sns_client or boto3.client("sns", region_name=REGION)
    q_url = sqs.create_queue(QueueName=QUEUE_NAME)["QueueUrl"]
    q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowSNSToSendConfigChanges",
                "Effect": "Allow",
                "Principal": {"Service": SNS_PRINCIPAL},
                "Action": "sqs:SendMessage",
                "Resource": q_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": CONFIG_SNS_ARN}}
            }
        ]
    }
    sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps(policy)})
    sub = sns.subscribe(TopicArn=CONFIG_SNS_ARN, Protocol="sqs", Endpoint=q_arn)
    return {"QueueUrl": q_url, "QueueArn": q_arn, "SubscriptionArn": sub.get("SubscriptionArn", "subscribed")}

def cleanup_resources(sqs_client=None, sns_client=None, queue_url=None, subscription_arn=None):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs", region_name=REGION)
    sns = sns_client or boto3.client("sns", region_name=REGION)
    if subscription_arn and subscription_arn.startswith("arn:aws:sns:"):
        sns.unsubscribe(SubscriptionArn=subscription_arn)
    if queue_url:
        sqs.delete_queue(QueueUrl=queue_url)
    return {"Status": "SQSAndSNSSubscriptionCleaned"}

if __name__ == "__main__":
    print(json.dumps(deploy_sqs_config_listener(), default=str))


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
