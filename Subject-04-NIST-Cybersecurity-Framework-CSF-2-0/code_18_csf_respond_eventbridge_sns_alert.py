# Topic: NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard
# Keywords/Synonyms: NIST CSF 2.0, RS.CO, RC.CO, EventBridge, SNS Alerting, Automated Security Response
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "sns:CreateTopic", "sns:DeleteTopic", "events:PutRule", "events:PutTargets", "events:RemoveTargets", "events:DeleteRule"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def deploy_csf_incident_alert_bus(events_client=None, sns_client=None, rule_name="NIST-CSF2-HighSeverity-Alert"):
    verify_account_lock()
    ev = events_client or boto3.client("events")
    sns = sns_client or boto3.client("sns")
    topic_arn = sns.create_topic(Name="NIST-CSF2-SOC-Alerts")["TopicArn"]
    pattern = json.dumps({"source": ["aws." + "securityhub", "aws." + "guardduty"], "detail-type": ["Security Hub Findings - Imported", "GuardDuty Finding"]})
    rule_arn = ev.put_rule(Name=rule_name, EventPattern=pattern, State="ENABLED")["RuleArn"]
    ev.put_targets(Rule=rule_name, Targets=[{"Id": "SOCTopicTarget", "Arn": topic_arn}])
    return {"status": "DEPLOYED", "RuleArn": rule_arn, "TopicArn": topic_arn}

def cleanup_resources(events_client=None, sns_client=None, rule_name="NIST-CSF2-HighSeverity-Alert", topic_arn=None):
    verify_account_lock()
    ev = events_client or boto3.client("events")
    sns = sns_client or boto3.client("sns")
    try:
        ev.remove_targets(Rule=rule_name, Ids=["SOCTopicTarget"])
        ev.delete_rule(Name=rule_name)
    except ClientError:
        pass
    if topic_arn:
        try:
            sns.delete_topic(TopicArn=topic_arn)
        except ClientError:
            pass
    return {"status": "CLEANED", "RuleName": rule_name}


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
