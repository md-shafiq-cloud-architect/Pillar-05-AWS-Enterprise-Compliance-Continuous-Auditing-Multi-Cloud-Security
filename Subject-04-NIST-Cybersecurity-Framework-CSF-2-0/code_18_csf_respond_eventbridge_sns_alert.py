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
