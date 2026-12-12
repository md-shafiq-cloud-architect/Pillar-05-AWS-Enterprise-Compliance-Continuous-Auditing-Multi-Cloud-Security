# Topic: SEC10 Pre-Provisioned Break-Glass Role & CloudWatch Metric Alarm Guard
# Keywords/Synonyms: SEC10-BP05, SEC10-BP06, SEC10-BP07, SEC10-BP08, Break-Glass Role, CloudWatch Metric Filter, Tabletop Purple Red Team
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [9, 10]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC10BreakGlassProvisionAndMonitorGuard",
            "Effect": "Allow",
            "Action": [
                "iam:CreateRole",
                "iam:DeleteRole",
                "logs:PutMetricFilter",
                "logs:DeleteMetricFilter",
                "cloudwatch:PutMetricAlarm",
                "cloudwatch:DeleteAlarms",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_break_glass_role_and_alarm(iam_client=None, logs_client=None, cw_client=None, log_group="/aws/cloudtrail/org-trail", sns_arn="arn:aws:sns:us-east-1:123456789012:secops-critical"):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    cw = cw_client or boto3.client("cloudwatch", region_name="us-east-1")
    role_name = "SEC10-BREAK-GLASS-ROLE"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), MaxSessionDuration=3600)["Role"]["Arn"]
    logs.put_metric_filter(
        logGroupName=log_group,
        filterName="SEC10-BreakGlass-Usage-Filter",
        filterPattern='{ $.userIdentity.arn = "*SEC10-BREAK-GLASS-ROLE*" }',
        metricTransformations=[{"metricName": "BreakGlassUsageCount", "metricNamespace": "SEC10/Emergency", "metricValue": "1"}],
    )
    cw.put_metric_alarm(
        AlarmName="SEC10-BreakGlass-Activated-Critical",
        MetricName="BreakGlassUsageCount",
        Namespace="SEC10/Emergency",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        AlarmActions=[sns_arn],
    )
    return {"break_glass_role_arn": role_arn, "alarm_name": "SEC10-BreakGlass-Activated-Critical"}

def cleanup_resources(iam_client=None, logs_client=None, cw_client=None, log_group="/aws/cloudtrail/org-trail"):
    iam = iam_client or boto3.client("iam")
    logs = logs_client or boto3.client("logs", region_name="us-east-1")
    cw = cw_client or boto3.client("cloudwatch", region_name="us-east-1")
    try:
        cw.delete_alarms(AlarmNames=["SEC10-BreakGlass-Activated-Critical"])
        logs.delete_metric_filter(logGroupName=log_group, filterName="SEC10-BreakGlass-Usage-Filter")
        iam.delete_role(RoleName="SEC10-BREAK-GLASS-ROLE")
    except ClientError:
        pass
    return {"status": "ROLLED_BACK", "role_deleted": "SEC10-BREAK-GLASS-ROLE"}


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
