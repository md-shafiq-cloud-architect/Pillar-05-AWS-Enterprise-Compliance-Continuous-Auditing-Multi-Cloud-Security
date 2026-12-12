# Topic: Deploy CloudWatch Alarms for BedrockMantle Errors and Guardrail Interventions
# Keywords/Synonyms: AWS/BedrockMantle, AWS/Bedrock/Guardrails, InferenceClientErrors, InvocationsIntervened, Alarms
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [60, 61, 62]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ManageBedrockSecurityAlarms",
        "Effect": "Allow",
        "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:DescribeAlarms"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"UNAUTHORIZED_ACCOUNT: {acct}")
    return acct

def deploy_bedrock_security_alarms(cw_client, sns_topic_arn, project_id, guardrail_arn):
    verify_account_lock()
    alarms = [
        {"AlarmName": f"BedrockMantle-ClientErrors-{project_id}", "Namespace": "AWS/BedrockMantle",
         "MetricName": "InferenceClientErrors", "Statistic": "Sum", "Period": 300,
         "EvaluationPeriods": 1, "Threshold": 10.0, "ComparisonOperator": "GreaterThanOrEqualToThreshold",
         "Dimensions": [{"Name": "Project", "Value": project_id}], "AlarmActions": [sns_topic_arn]},
        {"AlarmName": "BedrockGuardrails-SpikeInterventions", "Namespace": "AWS/Bedrock/Guardrails",
         "MetricName": "InvocationsIntervened", "Statistic": "Sum", "Period": 300,
         "EvaluationPeriods": 1, "Threshold": 25.0, "ComparisonOperator": "GreaterThanOrEqualToThreshold",
         "Dimensions": [{"Name": "GuardrailArn", "Value": guardrail_arn}], "AlarmActions": [sns_topic_arn]}
    ]
    try:
        for alarm in alarms:
            cw_client.put_metric_alarm(**alarm)
        return {"status": "ALARMS_DEPLOYED", "alarmNames": [a["AlarmName"] for a in alarms]}
    except ClientError as err:
        raise RuntimeError(f"ALARM_DEPLOY_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(cw_client=None, alarm_names=None):
    if not cw_client or not alarm_names:
        return {"status": "NO_OP_CLEANUP"}
    try:
        cw_client.delete_alarms(AlarmNames=list(reversed(alarm_names)))
        return {"status": "ALARMS_DELETED", "count": len(alarm_names)}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("CloudWatch Alarm Guard Ready:", verify_account_lock())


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
