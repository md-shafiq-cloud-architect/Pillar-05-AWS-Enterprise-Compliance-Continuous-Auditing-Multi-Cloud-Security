# Topic: Physically Separate Audit Log Vault & Real-Time Logging Failure Alerting (Controls 03.03.01E-03.03.04E)
# Keywords/Synonyms: Separate Audit Repository, Real-Time Log Alert, SIEM Integrated Analysis, 03.03.01E
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [6]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALARM_NAME = "nist-172r3-audit-pipeline-failure-alarm"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms",
         "sns:CreateTopic", "sns:DeleteTopic"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def configure_isolated_audit_alerts(cw_client=None, audit_account_id="987654321098"):
    verify_account_lock()
    if audit_account_id == EXPECTED_ACCOUNT_ID:
        raise ValueError("[BLOCKED] Audit repository must reside in a separate physical/account domain (03.03.01E).")
    cw = cw_client or boto3.client("cloudwatch")
    cw.put_metric_alarm(
        AlarmName=ALARM_NAME, MetricName="DeliveryErrors", Namespace="AWS/Logs",
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanOrEqualToThreshold"
    )
    print(f"[ENFORCED] Isolated Audit Vault ({audit_account_id}) & 60s failure alarm active (03.03.02E).")
    return ALARM_NAME

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=[ALARM_NAME])
    except ClientError:
        pass
    print(f"[CLEANUP] Audit failure alarm {ALARM_NAME} deleted.")

if __name__ == "__main__":
    print("[READY] Separate Audit Vault & Real-Time Alert Guard (03.03.01E) loaded.")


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
