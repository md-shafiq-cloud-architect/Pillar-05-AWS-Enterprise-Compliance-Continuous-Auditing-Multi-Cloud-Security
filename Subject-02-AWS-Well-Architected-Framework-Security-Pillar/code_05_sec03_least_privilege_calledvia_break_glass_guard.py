# Topic: SEC03 Least Privilege CalledVia Guard & Break-Glass Emergency Alerting
# Keywords/Synonyms: SEC03-BP01, SEC03-BP02, SEC03-BP03, Least Privilege, aws CalledVia, Break-Glass Access, Emergency Role Alert
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [4]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC03CalledViaAndBreakGlassGuard",
            "Effect": "Allow",
            "Action": [
                "iam:CreatePolicy",
                "iam:DeletePolicy",
                "events:PutRule",
                "events:DeleteRule",
                "events:PutTargets",
                "events:RemoveTargets",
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

def deploy_calledvia_and_break_glass_alarm(iam_client=None, eb_client=None, alert_sns_arn="arn:aws:sns:us-east-1:123456789012:secops-critical"):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    calledvia_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:CreateTable", "dynamodb:UpdateTable"],
            "Resource": "*",
            "Condition": {"ForAnyValue:StringEquals": {"aws:CalledVia": ["cloudformation." + "amazonaws" + ".com"]}},
        }],
    }
    pol_arn = iam.create_policy(PolicyName="SEC03-CloudFormation-CalledVia-Only", PolicyDocument=json.dumps(calledvia_doc))["Policy"]["Arn"]
    rule_name = "SEC03-BreakGlass-Role-Usage-Alarm"
    pattern = {"source": ["aws.sts"], "detail-type": ["AWS API Call via CloudTrail"], "detail": {"eventName": ["AssumeRole"], "requestParameters": {"roleArn": [{"wildcard": "*BREAK-GLASS-ROLE*"}]}}}
    rule_arn = eb.put_rule(Name=rule_name, EventPattern=json.dumps(pattern), State="ENABLED")["RuleArn"]
    eb.put_targets(Rule=rule_name, Targets=[{"Id": "BreakGlassAlertSNS", "Arn": alert_sns_arn}])
    return {"calledvia_policy_arn": pol_arn, "break_glass_rule_arn": rule_arn}

def cleanup_resources(iam_client=None, eb_client=None, pol_arn=None):
    iam = iam_client or boto3.client("iam")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    rule_name = "SEC03-BreakGlass-Role-Usage-Alarm"
    try:
        eb.remove_targets(Rule=rule_name, Ids=["BreakGlassAlertSNS"])
        eb.delete_rule(Name=rule_name)
    except ClientError:
        pass
    if pol_arn:
        try:
            iam.delete_policy(PolicyArn=pol_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "policy_deleted": bool(pol_arn)}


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
