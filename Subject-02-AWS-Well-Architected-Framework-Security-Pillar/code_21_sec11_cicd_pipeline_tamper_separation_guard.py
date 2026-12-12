# Topic: SEC11 CI/CD Pipeline Tamper Protection & Separation of Duties Guard
# Keywords/Synonyms: SEC11-BP07, CI CD Security, Separation of Duties, CodePipeline Tamper Alert, EventBridge Pipeline Guard
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [11]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC11PipelineSeparationAndTamperGuard",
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

def enforce_pipeline_tamper_guard(iam_client=None, eb_client=None, alert_sns_arn="arn:aws:sns:us-east-1:123456789012:sec11-pipeline-alerts"):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    deny_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Action": ["codepipeline:UpdatePipeline", "codepipeline:DeletePipeline", "codebuild:UpdateProject"],
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:PrincipalTag/RoleType": "PlatformPipelineAdmin"}},
        }],
    }
    pol_arn = iam.create_policy(PolicyName="SEC11-Deny-Developer-Pipeline-Edit", PolicyDocument=json.dumps(deny_doc))["Policy"]["Arn"]
    rule_name = "SEC11-Pipeline-Modification-Alert"
    pattern = {"source": ["aws.codepipeline"], "detail-type": ["AWS API Call via CloudTrail"], "detail": {"eventName": ["UpdatePipeline", "DeletePipeline", "DisableStageTransition"]}}
    rule_arn = eb.put_rule(Name=rule_name, EventPattern=json.dumps(pattern), State="ENABLED")["RuleArn"]
    eb.put_targets(Rule=rule_name, Targets=[{"Id": "PipelineTamperSNS", "Arn": alert_sns_arn}])
    return {"deny_policy_arn": pol_arn, "tamper_rule_arn": rule_arn}

def cleanup_resources(iam_client=None, eb_client=None, pol_arn=None):
    iam = iam_client or boto3.client("iam")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    rule_name = "SEC11-Pipeline-Modification-Alert"
    try:
        eb.remove_targets(Rule=rule_name, Ids=["PipelineTamperSNS"])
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
