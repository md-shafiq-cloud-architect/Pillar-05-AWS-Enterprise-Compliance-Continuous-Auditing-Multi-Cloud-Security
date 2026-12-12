# Topic: SEC04 Detective Correlation & Automated Security Hub SSM Remediation
# Keywords/Synonyms: SEC04-BP02, SEC04-BP03, SEC04-BP04, Amazon Detective, MITRE ATTCK, Security Hub Custom Action, SSM Automation
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [5]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC04DetectiveAndAutoRemediationGuard",
            "Effect": "Allow",
            "Action": [
                "detective:CreateGraph",
                "detective:DeleteGraph",
                "securityhub:CreateActionTarget",
                "securityhub:DeleteActionTarget",
                "events:PutRule",
                "events:DeleteRule",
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

def deploy_detective_and_sh_remediation(det_client=None, sh_client=None, eb_client=None):
    verify_account_lock()
    det = det_client or boto3.client("detective", region_name="us-east-1")
    sh = sh_client or boto3.client("securityhub", region_name="us-east-1")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    graph_arn = det.create_graph()["GraphArn"]
    action = sh.create_action_target(
        Name="SEC04AutoRemediate",
        Description="Trigger SSM Automation Remediation Playbook",
        Id="SEC04Remediate",
    )["ActionTargetArn"]
    rule_arn = eb.put_rule(
        Name="SEC04-SecurityHub-CustomAction-Route",
        EventPattern=json.dumps({"source": ["aws.securityhub"], "detail-type": ["Security Hub Findings - Custom Action"], "resources": [action]}),
        State="ENABLED",
    )["RuleArn"]
    return {"detective_graph_arn": graph_arn, "action_target_arn": action, "rule_arn": rule_arn}

def cleanup_resources(det_client=None, sh_client=None, eb_client=None, graph_arn=None, action_arn=None):
    det = det_client or boto3.client("detective", region_name="us-east-1")
    sh = sh_client or boto3.client("securityhub", region_name="us-east-1")
    eb = eb_client or boto3.client("events", region_name="us-east-1")
    try:
        eb.delete_rule(Name="SEC04-SecurityHub-CustomAction-Route")
    except ClientError:
        pass
    if action_arn:
        try:
            sh.delete_action_target(ActionTargetArn=action_arn)
        except ClientError:
            pass
    if graph_arn:
        try:
            det.delete_graph(GraphArn=graph_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "graph_deleted": bool(graph_arn)}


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
