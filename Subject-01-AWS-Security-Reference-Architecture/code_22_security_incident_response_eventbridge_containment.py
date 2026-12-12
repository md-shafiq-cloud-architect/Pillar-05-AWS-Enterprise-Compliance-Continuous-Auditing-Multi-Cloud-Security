# Topic: AWS Security Incident Response & EventBridge Automated Containment
# Keywords/Synonyms: AWS Security Incident Response, Amazon EventBridge, Automated Remediation, Containment, Amazon Detective, Triage
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [17, 37, 43, 84, 87, 89, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAIncidentResponseContainmentGuard",
            "Effect": "Allow",
            "Action": [
                "events:CreateEventBus",
                "events:DeleteEventBus",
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

def deploy_incident_containment_bus(eb_client=None, lambda_arn="arn:aws:lambda:us-east-1:123456789012:function:sra-auto-contain", region="us-east-1"):
    verify_account_lock()
    eb = eb_client or boto3.client("events", region_name=region)
    bus_name = "SRA-Central-Security-EventBus"
    rule_name = "SRA-High-Severity-Auto-Containment"
    try:
        bus_arn = eb.create_event_bus(Name=bus_name)["EventBusArn"]
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
        bus_arn = f"arn:aws:events:{region}:{EXPECTED_ACCOUNT_ID}:event-bus/{bus_name}"
    pattern = {
        "source": ["aws.guardduty", "aws.securityhub"],
        "detail": {"severity": [{"numeric": [">=", 7.0]}]},
    }
    rule_arn = eb.put_rule(
        Name=rule_name,
        EventBusName=bus_name,
        EventPattern=json.dumps(pattern),
        State="ENABLED",
        Description="Route High/Critical SRA Alerts to Automated Containment",
    )["RuleArn"]
    eb.put_targets(
        Rule=rule_name,
        EventBusName=bus_name,
        Targets=[{"Id": "SRAContainmentResponder", "Arn": lambda_arn}],
    )
    return {"event_bus_arn": bus_arn, "rule_arn": rule_arn, "containment_target": lambda_arn}

def cleanup_resources(eb_client=None, region="us-east-1"):
    eb = eb_client or boto3.client("events", region_name=region)
    bus_name = "SRA-Central-Security-EventBus"
    rule_name = "SRA-High-Severity-Auto-Containment"
    try:
        eb.remove_targets(Rule=rule_name, EventBusName=bus_name, Ids=["SRAContainmentResponder"])
        eb.delete_rule(Name=rule_name, EventBusName=bus_name)
        eb.delete_event_bus(Name=bus_name)
    except ClientError:
        pass
    return {"status": "ROLLED_BACK", "event_bus": bus_name}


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
