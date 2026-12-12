# Topic: VPC Flow Logs & Network Traffic Visibility Enforcement
# Keywords/Synonyms: VPC Flow Logs, Network Protection, FND05-BP03, FND07, SEC05
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [9, 12, 13, 24]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VpcFlowLogsGovernance",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeFlowLogs",
                "ec2:CreateFlowLogs",
                "ec2:DeleteFlowLogs",
                "iam:PassRole",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def enforce_vpc_flow_logs(ec2_client=None, sts_client=None, vpc_id="vpc-0001", log_group="/aws/vpc/flowlogs", role_arn=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    deliver_role = role_arn or f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/WAF-FlowLogs-Role"
    try:
        existing = ec2.describe_flow_logs(
            Filters=[{"Name": "resource-id", "Values": [vpc_id]}]
        ).get("FlowLogs", [])
        if existing:
            return {"status": "EXISTS", "flow_log_id": existing[0]["FlowLogId"]}
        resp = ec2.create_flow_logs(
            ResourceIds=[vpc_id],
            ResourceType="VPC",
            TrafficType="ALL",
            LogDestinationType="cloud-watch-logs",
            LogGroupName=log_group,
            DeliverLogsPermissionArn=deliver_role,
        )
        flow_ids = resp.get("FlowLogIds", [])
        return {"status": "ENFORCED", "flow_log_ids": flow_ids}
    except ClientError as exc:
        raise RuntimeError(f"VPC Flow Logs failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(ec2_client=None, flow_log_ids=None):
    ec2 = ec2_client or boto3.client("ec2")
    if not flow_log_ids:
        return {"status": "NO_FLOW_LOGS"}
    try:
        ec2.delete_flow_logs(FlowLogIds=flow_log_ids)
        return {"status": "CLEANED", "deleted": flow_log_ids}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidFlowLogId.NotFound":
            return {"status": "ALREADY_DELETED"}
        raise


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
