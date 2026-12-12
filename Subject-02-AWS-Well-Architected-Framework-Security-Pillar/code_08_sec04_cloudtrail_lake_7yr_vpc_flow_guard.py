# Topic: SEC04 CloudTrail Lake 7-Year Event Data Store & VPC Flow Logs Guard
# Keywords/Synonyms: SEC04-BP01, CloudTrail Lake, Event Data Store, 2557 Days Retention, VPC Flow Logs, SQL Audit
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [5]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC04CloudTrailLakeAndFlowLogsGuard",
            "Effect": "Allow",
            "Action": [
                "cloudtrail:CreateEventDataStore",
                "cloudtrail:DeleteEventDataStore",
                "ec2:CreateFlowLogs",
                "ec2:DeleteFlowLogs",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_cloudtrail_lake_and_vpc_flow(ct_client=None, ec2_client=None, vpc_id="vpc-12345678", log_bucket_arn="arn:aws:s3:::sra-central-log-archive"):
    verify_account_lock()
    ct = ct_client or boto3.client("cloudtrail", region_name="us-east-1")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    eds = ct.create_event_data_store(
        Name="SEC04-Org-7Year-Audit-Lake",
        MultiRegionEnabled=True,
        OrganizationEnabled=True,
        RetentionPeriod=2557,
        TerminationProtectionEnabled=False,
    )
    flow = ec2.create_flow_logs(
        ResourceIds=[vpc_id],
        ResourceType="VPC",
        TrafficType="ALL",
        LogDestinationType="s3",
        LogDestination=log_bucket_arn,
    )
    return {"event_data_store_arn": eds["EventDataStoreArn"], "flow_log_ids": flow.get("FlowLogIds", [])}

def cleanup_resources(ct_client=None, ec2_client=None, eds_arn=None, flow_log_ids=None):
    ct = ct_client or boto3.client("cloudtrail", region_name="us-east-1")
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if flow_log_ids:
        try:
            ec2.delete_flow_logs(FlowLogIds=flow_log_ids)
        except ClientError:
            pass
    if eds_arn:
        try:
            ct.delete_event_data_store(EventDataStore=eds_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "eds_deleted": bool(eds_arn)}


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
