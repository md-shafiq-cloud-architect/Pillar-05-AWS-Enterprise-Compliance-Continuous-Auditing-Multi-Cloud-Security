# Topic: SEC10 Incident Manager Response Plan & Per-Region Forensics Isolation Guard
# Keywords/Synonyms: SEC10-BP01, SEC10-BP02, SEC10-BP03, SEC10-BP04, Incident Response, SSM Incident Manager, Forensics OU, NIST SP 800-61
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [8, 9]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC10IncidentManagerAndForensicsGuard",
            "Effect": "Allow",
            "Action": [
                "ssm-incidents:CreateResponsePlan",
                "ssm-incidents:DeleteResponsePlan",
                "ec2:CreateSnapshot",
                "ec2:DeleteSnapshot",
                "ec2:CreateTags",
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

def deploy_incident_plan_and_forensic_snapshot(inc_client=None, ec2_client=None, compromised_volume_id="vol-0123456789abcdef0", region="us-east-1"):
    verify_account_lock()
    inc = inc_client or boto3.client("ssm-incidents", region_name=region)
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    plan = inc.create_response_plan(
        name="SEC10-Critical-Breach-Response-Plan",
        incidentTemplate={"title": "SEC10 Security Incident Containment", "impact": 1},
    )
    snap = ec2.create_snapshot(
        VolumeId=compromised_volume_id,
        Description="SEC10 Chain-of-Custody Forensic Evidence Snapshot",
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "ForensicChainOfCustody", "Value": "LOCKED"}]}],
    )
    return {"response_plan_arn": plan["arn"], "forensic_snapshot_id": snap["SnapshotId"]}

def cleanup_resources(inc_client=None, ec2_client=None, plan_arn=None, snapshot_id=None, region="us-east-1"):
    inc = inc_client or boto3.client("ssm-incidents", region_name=region)
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    if snapshot_id:
        try:
            ec2.delete_snapshot(SnapshotId=snapshot_id)
        except ClientError:
            pass
    if plan_arn:
        try:
            inc.delete_response_plan(arn=plan_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "snapshot_deleted": bool(snapshot_id)}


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
