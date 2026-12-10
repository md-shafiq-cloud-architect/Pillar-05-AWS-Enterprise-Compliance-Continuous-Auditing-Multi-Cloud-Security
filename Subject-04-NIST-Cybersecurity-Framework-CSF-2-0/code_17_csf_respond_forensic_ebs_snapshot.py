# Topic: NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard
# Keywords/Synonyms: NIST CSF 2.0, RS.AN, RS.MI, Forensic Snapshot, EC2 Isolation, Incident Containment
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "ec2:DescribeVolumes", "ec2:CreateSnapshot", "ec2:CreateTags", "ec2:DeleteSnapshot"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def capture_forensic_volume_snapshot(ec2_client=None, volume_id="vol-0123456789abcdef0", incident_id="INC-CSF2-001"):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    try:
        ec2.describe_volumes(VolumeIds=[volume_id])
        snap = ec2.create_snapshot(
            VolumeId=volume_id,
            Description=f"Forensic evidence for {incident_id}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "ForensicIncident", "Value": incident_id}]}]
        )
        return {"status": "CAPTURED", "SnapshotId": snap["SnapshotId"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return {"status": "VOLUME_MISSING", "VolumeId": volume_id}
        raise

def cleanup_resources(ec2_client=None, snapshot_id=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2")
    if not snapshot_id:
        return {"status": "NO_OP"}
    try:
        ec2.delete_snapshot(SnapshotId=snapshot_id)
        return {"status": "DELETED", "SnapshotId": snapshot_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidSnapshot.NotFound":
            return {"status": "ALREADY_CLEAN"}
        raise
