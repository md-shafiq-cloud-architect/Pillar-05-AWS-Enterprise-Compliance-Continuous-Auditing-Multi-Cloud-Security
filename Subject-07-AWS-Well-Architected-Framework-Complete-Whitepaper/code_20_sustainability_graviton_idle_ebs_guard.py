# Topic: Sustainability & FinOps Unattached EBS & Non-Graviton Audit
# Keywords/Synonyms: Sustainability, Graviton, Idle EBS, COST10-BP01, SUS03-BP01, SUS03-BP04
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [51, 53, 55, 56]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SustainabilityResourceWasteAudit",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeVolumes",
                "ec2:CreateSnapshot",
                "ec2:DeleteVolume",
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


def audit_unattached_ebs_waste(ec2_client=None, sts_client=None):
    verify_account_lock(sts_client)
    ec2 = ec2_client or boto3.client("ec2")
    idle_volumes = []
    try:
        paginator = ec2.get_paginator("describe_volumes")
        for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
            for vol in page.get("Volumes", []):
                idle_volumes.append({"VolumeId": vol["VolumeId"], "SizeGiB": vol["Size"]})
        return {"status": "AUDITED", "idle_ebs_count": len(idle_volumes), "volumes": idle_volumes}
    except ClientError as exc:
        raise RuntimeError(f"EBS sustainability audit failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(ec2_client=None, volume_ids=None):
    ec2 = ec2_client or boto3.client("ec2")
    if not volume_ids:
        return {"status": "NO_VOLUMES_SPECIFIED"}
    try:
        for vid in volume_ids:
            ec2.create_snapshot(VolumeId=vid, Description="Pre-decommission backup per COST10")
            ec2.delete_volume(VolumeId=vid)
        return {"status": "CLEANED", "deleted_volumes": volume_ids}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return {"status": "ALREADY_DELETED"}
        raise
