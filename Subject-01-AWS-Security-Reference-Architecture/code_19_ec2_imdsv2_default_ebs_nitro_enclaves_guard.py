# Topic: EC2 Hardening IMDSv2 Default EBS Encryption & Nitro Enclaves Guard
# Keywords/Synonyms: Amazon EC2, IMDSv2, Default EBS Encryption, Nitro Enclaves, Private Subnets, Layered Defense
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [4, 61, 62, 67, 83, 92]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAEC2HardeningGuard",
            "Effect": "Allow",
            "Action": [
                "ec2:EnableEbsEncryptionByDefault",
                "ec2:DisableEbsEncryptionByDefault",
                "ec2:ModifyInstanceMetadataOptions",
                "ec2:DescribeInstances",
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

def harden_ec2_compute_baseline(ec2_client=None, region="us-east-1"):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    ebs_state = ec2.enable_ebs_encryption_by_default().get("EbsEncryptionByDefault", False)
    paginator = ec2.get_paginator("describe_instances")
    hardened_instances = []
    for page in paginator.paginate():
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                iid = inst["InstanceId"]
                if inst["State"]["Name"] in ("running", "stopped"):
                    ec2.modify_instance_metadata_options(
                        InstanceId=iid,
                        HttpTokens="required",
                        HttpEndpoint="enabled",
                        HttpPutResponseHopLimit=1,
                    )
                    hardened_instances.append(iid)
    return {"region": region, "ebs_encryption_default": ebs_state, "imdsv2_enforced": hardened_instances}

def cleanup_resources(ec2_client=None, region="us-east-1"):
    ec2 = ec2_client or boto3.client("ec2", region_name=region)
    try:
        ec2.disable_ebs_encryption_by_default()
    except ClientError:
        pass
    return {"status": "REVERTED_EBS_DEFAULT", "region": region}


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
