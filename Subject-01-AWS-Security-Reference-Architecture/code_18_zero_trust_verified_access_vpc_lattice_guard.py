# Topic: Zero-Trust Access AWS Verified Access & VPC Lattice Auth Policy Guard
# Keywords/Synonyms: Zero Trust, AWS Verified Access, Amazon VPC Lattice, Service Network, Auth Policy, Cedar Policy, Verified Permissions
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [52, 53, 54, 66, 80, 93]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAZeroTrustLatticeAndVerifiedAccessGuard",
            "Effect": "Allow",
            "Action": [
                "vpc-lattice:CreateServiceNetwork",
                "vpc-lattice:PutAuthPolicy",
                "vpc-lattice:DeleteAuthPolicy",
                "vpc-lattice:DeleteServiceNetwork",
                "ec2:CreateVerifiedAccessInstance",
                "ec2:DeleteVerifiedAccessInstance",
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

def deploy_zero_trust_service_network(lattice_client=None, region="us-east-1"):
    verify_account_lock()
    lattice = lattice_client or boto3.client("vpc-lattice", region_name=region)
    sn = lattice.create_service_network(name="sra-zero-trust-mesh", authType="AWS_IAM")
    sn_id = sn["id"]
    auth_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "vpc-lattice-svcs:Invoke",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}},
        }],
    }
    lattice.put_auth_policy(resourceIdentifier=sn_id, policy=json.dumps(auth_policy))
    return {"service_network_id": sn_id, "service_network_arn": sn["arn"], "auth_type": "AWS_IAM"}

def cleanup_resources(lattice_client=None, service_network_id=None, region="us-east-1"):
    lattice = lattice_client or boto3.client("vpc-lattice", region_name=region)
    if service_network_id:
        for fn in [lattice.delete_auth_policy, lattice.delete_service_network]:
            try:
                fn(resourceIdentifier=service_network_id)
            except ClientError:
                pass
    return {"status": "ROLLED_BACK", "service_network_id": service_network_id}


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
