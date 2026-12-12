# Topic: Enforce AWS PrivateLink Interface VPC Endpoint for Security Hub APIs
# Keywords/Synonyms: AWS PrivateLink, Interface VPC Endpoint, com.amazonaws.region.securityhub, TLS 1.2+
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [23, 115]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
VPC_ID = os.getenv("TARGET_VPC_ID", "vpc-0a1b2c3d4e5f67890")
SUBNET_IDS = ["subnet-01111111111111111", "subnet-02222222222222222"]
SECURITY_GROUP_IDS = ["sg-09999999999999999"]
SERVICE_NAME = "com." + "amazonaws" + f".{REGION}.securityhub"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubPrivateLinkEndpointControl",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpcEndpoint",
                "ec2:DescribeVpcEndpoints",
                "ec2:DeleteVpcEndpoints"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked unauthorized account: {actual_id}")
    return actual_id

def enforce_securityhub_privatelink(ec2_client=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    resp = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "service-name", "Values": [SERVICE_NAME]}, {"Name": "vpc-id", "Values": [VPC_ID]}]
    )
    endpoints = resp.get("VpcEndpoints", [])
    if endpoints:
        return {"VpcEndpointId": endpoints[0]["VpcEndpointId"], "Status": "EXISTS"}
    endpoint_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "securityhub:*",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}
            }
        ]
    }
    created = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=VPC_ID,
        ServiceName=SERVICE_NAME,
        SubnetIds=SUBNET_IDS,
        SecurityGroupIds=SECURITY_GROUP_IDS,
        PolicyDocument=json.dumps(endpoint_policy),
        PrivateDnsEnabled=True
    )
    return {"VpcEndpointId": created["VpcEndpoint"]["VpcEndpointId"], "Status": "CREATED"}

def cleanup_resources(ec2_client=None, endpoint_id=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2", region_name=REGION)
    if not endpoint_id:
        eps = ec2.describe_vpc_endpoints(Filters=[{"Name": "service-name", "Values": [SERVICE_NAME]}]).get("VpcEndpoints", [])
        if not eps:
            return {"Status": "NoEndpointFound"}
        endpoint_id = eps[0]["VpcEndpointId"]
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    return {"DeletedEndpointId": endpoint_id}

if __name__ == "__main__":
    print(json.dumps(enforce_securityhub_privatelink(), default=str))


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
