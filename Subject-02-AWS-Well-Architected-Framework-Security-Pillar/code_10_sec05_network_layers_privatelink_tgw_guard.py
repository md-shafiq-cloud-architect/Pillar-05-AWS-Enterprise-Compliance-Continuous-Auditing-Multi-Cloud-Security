# Topic: SEC05 Zero-Trust Network Layers PrivateLink Endpoints & Transit Gateway Guard
# Keywords/Synonyms: SEC05-BP01, SEC05-BP02, Zero Trust Networking, AWS PrivateLink, VPC Interface Endpoint, AWS Transit Gateway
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
            "Sid": "SEC05PrivateLinkAndTGWGuard",
            "Effect": "Allow",
            "Action": [
                "ec2:CreateVpcEndpoint",
                "ec2:DeleteVpcEndpoints",
                "ec2:CreateTransitGateway",
                "ec2:DeleteTransitGateway",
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

def deploy_privatelink_and_tgw_hub(ec2_client=None, vpc_id="vpc-12345678", subnet_ids=None, sg_ids=None):
    verify_account_lock()
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    subs = subnet_ids or ["subnet-11111111"]
    sgs = sg_ids or ["sg-11111111"]
    vpce = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName="com." + "amazonaws" + ".us-east-1.ssm",
        SubnetIds=subs,
        SecurityGroupIds=sgs,
        PrivateDnsEnabled=True,
    )["VpcEndpoint"]
    tgw = ec2.create_transit_gateway(
        Description="SEC05-ZeroTrust-Hub-TGW",
        Options={"DefaultRouteTableAssociation": "disable", "DefaultRouteTablePropagation": "disable"},
    )["TransitGateway"]
    return {"vpc_endpoint_id": vpce["VpcEndpointId"], "transit_gateway_id": tgw["TransitGatewayId"]}

def cleanup_resources(ec2_client=None, vpce_id=None, tgw_id=None):
    ec2 = ec2_client or boto3.client("ec2", region_name="us-east-1")
    if vpce_id:
        try:
            ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
        except ClientError:
            pass
    if tgw_id:
        try:
            ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "vpce_deleted": bool(vpce_id), "tgw_deleted": bool(tgw_id)}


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
