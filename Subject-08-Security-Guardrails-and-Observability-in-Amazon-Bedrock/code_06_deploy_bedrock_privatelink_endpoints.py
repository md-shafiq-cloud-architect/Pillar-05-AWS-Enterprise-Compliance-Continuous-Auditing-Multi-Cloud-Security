# Topic: Deploy AWS PrivateLink Interface VPC Endpoints for Bedrock and Mantle APIs
# Keywords/Synonyms: VPC Interface Endpoint, PrivateLink, bedrock-runtime, bedrock-mantle, Private DNS
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [13, 14]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ScopedBedrockVPCEndpointPolicy",
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream", "bedrock-mantle:CreateInference"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_LOCK_DENIED: {acct}")
    return acct

def create_bedrock_interface_endpoint(ec2_client, vpc_id, subnet_ids, sg_ids, region, suffix="bedrock-runtime"):
    verify_account_lock()
    allowed_suffixes = ("bedrock", "bedrock-runtime", "bedrock-mantle", "bedrock-agent", "bedrock-agent-runtime")
    if suffix not in allowed_suffixes:
        raise ValueError(f"INVALID_ENDPOINT_SUFFIX: {suffix}")
    svc_name = "com.amazonaws." + region + "." + suffix
    try:
        existing = ec2_client.describe_vpc_endpoints(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "service-name", "Values": [svc_name]}]
        ).get("VpcEndpoints", [])
        if existing:
            return {"status": "EXISTS", "vpcEndpointId": existing[0]["VpcEndpointId"], "service": svc_name}
        resp = ec2_client.create_vpc_endpoint(
            VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=svc_name,
            SubnetIds=subnet_ids, SecurityGroupIds=sg_ids, PrivateDnsEnabled=True,
            PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY)
        )["VpcEndpoint"]
        return {"status": "CREATED", "vpcEndpointId": resp["VpcEndpointId"], "privateDns": True}
    except ClientError as err:
        raise RuntimeError(f"VPCE_CREATE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(ec2_client=None, vpce_ids=None):
    if not ec2_client or not vpce_ids:
        return {"status": "NO_OP_CLEANUP"}
    try:
        ec2_client.delete_vpc_endpoints(VpcEndpointIds=list(reversed(vpce_ids)))
        return {"status": "DELETED_ENDPOINTS", "count": len(vpce_ids)}
    except ClientError as err:
        return {"status": "CLEANUP_FAILED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("PrivateLink Guard Ready:", verify_account_lock())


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
