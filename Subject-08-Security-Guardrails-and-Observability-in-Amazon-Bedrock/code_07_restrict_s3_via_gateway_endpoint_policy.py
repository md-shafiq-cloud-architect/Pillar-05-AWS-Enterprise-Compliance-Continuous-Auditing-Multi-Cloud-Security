# Topic: Restrict Amazon S3 Training Data Access via VPC Gateway Endpoint Policy
# Keywords/Synonyms: S3 Gateway Endpoint, Endpoint Policy, Training Bucket Isolation, VPC Routing
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [13, 15]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "RestrictBedrockS3GatewayEndpoint",
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["s3:GetObject", "s3:ListBucket"],
        "Resource": ["arn:aws:s3:::bedrock-training-vault", "arn:aws:s3:::bedrock-training-vault/*"]
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"UNAUTHORIZED_ACCOUNT: {acct}")
    return acct

def deploy_restricted_s3_gateway_vpce(ec2_client, vpc_id, route_table_ids, region, bucket_name, allowed_role_arn):
    verify_account_lock()
    svc_name = "com.amazonaws." + region + ".s3"
    scoped_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "ScopedBucketAndRoleOnly",
            "Effect": "Allow",
            "Principal": {"AWS": allowed_role_arn},
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"]
        }]
    }
    try:
        vpce = ec2_client.create_vpc_endpoint(
            VpcEndpointType="Gateway", VpcId=vpc_id, ServiceName=svc_name,
            RouteTableIds=route_table_ids, PolicyDocument=json.dumps(scoped_policy)
        )["VpcEndpoint"]
        return {"status": "DEPLOYED", "vpcEndpointId": vpce["VpcEndpointId"], "bucket": bucket_name}
    except ClientError as err:
        raise RuntimeError(f"S3_VPCE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(ec2_client=None, vpce_id=None):
    if not ec2_client or not vpce_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        ec2_client.delete_vpc_endpoints(VpcEndpointIds=[vpce_id])
        return {"status": "DELETED_S3_VPCE", "vpcEndpointId": vpce_id}
    except ClientError as err:
        return {"status": "CLEANUP_ERROR", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("S3 Gateway VPCE Guard Ready:", verify_account_lock())
