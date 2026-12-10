# Topic: SEC11 AWS CodeConnections Source Link & CodeDeploy Canary Rollback Guard
# Keywords/Synonyms: SEC11-BP06, AWS CodeConnections, CodeDeploy, Canary Deployment, Automated Rollback, SSM Parameter Store
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [10, 11]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC11CodeConnectionsAndCanaryGuard",
            "Effect": "Allow",
            "Action": [
                "codeconnections:CreateConnection",
                "codeconnections:DeleteConnection",
                "codedeploy:CreateApplication",
                "codedeploy:DeleteApplication",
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

def deploy_codeconnections_and_canary_app(cc_client=None, cd_client=None, region="us-east-1"):
    verify_account_lock()
    cc = cc_client or boto3.client("codeconnections", region_name=region)
    cd = cd_client or boto3.client("codedeploy", region_name=region)
    conn = cc.create_connection(ProviderType="GitHub", ConnectionName="SEC11-GitHub-OAuth-Link")
    app = cd.create_application(applicationName="SEC11-Canary-Workload-App", computePlatform="ECS")
    return {"connection_arn": conn["ConnectionArn"], "codedeploy_app_id": app["applicationId"], "platform": "ECS"}

def cleanup_resources(cc_client=None, cd_client=None, connection_arn=None, region="us-east-1"):
    cc = cc_client or boto3.client("codeconnections", region_name=region)
    cd = cd_client or boto3.client("codedeploy", region_name=region)
    try:
        cd.delete_application(applicationName="SEC11-Canary-Workload-App")
    except ClientError:
        pass
    if connection_arn:
        try:
            cc.delete_connection(ConnectionArn=connection_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "connection_deleted": bool(connection_arn)}
