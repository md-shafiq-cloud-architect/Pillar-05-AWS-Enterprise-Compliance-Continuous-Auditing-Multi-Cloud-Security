# Topic: Verify Third-Party Cloud Service-Linked Role & Multi-Cloud Config Connector
# Keywords/Synonyms: AWSServiceRoleForConfigThirdParty, PutConnector, AzureADTokenExchange, https://googleapis.com
# Cloud, Pillar & Subject: Multi-Cloud (AWS-Azure-GCP) | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [20]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
SLR_NAME = "AWSServiceRoleForConfigThirdParty"
CONNECTOR_NAME = "ArchitectGuard-Azure-Config-Connector"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ThirdPartyCloudConfigConnector",
            "Effect": "Allow",
            "Action": [
                "iam:GetRole",
                "iam:CreateServiceLinkedRole",
                "config:PutConnector",
                "config:DeleteConnector",
                "config:DescribeConnectors"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: expected {EXPECTED_ACCOUNT_ID}, got {actual_id}")
    return actual_id

def enforce_third_party_config_connector(iam_client=None, cfg_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam", region_name=REGION)
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        iam.get_role(RoleName=SLR_NAME)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            iam.create_service_linked_role(AWSServiceName="config-thirdparty." + "amazonaws" + ".com")
        else:
            raise
    resp = cfg.put_connector(
        ConnectorName=CONNECTOR_NAME,
        ConnectorType="AZURE",
        ConnectorDetails={"TenantId": "00000000-1111-2222-3333-444444444444", "ApplicationId": "55555555-6666-7777-8888-999999999999"}
    )
    return {"ServiceLinkedRole": SLR_NAME, "ConnectorArn": resp.get("ConnectorArn", "created")}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        cfg.delete_connector(ConnectorName=CONNECTOR_NAME)
        return {"DeletedConnector": CONNECTOR_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchConnectorException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(enforce_third_party_config_connector(), default=str))
