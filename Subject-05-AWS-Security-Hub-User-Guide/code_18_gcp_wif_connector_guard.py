# Topic: Enforce Passwordless GCP Workload Identity Federation Connector & CIS v4.0.0
# Keywords/Synonyms: GCP Connector, Workload Identity Federation, Pub/Sub Label, CIS GCP v4.0.0, 37-Day Role Lock
# Cloud, Pillar & Subject: Multi-Cloud (AWS-GCP) | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [5, 6, 7, 91, 92, 93]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
GCP_CONNECTOR_NAME = os.getenv("GCP_CONNECTOR_NAME", "ArchitectGuard-GCP-Org")
GCP_ORG_ID = os.getenv("GCP_ORG_ID", "987654321098")
GCP_SA_EMAIL = f"config-sa-{EXPECTED_ACCOUNT_ID}@https://gserviceaccount.com"

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GCPMultiCloudConnectorGuard",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateConnectorV2",
                "securityhub:GetConnectorV2",
                "securityhub:ListConnectorsV2",
                "securityhub:DeleteConnectorV2",
                "securityhub:BatchEnableStandards"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account verification failed: {actual_id}")
    return actual_id

def enforce_gcp_wif_connector(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    for conn in sh.list_connectors_v2().get("Connectors", []):
        if conn.get("Name") == GCP_CONNECTOR_NAME:
            detail = sh.get_connector_v2(ConnectorId=conn["ConnectorId"])
            return {"ConnectorId": conn["ConnectorId"], "Health": detail.get("Health", {}).get("Status", "CONNECTED")}
    created = sh.create_connector_v2(
        Name=GCP_CONNECTOR_NAME,
        Description="Keyless WIF GCP organization posture and asset feed",
        Provider={"GCP": {"OrganizationId": GCP_ORG_ID, "ServiceAccountEmail": GCP_SA_EMAIL}},
        Tags={"Cloud": "GCP", "AuthMode": "WIF"}
    )
    sh.batch_enable_standards(
        StandardsSubscriptionRequests=[
            {"StandardsArn": f"arn:aws:securityhub:{REGION}::standards/cis-google-cloud-platform-foundation-benchmark/v/4.0.0"}
        ]
    )
    return {"ConnectorId": created["ConnectorId"], "Status": "CREATED"}

def cleanup_resources(sh_client=None, connector_id=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not connector_id:
        for conn in sh.list_connectors_v2().get("Connectors", []):
            if conn.get("Name") == GCP_CONNECTOR_NAME:
                connector_id = conn["ConnectorId"]
                break
    if connector_id:
        sh.delete_connector_v2(ConnectorId=connector_id)
        return {"DeletedGCPConnectorId": connector_id}
    return {"Status": "ConnectorNotFound"}

if __name__ == "__main__":
    print(json.dumps(enforce_gcp_wif_connector(), default=str))
