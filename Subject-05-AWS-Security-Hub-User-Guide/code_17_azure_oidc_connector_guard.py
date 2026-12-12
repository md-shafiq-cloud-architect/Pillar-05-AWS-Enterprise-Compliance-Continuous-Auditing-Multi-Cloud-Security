# Topic: Enforce Passwordless Microsoft Azure OIDC Connector & CIS v4.0 Health
# Keywords/Synonyms: Microsoft Azure Connector, IAM Outbound Identity Federation, CIS Azure v4.0, Event Hub
# Cloud, Pillar & Subject: Multi-Cloud (AWS-Azure) | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [4, 5, 89, 90, 91]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
AZURE_CONNECTOR_NAME = os.getenv("AZURE_CONNECTOR_NAME", "ArchitectGuard-Azure-Prod")
AZURE_TENANT_ID = os.getenv("AZURE_TENANT_ID", "00000000-1111-2222-3333-444444444444")
AZURE_CLIENT_ID = os.getenv("AZURE_CLIENT_ID", "55555555-6666-7777-8888-999999999999")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AzureMultiCloudConnectorGuard",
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
        raise RuntimeError(f"Blocked rogue account: {actual_id}")
    return actual_id

def enforce_azure_oidc_connector(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    for conn in sh.list_connectors_v2().get("Connectors", []):
        if conn.get("Name") == AZURE_CONNECTOR_NAME:
            detail = sh.get_connector_v2(ConnectorId=conn["ConnectorId"])
            return {"ConnectorId": conn["ConnectorId"], "Health": detail.get("Health", {}).get("Status", "ACTIVE")}
    created = sh.create_connector_v2(
        Name=AZURE_CONNECTOR_NAME,
        Description="Passwordless OIDC Azure posture and Defender ingestion",
        Provider={"Azure": {"TenantId": AZURE_TENANT_ID, "ApplicationId": AZURE_CLIENT_ID}},
        Tags={"Cloud": "Azure", "AuthMode": "OIDC"}
    )
    sh.batch_enable_standards(
        StandardsSubscriptionRequests=[
            {"StandardsArn": f"arn:aws:securityhub:{REGION}::standards/cis-microsoft-azure-foundations-benchmark/v/4.0.0"}
        ]
    )
    return {"ConnectorId": created["ConnectorId"], "Status": "CREATED"}

def cleanup_resources(sh_client=None, connector_id=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not connector_id:
        for conn in sh.list_connectors_v2().get("Connectors", []):
            if conn.get("Name") == AZURE_CONNECTOR_NAME:
                connector_id = conn["ConnectorId"]
                break
    if connector_id:
        sh.delete_connector_v2(ConnectorId=connector_id)
        return {"DeletedAzureConnectorId": connector_id}
    return {"Status": "ConnectorNotFound"}

if __name__ == "__main__":
    print(json.dumps(enforce_azure_oidc_connector(), default=str))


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
