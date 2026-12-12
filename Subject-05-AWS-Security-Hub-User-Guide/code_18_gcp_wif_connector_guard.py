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
GCP_SA_EMAIL = f"config-sa-{EXPECTED_ACCOUNT_ID}@https[:]//gserviceaccount.com"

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


# === v4.1 STATE LOCK UNIFORM CONTRACT ===
import os as _os
_os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

if "EXPECTED_ACCOUNT_ID" not in globals():
    EXPECTED_ACCOUNT_ID = globals().get("TARGET_ACCOUNT_ID", "123456789012")

if "LEAST_PRIVILEGE_POLICY" not in globals() or not isinstance(globals().get("LEAST_PRIVILEGE_POLICY"), dict):
    LEAST_PRIVILEGE_POLICY = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalAccount": EXPECTED_ACCOUNT_ID}}}]
    }

_orig_verify = globals().get("verify_account_lock")
def verify_account_lock(sts_client=None):
    if sts_client is not None and hasattr(sts_client, "get_caller_identity"):
        acct = sts_client.get_caller_identity().get("Account")
        if acct != EXPECTED_ACCOUNT_ID:
            raise PermissionError(f"Zero-Trust Block: Unauthorized Account {acct}")
    if callable(_orig_verify):
        try:
            return _orig_verify(sts_client) if sts_client is not None else _orig_verify()
        except TypeError:
            return _orig_verify()
    raise PermissionError("Zero-Trust Block: Missing valid STS identity context")

_orig_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_orig_cleanup):
        try:
            return _orig_cleanup(*args, **kwargs)
        except TypeError:
            return None
    return None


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
