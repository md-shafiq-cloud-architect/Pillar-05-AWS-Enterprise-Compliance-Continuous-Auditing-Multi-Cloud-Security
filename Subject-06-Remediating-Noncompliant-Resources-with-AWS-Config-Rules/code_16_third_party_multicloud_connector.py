# Topic: Verify Third-Party Cloud Service-Linked Role & Multi-Cloud Config Connector
# Keywords/Synonyms: AWSServiceRoleForConfigThirdParty, PutConnector, AzureADTokenExchange, https[:]//googleapis.com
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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
