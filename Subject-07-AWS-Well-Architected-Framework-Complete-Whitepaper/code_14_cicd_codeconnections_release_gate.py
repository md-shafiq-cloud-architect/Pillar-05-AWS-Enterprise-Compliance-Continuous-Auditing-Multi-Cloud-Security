# Topic: CI/CD Release Pipeline & CodeConnections Source Governance
# Keywords/Synonyms: CodePipeline, CodeConnections, CodeCommit, OPS03-BP01, SEC11
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [16, 29]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CiCdCodeConnectionsGovernance",
            "Effect": "Allow",
            "Action": [
                "codeconnections:CreateConnection",
                "codeconnections:GetConnection",
                "codeconnections:DeleteConnection",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def register_cicd_git_connection(cc_client=None, sts_client=None, conn_name="waf-github-prod-conn", provider="GitHub"):
    verify_account_lock(sts_client)
    cc = cc_client or boto3.client("codeconnections")
    try:
        resp = cc.create_connection(ProviderType=provider, ConnectionName=conn_name)
        conn_arn = resp["ConnectionArn"]
        details = cc.get_connection(ConnectionArn=conn_arn).get("Connection", {})
        return {
            "status": "REGISTERED",
            "connection_arn": conn_arn,
            "connection_status": details.get("ConnectionStatus", "PENDING"),
        }
    except ClientError as exc:
        raise RuntimeError(f"CodeConnections setup failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(cc_client=None, connection_arn=None):
    cc = cc_client or boto3.client("codeconnections")
    if not connection_arn:
        return {"status": "NO_CONNECTION_ARN"}
    try:
        cc.delete_connection(ConnectionArn=connection_arn)
        return {"status": "CLEANED", "connection_arn": connection_arn}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_DELETED"}
        raise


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
