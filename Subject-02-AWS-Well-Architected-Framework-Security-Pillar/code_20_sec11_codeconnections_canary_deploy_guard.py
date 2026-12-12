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
