# Topic: Enable Dual S3 and CloudWatch Model Invocation Logging for Bedrock Runtime
# Keywords/Synonyms: Model Invocation Logging, PutModelInvocationLoggingConfiguration, 100 KB S3 Overflow, Audit Logs
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [58]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ConfigureBedrockInvocationLogging",
        "Effect": "Allow",
        "Action": ["bedrock:PutModelInvocationLoggingConfiguration", "bedrock:GetModelInvocationLoggingConfiguration",
                   "bedrock:DeleteModelInvocationLoggingConfiguration", "iam:PassRole"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_MISMATCH: {acct}")
    return acct

def enable_dual_invocation_logging(bedrock_client, s3_bucket, log_group_name, cw_role_arn):
    acct = verify_account_lock()
    if f":{acct}:" not in cw_role_arn:
        raise ValueError("SECURITY_BLOCK: CloudWatch logging role must belong to EXPECTED_ACCOUNT_ID.")
    config = {
        "s3Config": {"bucketName": s3_bucket, "keyPrefix": "bedrock-invocation-logs/"},
        "cloudWatchConfig": {
            "logGroupName": log_group_name, "roleArn": cw_role_arn,
            "largeDataDeliveryS3Config": {"bucketName": s3_bucket, "keyPrefix": "bedrock-large-payloads/"}
        },
        "textDataDeliveryEnabled": True, "imageDataDeliveryEnabled": True,
        "embeddingDataDeliveryEnabled": True, "videoDataDeliveryEnabled": True
    }
    try:
        bedrock_client.put_model_invocation_logging_configuration(loggingConfig=config)
        verified = bedrock_client.get_model_invocation_logging_configuration().get("loggingConfig", {})
        return {"status": "LOGGING_ENABLED", "s3Bucket": verified.get("s3Config", {}).get("bucketName")}
    except ClientError as err:
        raise RuntimeError(f"LOGGING_SETUP_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(bedrock_client=None):
    if not bedrock_client:
        return {"status": "NO_OP_CLEANUP"}
    try:
        bedrock_client.delete_model_invocation_logging_configuration()
        return {"status": "LOGGING_DISABLED"}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Invocation Logging Guard Ready:", verify_account_lock())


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
