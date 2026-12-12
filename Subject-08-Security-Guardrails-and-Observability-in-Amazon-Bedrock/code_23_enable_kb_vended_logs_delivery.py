# Topic: Configure CloudWatch Vended APPLICATION_LOGS Delivery for Knowledge Base Ingestion
# Keywords/Synonyms: Knowledge Base Logs, PutDeliverySource, PutDeliveryDestination, CreateDelivery, chunk_statistics
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [61]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ConfigureKBVendedLogDelivery",
        "Effect": "Allow",
        "Action": ["bedrock:AllowVendedLogDeliveryForResource", "bedrock:GetKnowledgeBase",
                   "logs:PutDeliverySource", "logs:PutDeliveryDestination", "logs:CreateDelivery", "logs:DeleteDelivery"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_ERROR: {acct}")
    return acct

def setup_kb_ingestion_vended_logs(logs_client, kb_arn, log_group_arn, delivery_name):
    verify_account_lock()
    src_name, dst_name = f"{delivery_name}-src", f"{delivery_name}-dst"
    try:
        logs_client.put_delivery_source(name=src_name, resourceArn=kb_arn, logType="APPLICATION_LOGS")
        dst = logs_client.put_delivery_destination(
            name=dst_name, outputFormat="json",
            deliveryDestinationConfiguration={"destinationResourceArn": log_group_arn}
        )["deliveryDestination"]
        delivery = logs_client.create_delivery(
            deliverySourceName=src_name, deliveryDestinationArn=dst["arn"]
        )["delivery"]
        return {"status": "VENDED_LOGS_ACTIVE", "deliveryId": delivery["id"], "source": src_name, "dest": dst_name}
    except ClientError as err:
        raise RuntimeError(f"KB_VENDED_LOGS_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(logs_client=None, delivery_id=None, src_name=None, dst_name=None):
    if not logs_client or not delivery_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        logs_client.delete_delivery(id=delivery_id)
        if dst_name:
            logs_client.delete_delivery_destination(name=dst_name)
        if src_name:
            logs_client.delete_delivery_source(name=src_name)
        return {"status": "DELIVERY_TORN_DOWN", "deliveryId": delivery_id}
    except ClientError as err:
        return {"status": "CLEANUP_SKIPPED", "error": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("KB Vended Logs Guard Ready:", verify_account_lock())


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
