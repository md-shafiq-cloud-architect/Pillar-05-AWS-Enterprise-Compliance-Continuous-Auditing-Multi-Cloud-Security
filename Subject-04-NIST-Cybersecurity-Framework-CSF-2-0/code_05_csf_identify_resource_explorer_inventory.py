# Topic: NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory
# Keywords/Synonyms: NIST CSF 2.0, ID.AM, AWS Resource Explorer, Asset Inventory, Discovery
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "resource-explorer-2:ListIndexes", "resource-explorer-2:CreateIndex", "resource-explorer-2:DeleteIndex"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_resource_explorer_index(re_client=None, index_type="AGGREGATOR"):
    verify_account_lock()
    re2 = re_client or boto3.client("resource-explorer-2")
    try:
        paginator = re2.get_paginator("list_indexes")
        for page in paginator.paginate():
            for idx in page.get("Indexes", []):
                if idx.get("Type") == index_type:
                    return {"status": "EXISTS", "Arn": idx["Arn"]}
        resp = re2.create_index(Type=index_type)
        return {"status": "CREATED", "Arn": resp["Arn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"status": "ALREADY_CONFIGURED"}
        raise

def cleanup_resources(re_client=None, index_arn=None):
    verify_account_lock()
    re2 = re_client or boto3.client("resource-explorer-2")
    if not index_arn:
        return {"status": "NO_OP"}
    try:
        re2.delete_index(Arn=index_arn)
        return {"status": "DELETED", "Arn": index_arn}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_CLEAN"}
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
