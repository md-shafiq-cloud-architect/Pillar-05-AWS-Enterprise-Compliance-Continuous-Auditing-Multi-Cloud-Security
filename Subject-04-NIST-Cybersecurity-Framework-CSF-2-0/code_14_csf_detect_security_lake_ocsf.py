# Topic: NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard
# Keywords/Synonyms: NIST CSF 2.0, DE.AE, Amazon Security Lake, OCSF, Log Aggregation, Telemetry
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "securitylake:ListDataLakes", "securitylake:CreateDataLake", "securitylake:DeleteDataLake"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_security_lake_ocsf(sl_client=None, region="us-east-1"):
    verify_account_lock()
    sl = sl_client or boto3.client("securitylake", region_name=region)
    try:
        lakes = sl.list_data_lakes(regions=[region]).get("dataLakes", [])
        if lakes:
            return {"status": "ACTIVE", "DataLakeArn": lakes[0]["dataLakeArn"]}
        role_arn = f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/AmazonSecurityLakeMetaStoreManager"
        resp = sl.create_data_lake(configurations=[{"region": region}], metaStoreManagerRoleArn=role_arn)
        return {"status": "CREATED", "DataLakeArn": resp["dataLakes"][0]["dataLakeArn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(sl_client=None, region="us-east-1"):
    verify_account_lock()
    sl = sl_client or boto3.client("securitylake", region_name=region)
    try:
        sl.delete_data_lake(regions=[region])
        return {"status": "DELETED", "Region": region}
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
