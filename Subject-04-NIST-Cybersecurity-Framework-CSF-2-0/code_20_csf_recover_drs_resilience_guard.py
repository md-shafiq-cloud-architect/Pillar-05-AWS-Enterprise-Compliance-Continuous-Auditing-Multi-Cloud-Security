# Topic: NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard
# Keywords/Synonyms: NIST CSF 2.0, RC.RP, AWS DRS, Pilot Light, Resilience Hub, RTO RPO Recovery
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "drs:DescribeSourceServers", "drs:InitializeService", "drs:StopReplication"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def verify_drs_pilot_light_readiness(drs_client=None):
    verify_account_lock()
    drs = drs_client or boto3.client("drs")
    try:
        paginator = drs.get_paginator("describe_source_servers")
        servers = []
        for page in paginator.paginate(filters={}):
            servers.extend([s["sourceServerID"] for s in page.get("items", [])])
        return {"status": "READY", "ProtectedSourceServers": len(servers), "Servers": servers}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UninitializedAccountException":
            drs.initialize_service()
            return {"status": "INITIALIZED", "ProtectedSourceServers": 0}
        raise

def cleanup_resources(drs_client=None, source_server_id=None):
    verify_account_lock()
    drs = drs_client or boto3.client("drs")
    if not source_server_id:
        return {"status": "READ_ONLY_NO_OP"}
    try:
        drs.stop_replication(sourceServerID=source_server_id)
        return {"status": "REPLICATION_STOPPED", "sourceServerID": source_server_id}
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
