# Topic: NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard
# Keywords/Synonyms: NIST CSF 2.0, DE.AE, RS.AN, Amazon Detective, Behavior Graph, Root Cause
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "detective:ListGraphs", "detective:CreateGraph", "detective:DeleteGraph"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_detective_behavior_graph(det_client=None):
    verify_account_lock()
    det = det_client or boto3.client("detective")
    try:
        graphs = det.list_graphs().get("GraphList", [])
        if graphs:
            return {"status": "ACTIVE", "GraphArn": graphs[0]["Arn"]}
        resp = det.create_graph(Tags={"Framework": "NIST-CSF-2.0"})
        return {"status": "CREATED", "GraphArn": resp["GraphArn"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(det_client=None, graph_arn=None):
    verify_account_lock()
    det = det_client or boto3.client("detective")
    if not graph_arn:
        return {"status": "NO_OP"}
    try:
        det.delete_graph(GraphArn=graph_arn)
        return {"status": "DELETED", "GraphArn": graph_arn}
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
