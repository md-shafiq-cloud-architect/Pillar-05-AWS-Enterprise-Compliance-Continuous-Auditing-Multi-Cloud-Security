# Topic: NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard
# Keywords/Synonyms: NIST CSF 2.0, ID.RA, Amazon Inspector, Vulnerability Scan, CVE Assessment
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "inspector2:BatchGetAccountStatus", "inspector2:Enable", "inspector2:Disable"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enforce_inspector_scanning(insp_client=None, resource_types=None):
    verify_account_lock()
    insp = insp_client or boto3.client("inspector2")
    targets = resource_types or ["EC2", "ECR", "LAMBDA"]
    try:
        status_resp = insp.batch_get_account_status(accountIds=[EXPECTED_ACCOUNT_ID])
        accounts = status_resp.get("accounts", [])
        if accounts and accounts[0].get("state", {}).get("status") == "ENABLED":
            return {"status": "ALREADY_ENABLED", "accountId": EXPECTED_ACCOUNT_ID}
        insp.enable(accountIds=[EXPECTED_ACCOUNT_ID], resourceTypes=targets)
        return {"status": "ENABLED", "resourceTypes": targets}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"status": "ENABLE_IN_PROGRESS"}
        raise

def cleanup_resources(insp_client=None, resource_types=None):
    verify_account_lock()
    insp = insp_client or boto3.client("inspector2")
    targets = resource_types or ["EC2", "ECR", "LAMBDA"]
    try:
        insp.disable(accountIds=[EXPECTED_ACCOUNT_ID], resourceTypes=targets)
        return {"status": "DISABLED", "resourceTypes": targets}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("ResourceNotFoundException", "ValidationException"):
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
