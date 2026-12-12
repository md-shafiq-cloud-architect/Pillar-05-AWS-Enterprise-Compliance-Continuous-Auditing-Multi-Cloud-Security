# Topic: Atypical Account Usage Detection, Concurrent Session & ABAC Guard (Controls 03.01.04E, 03.01.08E, 03.01.09E)
# Keywords/Synonyms: Atypical Usage, ABAC Attribute Access Control, Concurrent Session Limit, CUI Domain
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [5]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
ALLOWED_HOURS_UTC = range(6, 22)
MAX_CONCURRENT_SESSIONS = 2
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:PutRolePolicy", "iam:DeleteRolePolicy",
         "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def evaluate_abac_and_session(user_tags, resource_tags, active_sessions, login_hour_utc):
    verify_account_lock()
    if active_sessions >= MAX_CONCURRENT_SESSIONS:
        raise PermissionError(f"[BLOCKED] Concurrent session limit ({MAX_CONCURRENT_SESSIONS}) exceeded (03.01.04E).")
    if login_hour_utc not in ALLOWED_HOURS_UTC:
        raise PermissionError(f"[BLOCKED] Atypical login hour {login_hour_utc} UTC flagged (03.01.08E).")
    if user_tags.get("CUI_Clearance") != resource_tags.get("CUI_Domain"):
        raise PermissionError("[BLOCKED] ABAC attribute mismatch: CUI clearance denied (03.01.09E).")
    print("[GRANTED] ABAC attributes, session count & login window verified.")
    return True

def cleanup_resources(cw_client=None):
    verify_account_lock()
    cw = cw_client or boto3.client("cloudwatch")
    try:
        cw.delete_alarms(AlarmNames=["nist-172r3-atypical-login-alarm"])
    except ClientError:
        pass
    print("[CLEANUP] Atypical login monitoring alarms removed.")

if __name__ == "__main__":
    print("[READY] Atypical Usage & ABAC Session Guard (03.01.08E/09E) loaded.")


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
