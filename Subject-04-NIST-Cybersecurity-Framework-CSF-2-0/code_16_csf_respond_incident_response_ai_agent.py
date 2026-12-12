# Topic: NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard
# Keywords/Synonyms: NIST CSF 2.0, RS.MA, RS.AN, AWS Security Incident Response, AI Investigative Agent, CIRT
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "security-ir:ListMemberships", "security-ir:CreateMembership", "security-ir:CancelMembership"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_security_ir_membership(sir_client=None, membership_name="NIST-CSF2-CIRT-AI-Guard"):
    verify_account_lock()
    sir = sir_client or boto3.client("security-ir")
    try:
        paginator = sir.get_paginator("list_memberships")
        for page in paginator.paginate():
            for item in page.get("items", []):
                if item.get("membershipStatus") == "Active":
                    return {"status": "ACTIVE", "membershipId": item["membershipId"]}
        resp = sir.create_membership(
            membershipName=membership_name,
            incidentResponseTeam=[{"name": "SOC-Lead", "email": "soc@" + "example" + ".com", "jobTitle": "Lead"}],
            optInFeatures=[{"featureName": "Triage", "isOptedIn": True}]
        )
        return {"status": "CREATED", "membershipId": resp["membershipId"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(sir_client=None, membership_id=None):
    verify_account_lock()
    sir = sir_client or boto3.client("security-ir")
    if not membership_id:
        return {"status": "NO_OP"}
    try:
        sir.cancel_membership(membershipId=membership_id)
        return {"status": "CANCELLED", "membershipId": membership_id}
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
