# Topic: Block PII in Unencrypted Agent Names and Enforce TLS 1.2/1.3 PFS Endpoints
# Keywords/Synonyms: Agent PII Prevention, TLS 1.2, TLS 1.3, Perfect Forward Secrecy, ECDHE
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [12, 32]

import os, re, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ReadOnlyAgentMetadataAudit",
        "Effect": "Allow",
        "Action": ["bedrock:ListAgents", "bedrock:GetAgent", "bedrock:ListKnowledgeBases"],
        "Resource": "*"
    }]
}
PII_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    re.compile(r"\b(?:\d[ -]*?){13,16}\b")
]

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_MISMATCH: {acct}")
    return acct

def scan_unencrypted_resource_names_for_pii(agent_client):
    verify_account_lock()
    violations = []
    try:
        paginator = agent_client.get_paginator("list_agents")
        for page in paginator.paginate():
            for ag in page.get("agentSummaries", []):
                name = ag.get("agentName", "")
                if any(pat.search(name) for pat in PII_PATTERNS):
                    violations.append({"agentId": ag["agentId"], "leakedName": name})
        return {"piiViolations": len(violations), "details": violations}
    except ClientError as err:
        raise RuntimeError(f"PII_SCAN_ERROR: {err.response['Error']['Code']}") from err

def verify_tls_pfs_cipher(tls_version, cipher_name):
    valid_tls = tls_version in ("TLSv1.2", "TLSv1.3")
    has_pfs = any(k in cipher_name.upper() for k in ("ECDHE", "DHE", "TLS_AES", "TLS_CHACHA20"))
    if not (valid_tls and has_pfs):
        raise ValueError(f"WEAK_TRANSPORT_SECURITY: {tls_version} / {cipher_name}")
    return {"tls": tls_version, "cipher": cipher_name, "pfsVerified": True}

def cleanup_resources():
    return {"status": "STATELESS_SCANNER_CLEAN"}

if __name__ == "__main__":
    print("PII & TLS Guard Ready:", verify_account_lock())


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
