# Topic: Execute Resourceless InvokeGuardrailChecks API with Risk Threshold Blocking
# Keywords/Synonyms: InvokeGuardrailChecks, Resourceless Guardrail, Detect-Only Scoring, severityScore, confidenceScore
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [57]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ResourcelessGuardrailChecksScopedByIP",
        "Effect": "Allow",
        "Action": "bedrock:InvokeGuardrailChecks",
        "Resource": "*",
        "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_ERROR: {acct}")
    return acct

def evaluate_stateless_conversation(runtime_client, messages, max_risk_score=0.5):
    verify_account_lock()
    for msg in messages:
        if len(msg.get("content", [])) > 10:
            raise ValueError("API_LIMIT_EXCEEDED: Max 10 text blocks per message in InvokeGuardrailChecks.")
    try:
        resp = runtime_client.invoke_guardrail_checks(
            messages=messages,
            checks=["contentFilter", "promptAttack", "sensitiveInformation"]
        )
        results = resp.get("checkResults", {})
        flagged = []
        for check_name, data in results.items():
            score = max(data.get("severityScore", 0.0), data.get("confidenceScore", 0.0))
            if score >= max_risk_score:
                flagged.append({"check": check_name, "score": score})
        return {"blocked": len(flagged) > 0, "flaggedChecks": flagged}
    except ClientError as err:
        raise RuntimeError(f"INVOKE_CHECKS_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources():
    return {"status": "RESOURCELESS_CHECKER_CLEAN"}

if __name__ == "__main__":
    print("Stateless Guardrail Checker Ready:", verify_account_lock())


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
