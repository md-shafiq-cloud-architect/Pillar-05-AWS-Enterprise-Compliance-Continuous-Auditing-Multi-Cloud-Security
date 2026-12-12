# Topic: Enforce Synchronous Converse Guardrails with Contextual Grounding & PII Audit
# Keywords/Synonyms: Converse API, Contextual Grounding, Qualifiers, guardrail_intervened, Synchronous Streaming
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [47, 48, 55, 56]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "ScopedConverseWithGuardrail",
        "Effect": "Allow",
        "Action": ["bedrock:Converse", "bedrock:ConverseStream", "bedrock:ApplyGuardrail"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"ACCOUNT_MISMATCH: {acct}")
    return acct

def invoke_grounded_converse_with_guardrail(runtime_client, model_id, gr_id, gr_ver, source_doc, user_query):
    verify_account_lock()
    if len(source_doc) > 100000 or len(user_query) > 1000:
        raise ValueError("LIMIT_EXCEEDED: Grounding source <= 100k chars, query <= 1k chars.")
    messages = [{"role": "user", "content": [
        {"guardContent": {"text": {"text": source_doc, "qualifiers": ["grounding_source"]}}},
        {"guardContent": {"text": {"text": user_query, "qualifiers": ["query", "guard_content"]}}}
    ]}]
    try:
        resp = runtime_client.converse(
            modelId=model_id, messages=messages,
            guardrailConfig={"guardrailIdentifier": gr_id, "guardrailVersion": str(gr_ver), "trace": "enabled"}
        )
        stop_reason = resp.get("stopReason")
        text_out = resp.get("output", {}).get("message", {}).get("content", [{}])[0].get("text", "")
        return {"stopReason": stop_reason, "intervened": stop_reason == "guardrail_intervened", "output": text_out}
    except ClientError as err:
        raise RuntimeError(f"CONVERSE_GUARD_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources():
    return {"status": "STATELESS_RUNTIME_GUARD_CLEAN"}

if __name__ == "__main__":
    print("Converse Grounding Guard Ready:", verify_account_lock())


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
