# Topic: Enforce OpenAI Watermark Header and Randomized XML Guardrail Input Tagging
# Keywords/Synonyms: x-openai-watermark, Watermarking, Dynamic XML Tag Suffix, Prompt Injection Defense
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [36, 37, 45, 55]

import os, json, secrets, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "InvokeTaggedAndWatermarkedModels",
        "Effect": "Allow",
        "Action": ["bedrock:InvokeModel", "bedrock:ApplyGuardrail"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED_ACCOUNT: {acct}")
    return acct

def build_watermark_headers(endpoint_type="bedrock-runtime", region="us-east-1"):
    if endpoint_type != "bedrock-runtime" or "gov" in region.lower():
        raise ValueError("UNSUPPORTED_WATERMARK_TARGET: x-openai-watermark requires commercial bedrock-runtime.")
    return {"x-openai-watermark": "true"}

def wrap_untrusted_input_with_random_xml_tag(user_prompt):
    verify_account_lock()
    suffix = secrets.token_hex(8)
    tag = f"amazon-bedrock-guardrails-guardContent_{suffix}"
    if f"</{tag}>" in user_prompt:
        raise ValueError("PROMPT_INJECTION_DETECTED: Tag escape attempt.")
    return {"tagSuffix": suffix, "taggedPrompt": f"<{tag}>{user_prompt}</{tag}>"}

def invoke_tagged_model(runtime_client, model_id, gr_id, gr_ver, system_prompt, user_prompt):
    wrapped = wrap_untrusted_input_with_random_xml_tag(user_prompt)
    payload = {
        "prompt": f"{system_prompt}\n{wrapped['taggedPrompt']}",
        "amazon-bedrock-guardrailConfig": {"tagSuffix": wrapped["tagSuffix"]}
    }
    try:
        resp = runtime_client.invoke_model(
            modelId=model_id, body=json.dumps(payload),
            guardrailIdentifier=gr_id, guardrailVersion=str(gr_ver)
        )
        return {"status": "INVOKED", "tagSuffix": wrapped["tagSuffix"], "raw": resp.get("body")}
    except ClientError as err:
        raise RuntimeError(f"TAGGED_INVOKE_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources():
    return {"status": "STATELESS_TAGGER_CLEAN"}

if __name__ == "__main__":
    print("Watermark & XML Tag Guard Ready:", verify_account_lock())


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
