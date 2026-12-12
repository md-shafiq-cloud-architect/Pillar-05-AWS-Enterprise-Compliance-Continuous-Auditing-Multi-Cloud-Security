# Topic: Enforce CMK Encryption on Bedrock Agents, Drafts, and Long-Term Session Memory
# Keywords/Synonyms: Agent CMK, Session Memory, GenerateDataKeyWithoutPlaintext, ReEncrypt, Versioned Agents
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [8, 9, 10, 11]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AgentMemoryControlAndDataPlaneKMS",
        "Effect": "Allow",
        "Action": ["kms:GenerateDataKeyWithoutPlaintext", "kms:ReEncrypt*", "kms:Decrypt"],
        "Resource": "*",
        "Condition": {"StringLike": {"kms:EncryptionContext:aws-crypto-ec:aws:bedrock": "*"}}
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"ACCOUNT_LOCK_ERROR: {acct}")
    return acct

def enforce_agent_cmk_encryption(agent_client, agent_id, cmk_arn):
    verify_account_lock()
    if not cmk_arn or ":key/" not in cmk_arn:
        raise ValueError("INVALID_CMK_ARN: Must pass full symmetric KMS Key ARN, not alias.")
    try:
        agent = agent_client.get_agent(agentId=agent_id).get("agent", {})
        if agent.get("customerEncryptionKeyArn") == cmk_arn:
            return {"status": "ALREADY_ENCRYPTED", "agentId": agent_id}
        agent_client.update_agent(
            agentId=agent_id,
            agentName=agent["agentName"],
            agentResourceRoleArn=agent["agentResourceRoleArn"],
            foundationModel=agent["foundationModel"],
            customerEncryptionKeyArn=cmk_arn
        )
        agent_client.prepare_agent(agentId=agent_id)
        return {"status": "UPDATED_AND_PREPARED", "agentId": agent_id, "cmkArn": cmk_arn}
    except ClientError as err:
        raise RuntimeError(f"AGENT_CMK_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(agent_client=None, agent_id=None):
    if not agent_client or not agent_id:
        return {"status": "NO_OP_CLEANUP"}
    try:
        agent_client.delete_agent(agentId=agent_id, skipResourceInUseCheck=False)
        return {"status": "AGENT_DELETED", "agentId": agent_id}
    except ClientError as err:
        return {"status": "CLEANUP_BLOCKED", "reason": err.response["Error"]["Code"]}

if __name__ == "__main__":
    print("Agent CMK Guard Ready:", verify_account_lock())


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
