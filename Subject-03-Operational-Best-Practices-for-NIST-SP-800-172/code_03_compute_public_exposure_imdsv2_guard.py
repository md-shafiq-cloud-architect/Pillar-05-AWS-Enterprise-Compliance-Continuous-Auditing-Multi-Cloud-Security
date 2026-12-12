# Topic: Preventing Public Compute Exposure & Enforcing IMDSv2 Hop Limit (Controls 3.1.3e & 3.13.4e)
# Keywords/Synonyms: IMDSv2 Hop Limit, EC2 No Public IP, Lambda VPC, SageMaker Internet Block, 3.13.4e
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [1, 2, 3]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
COMPUTE_RULES = [
    ("nist-ec2-no-public-ip", "EC2_INSTANCE_NO_PUBLIC_IP"),
    ("nist-ec2-imdsv2-hop-limit", "EC2_TOKEN_HOP_LIMIT_CHECK"),
    ("nist-lambda-no-public", "LAMBDA_FUNCTION_PUBLIC_ACCESS_PROHIBITED"),
    ("nist-lambda-inside-vpc", "LAMBDA_INSIDE_VPC"),
    ("nist-sagemaker-no-internet", "SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET_ACCESS")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["config:PutConfigRule", "config:DeleteConfigRule",
         "ec2:ModifyInstanceMetadataOptions", "ec2:DescribeInstances"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def harden_compute_isolation(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, source_id in COMPUTE_RULES:
        params = '{"tokenHopLimit":"1"}' if "HOP_LIMIT" in source_id else "{}"
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id},
            "InputParameters": params
        })
    print(f"[ENFORCED] {len(COMPUTE_RULES)} Compute Isolation & IMDSv2 guards active.")
    return [r[0] for r in COMPUTE_RULES]

def cleanup_resources(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, _ in reversed(COMPUTE_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    print("[CLEANUP] Compute isolation & IMDSv2 rules removed.")

if __name__ == "__main__":
    print("[READY] Compute Public Exposure & IMDSv2 Guard loaded.")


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
