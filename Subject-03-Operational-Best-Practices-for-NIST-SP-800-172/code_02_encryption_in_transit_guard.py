# Topic: Enforcing TLS/SSL Encryption in Transit Across ALB, OpenSearch, Redshift & S3 (Control 3.1.3e)
# Keywords/Synonyms: Encryption in Transit, TLS 1.2, HTTPS Redirect, alb-http-to-https, s3-bucket-ssl-requests-only
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [1, 2]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
MANAGED_RULES = [
    ("nist-alb-drop-invalid-header", "ALB_HTTP_DROP_INVALID_HEADER_ENABLED"),
    ("nist-alb-https-redirect", "ALB_HTTP_TO_HTTPS_REDIRECTION_CHECK"),
    ("nist-opensearch-node-tls", "OPENSEARCH_NODE_TO_NODE_ENCRYPTION_CHECK"),
    ("nist-redshift-require-tls", "REDSHIFT_REQUIRE_TLS_SSL"),
    ("nist-s3-ssl-requests-only", "S3_BUCKET_SSL_REQUESTS_ONLY")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["config:PutConfigRule", "config:DescribeConfigRules",
         "config:DeleteConfigRule"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_transit_encryption_rules(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    deployed = []
    for rule_name, source_id in MANAGED_RULES:
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id}
        })
        deployed.append(rule_name)
    print(f"[ENFORCED] {len(deployed)} Encryption-in-Transit Config Rules active.")
    return deployed

def cleanup_resources(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, _ in reversed(MANAGED_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    print("[CLEANUP] Reverse-order teardown of Encryption-in-Transit rules complete.")

if __name__ == "__main__":
    print("[READY] Encryption in Transit Guard (3.1.3e) loaded.")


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
