# Topic: IAM 14-Char Password Policy & Secrets Manager Auto-Rotation Guard (Control 3.5.2e)
# Keywords/Synonyms: IAM Password Policy, 14 Characters, 90 Days Expiry, Secrets Manager Rotation, 3.5.2e
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [2]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
SECRET_RULES = [
    ("nist-secrets-rotation-enabled", "SECRETSMANAGER_ROTATION_ENABLED_CHECK"),
    ("nist-secrets-rotation-success", "SECRETSMANAGER_SCHEDULED_ROTATION_SUCCESS_CHECK")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["iam:UpdateAccountPasswordPolicy", "iam:DeleteAccountPasswordPolicy",
         "config:PutConfigRule", "config:DeleteConfigRule"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_credential_hygiene(iam_client=None, config_client=None):
    verify_account_lock()
    iam = iam_client or boto3.client("iam")
    cfg = config_client or boto3.client("config")
    iam.update_account_password_policy(
        MinimumPasswordLength=14, RequireSymbols=True, RequireNumbers=True,
        RequireUppercaseCharacters=True, RequireLowercaseCharacters=True,
        MaxPasswordAge=90, PasswordReusePrevention=24
    )
    for rule_name, source_id in SECRET_RULES:
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id}
        })
    print("[HARDENED] 14-char IAM Password Policy & Secrets Rotation rules enforced.")
    return True

def cleanup_resources(iam_client=None, config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    iam = iam_client or boto3.client("iam")
    for rule_name, _ in reversed(SECRET_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    try:
        iam.delete_account_password_policy()
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
    print("[CLEANUP] Secrets Config rules and custom password policy reset.")

if __name__ == "__main__":
    print("[READY] Credential & Secrets Rotation Guard (3.5.2e) loaded.")
