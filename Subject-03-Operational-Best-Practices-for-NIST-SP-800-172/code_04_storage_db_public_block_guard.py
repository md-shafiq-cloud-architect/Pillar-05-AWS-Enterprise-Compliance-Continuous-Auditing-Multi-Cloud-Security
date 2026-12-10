# Topic: S3 Account-Level Public Access Block & Database Isolation Guard (Controls 3.1.3e & 3.13.4e)
# Keywords/Synonyms: S3 Public Access Block, RDS Public Access, EBS Snapshot Public, Redshift VPC Routing
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
STORAGE_DB_RULES = [
    ("nist-rds-no-public-access", "RDS_INSTANCE_PUBLIC_ACCESS_CHECK"),
    ("nist-rds-snapshots-no-public", "RDS_SNAPSHOTS_PUBLIC_PROHIBITED"),
    ("nist-ebs-snapshot-no-public", "EBS_SNAPSHOT_PUBLIC_RESTORABLE_CHECK"),
    ("nist-redshift-enhanced-vpc", "REDSHIFT_ENHANCED_VPC_ROUTING_ENABLED")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["s3:PutAccountPublicAccessBlock", "s3:GetAccountPublicAccessBlock",
         "s3:DeleteAccountPublicAccessBlock", "config:PutConfigRule", "config:DeleteConfigRule"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def lock_storage_and_databases(s3control_client=None, config_client=None):
    verify_account_lock()
    s3c = s3control_client or boto3.client("s3control")
    cfg = config_client or boto3.client("config")
    s3c.put_public_access_block(
        AccountId=EXPECTED_ACCOUNT_ID,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True
        }
    )
    for rule_name, source_id in STORAGE_DB_RULES:
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id}
        })
    print("[LOCKED] Account-level S3 Public Block & 4 DB/Storage isolation rules enabled.")
    return True

def cleanup_resources(s3control_client=None, config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    s3c = s3control_client or boto3.client("s3control")
    for rule_name, _ in reversed(STORAGE_DB_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    s3c.delete_public_access_block(AccountId=EXPECTED_ACCOUNT_ID)
    print("[CLEANUP] Storage & DB isolation rules and S3 block reset.")

if __name__ == "__main__":
    print("[READY] Storage & Database Public Block Guard loaded.")
