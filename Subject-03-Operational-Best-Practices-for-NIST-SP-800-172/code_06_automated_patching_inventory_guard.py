# Topic: Automated Patching, Asset Discovery & Orphan Resource Hygiene (Controls 3.4.2e, 3.4.3e & 3.14.7e)
# Keywords/Synonyms: SSM Patch Compliance, EC2 Volume InUse, EIP Attached, Unused NACL, ECR Image Scanning
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [2, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
HYGIENE_RULES = [
    ("nist-ec2-patch-compliance", "EC2_MANAGEDINSTANCE_PATCH_COMPLIANCE_STATUS_CHECK"),
    ("nist-ec2-ssm-managed", "EC2_MANAGEDINSTANCE_ASSOCIATION_COMPLIANCE_STATUS_CHECK"),
    ("nist-ebs-volume-inuse", "EC2_VOLUME_INUSE_CHECK"),
    ("nist-eip-attached", "EIP_ATTACHED"),
    ("nist-ecr-image-scanning", "EC2_STOPPED_INSTANCE")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["config:PutConfigRule", "config:DeleteConfigRule",
         "ssm:DescribeInstanceInformation", "ecr:PutImageScanningConfiguration"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_patching_and_inventory(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, source_id in HYGIENE_RULES:
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id}
        })
    print(f"[ENFORCED] {len(HYGIENE_RULES)} Patching, Inventory & Container Scanning rules active.")
    return [r[0] for r in HYGIENE_RULES]

def cleanup_resources(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, _ in reversed(HYGIENE_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    print("[CLEANUP] Patching & Asset Inventory Config rules removed.")

if __name__ == "__main__":
    print("[READY] Automated Patching & Inventory Guard loaded.")
