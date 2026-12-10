# Topic: Network Isolation, Default SG Closure & Unrestricted IGW/Port Restriction Guard (Control 3.13.4e)
# Keywords/Synonyms: Default Security Group Closed, Restricted SSH, NACL SSH RDP, Unrestricted IGW Route
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
NETWORK_RULES = [
    ("nist-no-unrestricted-igw", "NO_UNRESTRICTED_ROUTE_TO_IGW"),
    ("nist-restricted-ssh", "INCOMING_SSH_DISABLED"),
    ("nist-restricted-common-ports", "RESTRICTED_INCOMING_TRAFFIC"),
    ("nist-vpc-default-sg-closed", "VPC_DEFAULT_SECURITY_GROUP_CLOSED"),
    ("nist-nacl-no-unrestricted-ssh-rdp", "NACL_NO_UNRESTRICTED_SSH_RDP")
]
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["config:PutConfigRule", "config:DeleteConfigRule",
         "ec2:DescribeSecurityGroups", "ec2:RevokeSecurityGroupIngress"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def enforce_network_perimeter(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, source_id in NETWORK_RULES:
        params = '{"blockedPort1":"20","blockedPort2":"21","blockedPort3":"3389","blockedPort4":"3306"}' if "TRAFFIC" in source_id else "{}"
        cfg.put_config_rule(ConfigRule={
            "ConfigRuleName": rule_name,
            "Source": {"Owner": "AWS", "SourceIdentifier": source_id},
            "InputParameters": params
        })
    print(f"[ENFORCED] {len(NETWORK_RULES)} Network Perimeter & Port Restriction rules active.")
    return [r[0] for r in NETWORK_RULES]

def cleanup_resources(config_client=None):
    verify_account_lock()
    cfg = config_client or boto3.client("config")
    for rule_name, _ in reversed(NETWORK_RULES):
        try:
            cfg.delete_config_rule(ConfigRuleName=rule_name)
        except ClientError as e:
            if e.response["Error"]["Code"] != "NoSuchConfigRuleException":
                raise
    print("[CLEANUP] Network boundary Config rules removed in reverse order.")

if __name__ == "__main__":
    print("[READY] Network Boundary & Port Restriction Guard loaded.")
