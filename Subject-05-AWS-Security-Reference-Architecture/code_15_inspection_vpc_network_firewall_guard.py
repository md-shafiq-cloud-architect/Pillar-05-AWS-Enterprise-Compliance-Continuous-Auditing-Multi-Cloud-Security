# Topic: Centralized Inspection VPC & AWS Network Firewall Guard
# Keywords/Synonyms: Inspection VPC, AWS Network Firewall, Next Generation Policy, IDS IPS, Transit Gateway, Network Account
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Reference-Architecture
# Linked Notes: Subject-05 -> Notes [13, 17, 45, 49, 50, 58, 89]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRANetworkFirewallInspectionGuard",
            "Effect": "Allow",
            "Action": [
                "network-firewall:CreateFirewallPolicy",
                "network-firewall:CreateFirewall",
                "network-firewall:DeleteFirewall",
                "network-firewall:DeleteFirewallPolicy",
                "network-firewall:DescribeFirewall",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_inspection_network_firewall(nfw_client=None, vpc_id="vpc-12345678", subnet_id="subnet-12345678", region="us-east-1"):
    verify_account_lock()
    nfw = nfw_client or boto3.client("network-firewall", region_name=region)
    pol_name = "SRA-Inspection-NFW-Policy"
    fw_name = "SRA-Central-Inspection-Firewall"
    pol_arn = nfw.create_firewall_policy(
        FirewallPolicyName=pol_name,
        FirewallPolicy={
            "StatelessDefaultActions": ["aws:forward_to_sfe"],
            "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
            "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"},
        },
    )["FirewallPolicyResponse"]["FirewallPolicyArn"]
    fw_resp = nfw.create_firewall(
        FirewallName=fw_name,
        FirewallPolicyArn=pol_arn,
        VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": subnet_id}],
        DeleteProtection=False,
    )["Firewall"]
    return {"firewall_name": fw_name, "firewall_arn": fw_resp["FirewallArn"], "policy_arn": pol_arn}

def cleanup_resources(nfw_client=None, region="us-east-1"):
    nfw = nfw_client or boto3.client("network-firewall", region_name=region)
    try:
        nfw.delete_firewall(FirewallName="SRA-Central-Inspection-Firewall")
    except ClientError:
        pass
    try:
        nfw.delete_firewall_policy(FirewallPolicyName="SRA-Inspection-NFW-Policy")
    except ClientError:
        pass
    return {"status": "ROLLED_BACK", "firewall": "SRA-Central-Inspection-Firewall"}
