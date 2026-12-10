# Topic: NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard
# Keywords/Synonyms: NIST CSF 2.0, PR.PS, AWS Network Firewall, Perimeter Protection, Stateful Rules
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "network-firewall:ListFirewalls", "network-firewall:DescribeFirewall", "network-firewall:DeleteFirewall"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def verify_network_firewall_protection(nfw_client=None, firewall_name="nist-csf2-edge-fw"):
    verify_account_lock()
    nfw = nfw_client or boto3.client("network-firewall")
    try:
        paginator = nfw.get_paginator("list_firewalls")
        for page in paginator.paginate():
            for fw in page.get("Firewalls", []):
                if fw["FirewallName"] == firewall_name:
                    desc = nfw.describe_firewall(FirewallName=firewall_name)
                    state = desc.get("FirewallStatus", {}).get("Status", "UNKNOWN")
                    return {"status": "VERIFIED", "FirewallArn": fw["FirewallArn"], "State": state}
        return {"status": "NON_COMPLIANT", "reason": f"Firewall {firewall_name} missing"}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "NON_COMPLIANT"}
        raise

def cleanup_resources(nfw_client=None, firewall_name=None):
    verify_account_lock()
    nfw = nfw_client or boto3.client("network-firewall")
    if not firewall_name:
        return {"status": "READ_ONLY_NO_OP"}
    try:
        nfw.delete_firewall(FirewallName=firewall_name)
        return {"status": "DELETING", "FirewallName": firewall_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_CLEAN"}
        raise
