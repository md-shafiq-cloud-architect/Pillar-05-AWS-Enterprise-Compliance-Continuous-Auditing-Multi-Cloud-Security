# Topic: AWS Firewall Manager & Network Security Manager Global Policy Enforcer
# Keywords/Synonyms: AWS Firewall Manager, AWS Network Security Manager, WAF Policy, Shield Advanced Policy, Automatic Remediation, Delegated Admin
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Reference-Architecture
# Linked Notes: Subject-05 -> Notes [16, 36, 45, 87, 90, 92]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAFirewallManagerGlobalPolicyGuard",
            "Effect": "Allow",
            "Action": [
                "fms:AssociateAdminAccount",
                "fms:DisassociateAdminAccount",
                "fms:PutPolicy",
                "fms:DeletePolicy",
                "fms:GetPolicy",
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

def deploy_global_waf_baseline_policy(fms_client=None, region="us-east-1"):
    verify_account_lock()
    fms = fms_client or boto3.client("fms", region_name=region)
    managed_service_data = {
        "type": "WAFV2",
        "preProcessRuleGroups": [{"managedRuleGroupIdentifier": {"vendorName": "AWS", "managedRuleGroupName": "AWSManagedRulesCommonRuleSet"}, "overrideAction": {"type": "NONE"}, "ruleGroupType": "ManagedRuleGroup"}],
        "postProcessRuleGroups": [],
        "defaultAction": {"type": "ALLOW"},
        "overrideCustomerWebACLAssociation": False,
        "loggingConfiguration": {"logDestinationConfigs": [f"arn:aws:s3:::aws-waf-logs-sra-{EXPECTED_ACCOUNT_ID}"]},
    }
    resp = fms.put_policy(
        Policy={
            "PolicyName": "SRA-Global-WAF-Baseline-Policy",
            "SecurityServicePolicyData": {
                "Type": "WAFV2",
                "ManagedServiceData": json.dumps(managed_service_data),
            },
            "ResourceType": "AWS::ElasticLoadBalancingV2::LoadBalancer",
            "ExcludeResourceTags": False,
            "RemediationEnabled": True,
        }
    )["Policy"]
    return {"policy_id": resp["PolicyId"], "policy_name": resp["PolicyName"], "auto_remediation": True}

def cleanup_resources(fms_client=None, policy_id=None, region="us-east-1"):
    fms = fms_client or boto3.client("fms", region_name=region)
    if policy_id:
        try:
            fms.delete_policy(PolicyId=policy_id, DeleteAllPolicyResources=True)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "policy_id": policy_id}
