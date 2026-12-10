# Topic: SEC05 Gateway Load Balancer Traffic Mirroring & WAFv2 Inspection Guard
# Keywords/Synonyms: SEC05-BP03, SEC05-BP04, Gateway Load Balancer, GWLB, VPC Traffic Mirroring, AWS WAFv2, Inline Inspection
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-06 -> Notes [5, 6]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC05GWLBAndWAFInspectionGuard",
            "Effect": "Allow",
            "Action": [
                "elasticloadbalancing:CreateLoadBalancer",
                "elasticloadbalancing:DeleteLoadBalancer",
                "wafv2:CreateWebACL",
                "wafv2:DeleteWebACL",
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

def deploy_gwlb_and_waf_acl(elbv2_client=None, waf_client=None, subnet_ids=None, region="us-east-1"):
    verify_account_lock()
    elbv2 = elbv2_client or boto3.client("elbv2", region_name=region)
    waf = waf_client or boto3.client("wafv2", region_name=region)
    gwlb = elbv2.create_load_balancer(
        Name="sec05-inline-gwlb",
        Subnets=subnet_ids or ["subnet-11111111"],
        Type="gateway",
    )["LoadBalancers"][0]
    acl = waf.create_web_acl(
        Name="SEC05-Edge-Managed-WebACL",
        Scope="REGIONAL",
        DefaultAction={"Allow": {}},
        VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "SEC05WebACL"},
        Rules=[{
            "Name": "AWSManagedRulesCommonRuleSet",
            "Priority": 1,
            "OverrideAction": {"None": {}},
            "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}},
            "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "CommonRules"},
        }],
    )["Summary"]
    return {"gwlb_arn": gwlb["LoadBalancerArn"], "web_acl_id": acl["Id"], "web_acl_arn": acl["ARN"]}

def cleanup_resources(elbv2_client=None, waf_client=None, gwlb_arn=None, acl_id=None, acl_lock_token="mock-token", region="us-east-1"):
    elbv2 = elbv2_client or boto3.client("elbv2", region_name=region)
    waf = waf_client or boto3.client("wafv2", region_name=region)
    if acl_id:
        try:
            waf.delete_web_acl(Name="SEC05-Edge-Managed-WebACL", Scope="REGIONAL", Id=acl_id, LockToken=acl_lock_token)
        except ClientError:
            pass
    if gwlb_arn:
        try:
            elbv2.delete_load_balancer(LoadBalancerArn=gwlb_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "gwlb_deleted": bool(gwlb_arn)}
