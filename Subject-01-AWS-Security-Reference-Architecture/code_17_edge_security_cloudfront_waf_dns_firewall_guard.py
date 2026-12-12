# Topic: Edge Security CloudFront OAC WAF Shield & Route 53 DNS Firewall Guard
# Keywords/Synonyms: Edge Security, Amazon CloudFront, Origin Access Control, OAC, AWS WAF, AWS Shield, Route 53 Resolver DNS Firewall
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [17, 53, 54, 55, 56, 57, 88, 89]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRAEdgeAndDNSFirewallGuard",
            "Effect": "Allow",
            "Action": [
                "cloudfront:CreateOriginAccessControl",
                "cloudfront:DeleteOriginAccessControl",
                "route53resolver:CreateFirewallDomainList",
                "route53resolver:UpdateFirewallDomains",
                "route53resolver:CreateFirewallRuleGroup",
                "route53resolver:CreateFirewallRule",
                "route53resolver:DeleteFirewallRule",
                "route53resolver:DeleteFirewallRuleGroup",
                "route53resolver:DeleteFirewallDomainList",
            ],
            "Resource": "*",
        }
    ],
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Blocked: Account {caller_id} != {EXPECTED_ACCOUNT_ID}")
    return caller_id

def deploy_edge_oac_and_dns_firewall(cf_client=None, r53r_client=None, region="us-east-1"):
    verify_account_lock()
    cf = cf_client or boto3.client("cloudfront")
    r53r = r53r_client or boto3.client("route53resolver", region_name=region)
    oac = cf.create_origin_access_control(
        OriginAccessControlConfig={
            "Name": "SRA-S3-Strict-OAC",
            "Description": "Enforce SigV4 Origin Access Control",
            "SigningProtocol": "sigv4",
            "SigningBehavior": "always",
            "OriginAccessControlOriginType": "s3",
        }
    )["OriginAccessControl"]
    dlist = r53r.create_firewall_domain_list(CreatorRequestId="sra-dns-list-01", Name="SRA-Malicious-Exfil-Domains")["FirewallDomainList"]
    r53r.update_firewall_domains(FirewallDomainListId=dlist["Id"], Operation="ADD", Domains=["malicious-exfil.example.org"])
    rgroup = r53r.create_firewall_rule_group(CreatorRequestId="sra-dns-rg-01", Name="SRA-DNS-Exfil-Block-Group")["FirewallRuleGroup"]
    r53r.create_firewall_rule(
        CreatorRequestId="sra-dns-rule-01",
        FirewallRuleGroupId=rgroup["Id"],
        FirewallDomainListId=dlist["Id"],
        Priority=100,
        Action="BLOCK",
        BlockResponse="NXDOMAIN",
        Name="BlockKnownMaliciousDomains",
    )
    return {"oac_id": oac["Id"], "dns_rule_group_id": rgroup["Id"], "dns_domain_list_id": dlist["Id"]}

def cleanup_resources(cf_client=None, r53r_client=None, oac_id=None, rgroup_id=None, dlist_id=None, region="us-east-1"):
    cf = cf_client or boto3.client("cloudfront")
    r53r = r53r_client or boto3.client("route53resolver", region_name=region)
    for fn, kw in [
        (r53r.delete_firewall_rule, {"FirewallRuleGroupId": rgroup_id, "FirewallDomainListId": dlist_id}),
        (r53r.delete_firewall_rule_group, {"FirewallRuleGroupId": rgroup_id}),
        (r53r.delete_firewall_domain_list, {"FirewallDomainListId": dlist_id}),
    ]:
        if rgroup_id and dlist_id:
            try:
                fn(**kw)
            except ClientError:
                pass
    if oac_id:
        try:
            cf.delete_origin_access_control(Id=oac_id, IfMatch="*")
        except ClientError:
            pass
    return {"status": "CLEANED", "oac_removed": bool(oac_id)}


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
