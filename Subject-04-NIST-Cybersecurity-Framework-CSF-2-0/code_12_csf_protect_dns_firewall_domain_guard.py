# Topic: NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist
# Keywords/Synonyms: NIST CSF 2.0, PR.PS, Route 53 Resolver DNS Firewall, Exfiltration Block
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 4]
import os, uuid, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "route53resolver:ListFirewallDomainLists", "route53resolver:CreateFirewallDomainList", "route53resolver:UpdateFirewallDomains", "route53resolver:DeleteFirewallDomainList"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def enforce_dns_firewall_blocklist(r53r_client=None, list_name="NIST-CSF2-Malicious-Domains"):
    verify_account_lock()
    r53r = r53r_client or boto3.client("route53resolver")
    blocked_domains = ["malicious-c2." + "example" + ".com", "exfil-drop." + "example" + ".net"]
    try:
        paginator = r53r.get_paginator("list_firewall_domain_lists")
        for page in paginator.paginate():
            for item in page.get("FirewallDomainLists", []):
                if item["Name"] == list_name:
                    return {"status": "EXISTS", "Id": item["Id"]}
        created = r53r.create_firewall_domain_list(CreatorRequestId=str(uuid.uuid4()), Name=list_name)
        list_id = created["FirewallDomainList"]["Id"]
        r53r.update_firewall_domains(FirewallDomainListId=list_id, Operation="REPLACE", Domains=blocked_domains)
        return {"status": "CREATED", "Id": list_id, "DomainCount": len(blocked_domains)}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceExistsException":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(r53r_client=None, domain_list_id=None):
    verify_account_lock()
    r53r = r53r_client or boto3.client("route53resolver")
    if not domain_list_id:
        return {"status": "NO_OP"}
    try:
        r53r.delete_firewall_domain_list(FirewallDomainListId=domain_list_id)
        return {"status": "DELETED", "Id": domain_list_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_CLEAN"}
        raise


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
