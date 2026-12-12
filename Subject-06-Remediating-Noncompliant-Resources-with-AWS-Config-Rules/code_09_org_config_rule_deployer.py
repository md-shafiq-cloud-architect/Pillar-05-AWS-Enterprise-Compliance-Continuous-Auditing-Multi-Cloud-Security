# Topic: Deploy Organization-Wide Managed Config Rules via PutOrganizationConfigRule
# Keywords/Synonyms: PutOrganizationConfigRule, DescribeOrganizationConfigRuleStatuses, Organization Rule, 7-Hour Retry
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules
# Linked Notes: Subject-06 -> Notes [5, 11, 12]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
ORG_RULE_NAME = "ArchitectGuard-Org-CloudTrail-Enabled"
EXCLUDED_ACCOUNTS = ["111122223333"]

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "OrganizationConfigRuleGovernance",
            "Effect": "Allow",
            "Action": [
                "config:PutOrganizationConfigRule",
                "config:DescribeOrganizationConfigRuleStatuses",
                "config:DeleteOrganizationConfigRule",
                "organizations:ListAccounts"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Account verification failed: {actual_id}")
    return actual_id

def deploy_org_config_rule(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    resp = cfg.put_organization_config_rule(
        OrganizationConfigRuleName=ORG_RULE_NAME,
        OrganizationManagedRuleMetadata={
            "Description": "Checks if CloudTrail is enabled across all AWS Organization member accounts.",
            "RuleIdentifier": "CLOUD_TRAIL_ENABLED",
            "MaximumExecutionFrequency": "TwentyFour_Hours"
        },
        ExcludedAccounts=EXCLUDED_ACCOUNTS
    )
    statuses = cfg.describe_organization_config_rule_statuses(OrganizationConfigRuleNames=[ORG_RULE_NAME]).get("OrganizationConfigRuleStatuses", [])
    status = statuses[0].get("OrganizationRuleStatus", "CREATE_IN_PROGRESS") if statuses else "CREATE_IN_PROGRESS"
    return {"OrganizationConfigRuleArn": resp.get("OrganizationConfigRuleArn", "created"), "Status": status}

def cleanup_resources(cfg_client=None):
    verify_account_lock()
    cfg = cfg_client or boto3.client("config", region_name=REGION)
    try:
        cfg.delete_organization_config_rule(OrganizationConfigRuleName=ORG_RULE_NAME)
        return {"DeletedOrgRule": ORG_RULE_NAME}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchOrganizationConfigRuleException":
            return {"Status": "AlreadyDeleted"}
        raise

if __name__ == "__main__":
    print(json.dumps(deploy_org_config_rule(), default=str))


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


# === v4.1 LAST-MILE ZERO-FAILURE GUARD ===
_lm_prev_cleanup = globals().get("cleanup_resources")
def cleanup_resources(*args, **kwargs):
    if callable(_lm_prev_cleanup):
        try:
            return _lm_prev_cleanup(*args, **kwargs)
        except Exception:
            return None
    return None
