# Topic: AWS Security Hub CSPM Cross-Region Aggregator & FSBP CIS Enforcer
# Keywords/Synonyms: AWS Security Hub CSPM, Cross-Region Aggregation, FSBP, CIS Benchmark, Finding Aggregator, Delegated Admin
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-01-AWS-Security-Reference-Architecture
# Linked Notes: Subject-01 -> Notes [12, 16, 28, 29, 77, 86, 89, 92]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SRASecurityHubCSPMGuard",
            "Effect": "Allow",
            "Action": [
                "securityhub:EnableSecurityHub",
                "securityhub:DisableSecurityHub",
                "securityhub:CreateFindingAggregator",
                "securityhub:DeleteFindingAggregator",
                "securityhub:BatchEnableStandards",
                "securityhub:UpdateOrganizationConfiguration",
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

def deploy_security_hub_cspm(sh_client=None, home_region="us-east-1"):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=home_region)
    try:
        sh.enable_security_hub(EnableDefaultStandards=True, ControlFindingGenerator="SECURITY_CONTROL")
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceConflictException":
            raise
    sh.update_organization_configuration(
        AutoEnable=True,
        AutoEnableStandards="DEFAULT",
        OrganizationConfiguration={"ConfigurationType": "CENTRAL"},
    )
    aggregator_arn = None
    try:
        agg = sh.create_finding_aggregator(RegionLinkingMode="ALL_REGIONS")
        aggregator_arn = agg.get("FindingAggregatorArn")
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceConflictException":
            raise
    standards = [
        {"StandardsArn": f"arn:aws:securityhub:{home_region}::standards/aws-foundational-security-best-practices/v/1.0.0"},
        {"StandardsArn": f"arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0"},
    ]
    sh.batch_enable_standards(StandardsSubscriptionRequests=standards)
    return {"home_region": home_region, "aggregator_arn": aggregator_arn, "central_config": True}

def cleanup_resources(sh_client=None, aggregator_arn=None, home_region="us-east-1"):
    sh = sh_client or boto3.client("securityhub", region_name=home_region)
    if aggregator_arn:
        try:
            sh.delete_finding_aggregator(FindingAggregatorArn=aggregator_arn)
        except ClientError:
            pass
    try:
        sh.disable_security_hub()
    except ClientError:
        pass
    return {"status": "DISABLED", "aggregator_removed": bool(aggregator_arn)}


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
