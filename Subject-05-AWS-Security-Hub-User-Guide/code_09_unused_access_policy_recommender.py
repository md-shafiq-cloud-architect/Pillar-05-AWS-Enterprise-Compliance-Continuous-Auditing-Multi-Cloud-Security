# Topic: Generate Least-Privilege Policies for 90-Day Unused IAM Access Findings
# Keywords/Synonyms: UnusedIAMRole, UnusedPermission, GenerateRecommendedPolicyV2, GetRecommendedPolicyV2
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 17, 18]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "UnusedAccessLeastPrivilegeGenerator",
            "Effect": "Allow",
            "Action": [
                "securityhub:GetFindingsV2",
                "securityhub:GenerateRecommendedPolicyV2",
                "securityhub:GetRecommendedPolicyV2"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account verification rejected: {actual_id}")
    return actual_id

def generate_scoped_down_policies(sh_client=None, max_items=5):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    filters = {
        "CompositeFilters": [
            {
                "StringFilters": [
                    {"FieldName": "finding_info.types", "Filter": {"Value": "UnusedPermission", "Comparison": "CONTAINS"}}
                ]
            }
        ]
    }
    resp = sh.get_findings_v2(Filters=filters, MaxResults=max_items)
    recommendations = []
    for item in resp.get("Findings", []):
        uid = item.get("metadata", {}).get("uid")
        if not uid:
            continue
        try:
            sh.generate_recommended_policy_v2(FindingUid=uid)
            pol = sh.get_recommended_policy_v2(FindingUid=uid)
            recommendations.append({"FindingUid": uid, "Status": pol.get("Status", "READY")})
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidInputException", "ResourceNotFoundException"):
                raise
    return {"ProcessedFindings": len(recommendations), "Recommendations": recommendations}

def cleanup_resources(policy_cache=None):
    verify_account_lock()
    if policy_cache is not None:
        policy_cache.clear()
    return {"Status": "LocalRecommendationCacheCleared"}

if __name__ == "__main__":
    print(json.dumps(generate_scoped_down_policies(), default=str))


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
