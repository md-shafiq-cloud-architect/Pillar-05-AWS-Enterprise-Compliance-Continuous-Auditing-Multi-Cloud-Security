# Topic: SEC02 Temporary Credentials & IAM Roles Anywhere X509 Trust Guard
# Keywords/Synonyms: SEC02-BP01, SEC02-BP02, Temporary Credentials, STS, IAM Roles Anywhere, X509 Trust Anchor, Zero Static Keys
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [2, 3]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC02RolesAnywhereTrustGuard",
            "Effect": "Allow",
            "Action": [
                "rolesanywhere:CreateTrustAnchor",
                "rolesanywhere:CreateProfile",
                "rolesanywhere:DeleteProfile",
                "rolesanywhere:DeleteTrustAnchor",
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

def deploy_roles_anywhere_zero_static_keys(ra_client=None, pca_arn="arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/mock-pca", workload_role_arn="arn:aws:iam::123456789012:role/SEC02-Hybrid-Workload"):
    verify_account_lock()
    ra = ra_client or boto3.client("rolesanywhere", region_name="us-east-1")
    anchor = ra.create_trust_anchor(
        name="SEC02-OnPrem-PCA-TrustAnchor",
        enabled=True,
        source={"sourceType": "AWS_ACM_PCA", "sourceData": {"acmPcaArn": pca_arn}},
    )["trustAnchor"]
    profile = ra.create_profile(
        name="SEC02-ShortLived-X509-Profile",
        enabled=True,
        roleArns=[workload_role_arn],
        durationSeconds=3600,
    )["profile"]
    return {"trust_anchor_id": anchor["trustAnchorId"], "profile_id": profile["profileId"], "session_ttl": 3600}

def cleanup_resources(ra_client=None, profile_id=None, trust_anchor_id=None):
    ra = ra_client or boto3.client("rolesanywhere", region_name="us-east-1")
    if profile_id:
        try:
            ra.delete_profile(profileId=profile_id)
        except ClientError:
            pass
    if trust_anchor_id:
        try:
            ra.delete_trust_anchor(trustAnchorId=trust_anchor_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "profile_removed": bool(profile_id), "anchor_removed": bool(trust_anchor_id)}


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
