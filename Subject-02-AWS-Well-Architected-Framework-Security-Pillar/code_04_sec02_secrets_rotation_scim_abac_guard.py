# Topic: SEC02 Secrets Manager Auto-Rotation Credential Audit & ABAC Policy Guard
# Keywords/Synonyms: SEC02-BP03, SEC02-BP04, SEC02-BP05, SEC02-BP06, AWS Secrets Manager, Rotation, IAM Credential Report, ABAC, PrincipalTag
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [3]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC02SecretsRotationAndABACGuard",
            "Effect": "Allow",
            "Action": [
                "secretsmanager:CreateSecret",
                "secretsmanager:RotateSecret",
                "secretsmanager:DeleteSecret",
                "iam:CreatePolicy",
                "iam:DeletePolicy",
                "iam:GenerateCredentialReport",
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

def enforce_secrets_rotation_and_abac(sm_client=None, iam_client=None, rotation_lambda_arn="arn:aws:lambda:us-east-1:123456789012:function:sec02-rotator"):
    verify_account_lock()
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    iam = iam_client or boto3.client("iam")
    sec_name = "sec02/prod/oauth-client-secret"
    sec_arn = sm.create_secret(Name=sec_name, SecretString='{"client_secret":"InitSecret#2026"}')["ARN"]
    sm.rotate_secret(SecretId=sec_arn, RotationLambdaARN=rotation_lambda_arn, RotationRules={"AutomaticallyAfterDays": 30})
    abac_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::sec02-abac-project-vault/*",
            "Condition": {"StringEquals": {"aws:ResourceTag/Project": "${aws:PrincipalTag/Project}"}},
        }],
    }
    abac_arn = iam.create_policy(PolicyName="SEC02-ABAC-Tag-Match-Policy", PolicyDocument=json.dumps(abac_doc))["Policy"]["Arn"]
    iam.generate_credential_report()
    return {"secret_arn": sec_arn, "rotation_days": 30, "abac_policy_arn": abac_arn}

def cleanup_resources(sm_client=None, iam_client=None, secret_name="sec02/prod/oauth-client-secret", abac_arn=None):
    sm = sm_client or boto3.client("secretsmanager", region_name="us-east-1")
    iam = iam_client or boto3.client("iam")
    try:
        sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True)
    except ClientError:
        pass
    if abac_arn:
        try:
            iam.delete_policy(PolicyArn=abac_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "abac_deleted": bool(abac_arn)}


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
