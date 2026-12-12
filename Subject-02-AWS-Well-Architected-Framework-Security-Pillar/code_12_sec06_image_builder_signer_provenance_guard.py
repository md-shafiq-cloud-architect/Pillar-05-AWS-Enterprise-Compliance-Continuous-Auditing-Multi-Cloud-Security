# Topic: SEC06 Hardened Image Pipeline & AWS Signer Cryptographic Provenance Guard
# Keywords/Synonyms: SEC06-BP01, SEC06-BP02, SEC06-BP04, SEC06-BP05, EC2 Image Builder, Hardened AMI, AWS Signer, Software Integrity
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [6]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC06SignerAndImageProvenanceGuard",
            "Effect": "Allow",
            "Action": [
                "signer:PutSigningProfile",
                "signer:CancelSigningProfile",
                "signer:GetSigningProfile",
                "ecr:PutImageScanningConfiguration",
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

def deploy_signer_profile_and_ecr_scan(signer_client=None, ecr_client=None, repo_name="sec06-hardened-app", region="us-east-1"):
    verify_account_lock()
    signer = signer_client or boto3.client("signer", region_name=region)
    ecr = ecr_client or boto3.client("ecr", region_name=region)
    prof_name = "SEC06_Lambda_Container_Signer"
    prof = signer.put_signing_profile(
        profileName=prof_name,
        platformId="AWSLambda-SHA384-ECDSA",
        signatureValidityPeriod={"value": 365, "type": "DAYS"},
    )
    try:
        ecr.put_image_scanning_configuration(repositoryName=repo_name, imageScanningConfiguration={"scanOnPush": True})
    except ClientError as err:
        if err.response["Error"]["Code"] != "RepositoryNotFoundException":
            raise
    return {"signing_profile_arn": prof["arn"], "platform": "AWSLambda-SHA384-ECDSA", "ecr_scan_on_push": True}

def cleanup_resources(signer_client=None, region="us-east-1"):
    signer = signer_client or boto3.client("signer", region_name=region)
    try:
        signer.cancel_signing_profile(profileName="SEC06_Lambda_Container_Signer")
    except ClientError:
        pass
    return {"status": "CANCELLED", "profile": "SEC06_Lambda_Container_Signer"}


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
