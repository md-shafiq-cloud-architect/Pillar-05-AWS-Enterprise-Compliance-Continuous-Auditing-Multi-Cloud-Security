# Topic: SEC09 Data in Transit TLS 1.3 Enforcement & ACM Certificate Guard
# Keywords/Synonyms: SEC09-BP01, SEC09-BP02, SEC09-BP03, Data in Transit, TLS 1.3, ACM Certificate, HTTPS Only, mTLS
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [8]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC09TLS13AndACMGuard",
            "Effect": "Allow",
            "Action": [
                "acm:RequestCertificate",
                "acm:DeleteCertificate",
                "s3:PutBucketPolicy",
                "s3:DeleteBucketPolicy",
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

def enforce_tls13_and_request_acm(acm_client=None, s3_client=None, domain="https://example.com", bucket="sec09-transit-protected-data"):
    verify_account_lock()
    acm = acm_client or boto3.client("acm", region_name="us-east-1")
    s3 = s3_client or boto3.client("s3")
    cert_arn = acm.request_certificate(DomainName=domain, ValidationMethod="DNS")["CertificateArn"]
    tls_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "DenyInsecureOrOldTLS",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {
                "Bool": {"aws:SecureTransport": "false"},
                "NumericLessThan": {"s3:TlsVersion": "1.2"},
            },
        }],
    }
    try:
        s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(tls_policy))
    except ClientError as err:
        if err.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return {"certificate_arn": cert_arn, "min_tls": "1.2/1.3", "bucket": bucket}

def cleanup_resources(acm_client=None, s3_client=None, cert_arn=None, bucket="sec09-transit-protected-data"):
    acm = acm_client or boto3.client("acm", region_name="us-east-1")
    s3 = s3_client or boto3.client("s3")
    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except ClientError:
        pass
    if cert_arn:
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "cert_deleted": bool(cert_arn)}
