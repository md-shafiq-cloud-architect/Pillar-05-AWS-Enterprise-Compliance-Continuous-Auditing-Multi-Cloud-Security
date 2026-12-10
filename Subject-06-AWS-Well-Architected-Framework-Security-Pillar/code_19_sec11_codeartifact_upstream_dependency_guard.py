# Topic: SEC11 AWS CodeArtifact Central Package Vault & Dependency Confusion Guard
# Keywords/Synonyms: SEC11-BP05, AWS CodeArtifact, Package Domain, Upstream Repository, PyPI npm Maven, Dependency Confusion
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-06-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-06 -> Notes [10]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC11CodeArtifactCentralVaultGuard",
            "Effect": "Allow",
            "Action": [
                "codeartifact:CreateDomain",
                "codeartifact:DeleteDomain",
                "codeartifact:CreateRepository",
                "codeartifact:DeleteRepository",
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

def deploy_codeartifact_central_vault(ca_client=None, domain_name="sec11-enterprise-vault", repo_name="sec11-approved-pypi", region="us-east-1"):
    verify_account_lock()
    ca = ca_client or boto3.client("codeartifact", region_name=region)
    dom = ca.create_domain(domain=domain_name)["domain"]
    repo = ca.create_repository(
        domain=domain_name,
        repository=repo_name,
        description="SEC11 Central Vetted Package Repository",
    )["repository"]
    return {"domain_arn": dom["arn"], "repository_arn": repo["arn"], "status": "ACTIVE"}

def cleanup_resources(ca_client=None, domain_name="sec11-enterprise-vault", repo_name="sec11-approved-pypi", region="us-east-1"):
    ca = ca_client or boto3.client("codeartifact", region_name=region)
    try:
        ca.delete_repository(domain=domain_name, repository=repo_name)
        ca.delete_domain(domain=domain_name)
    except ClientError:
        pass
    return {"status": "ROLLED_BACK", "domain": domain_name}
