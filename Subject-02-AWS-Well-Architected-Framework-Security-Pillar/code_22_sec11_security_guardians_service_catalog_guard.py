# Topic: SEC11 Security Guardians Program & Service Catalog Approved Guardrails
# Keywords/Synonyms: SEC11-BP08, Security Guardians, Security Champions, AWS Service Catalog, Approved Reference Templates, Shift-Left
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-02-AWS-Well-Architected-Framework-Security-Pillar
# Linked Notes: Subject-02 -> Notes [11]

import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SEC11SecurityGuardiansCatalogGuard",
            "Effect": "Allow",
            "Action": [
                "servicecatalog:CreatePortfolio",
                "servicecatalog:DeletePortfolio",
                "servicecatalog:TagResource",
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

def deploy_security_guardians_portfolio(sc_client=None, guardian_lead="SecOps-Architecture-Guild", region="us-east-1"):
    verify_account_lock()
    sc = sc_client or boto3.client("servicecatalog", region_name=region)
    port = sc.create_portfolio(
        DisplayName="SEC11-Security-Guardians-Approved-Blueprints",
        ProviderName=guardian_lead,
        Description="Pre-vetted secure IaC reference architectures for workload teams",
        Tags=[{"Key": "Program", "Value": "SecurityGuardians"}, {"Key": "Pillar", "Value": "SEC11"}],
    )["PortfolioDetail"]
    return {"portfolio_id": port["Id"], "portfolio_arn": port["ARN"], "program": "SecurityGuardians"}

def cleanup_resources(sc_client=None, portfolio_id=None, region="us-east-1"):
    sc = sc_client or boto3.client("servicecatalog", region_name=region)
    if portfolio_id:
        try:
            sc.delete_portfolio(Id=portfolio_id)
        except ClientError:
            pass
    return {"status": "ROLLED_BACK", "portfolio_deleted": bool(portfolio_id)}
