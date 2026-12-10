# Topic: Well-Architected Custom Lens & Workload Governance
# Keywords/Synonyms: Well-Architected Tool, Custom Lens, HRI, Governance, Cloud Foundations
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [1, 18, 53, 57]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "WellArchitectedLensReadOnlyAudit",
            "Effect": "Allow",
            "Action": [
                "wellarchitected:ListWorkloads",
                "wellarchitected:GetWorkload",
                "wellarchitected:ListLensReviews",
                "wellarchitected:TagResource",
                "wellarchitected:UntagResource",
            ],
            "Resource": "*",
        }
    ],
}


def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock blocked execution: {actual_id}")
    return True


def audit_well_architected_workloads(wa_client=None, sts_client=None):
    verify_account_lock(sts_client)
    wa = wa_client or boto3.client("wellarchitected")
    high_risk_findings = []
    try:
        paginator = wa.get_paginator("list_workloads")
        for page in paginator.paginate():
            for summary in page.get("WorkloadSummaries", []):
                wl_id = summary["WorkloadId"]
                risk_counts = summary.get("RiskCounts", {})
                if risk_counts.get("HIGH", 0) > 0:
                    high_risk_findings.append(
                        {"WorkloadId": wl_id, "HighRisks": risk_counts["HIGH"]}
                    )
        return {"status": "AUDITED", "high_risk_workloads": high_risk_findings}
    except ClientError as exc:
        raise RuntimeError(
            f"Well-Architected audit error: {exc.response['Error']['Code']}"
        ) from exc


def cleanup_resources(wa_client=None, workload_arn=None, tag_keys=None):
    wa = wa_client or boto3.client("wellarchitected")
    if not workload_arn or not tag_keys:
        return {"status": "NO_CLEANUP_TARGET"}
    try:
        wa.untag_resource(WorkloadArn=workload_arn, TagKeys=tag_keys)
        return {"status": "CLEANED", "workload_arn": workload_arn}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "ALREADY_CLEAN"}
        raise
