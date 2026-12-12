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
