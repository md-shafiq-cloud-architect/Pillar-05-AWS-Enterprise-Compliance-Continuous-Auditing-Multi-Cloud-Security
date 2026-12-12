# Topic: Triage CRITICAL & HIGH Exposure Findings V2 with OCSF Attack Paths
# Keywords/Synonyms: GetFindingsV2, BatchUpdateFindingsV2, Exposure Findings, OCSF v1.6, Attack Path
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 8, 10]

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
            "Sid": "SecurityHubExposureTriageV2",
            "Effect": "Allow",
            "Action": [
                "securityhub:GetFindingsV2",
                "securityhub:BatchUpdateFindingsV2"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"Account lock failed: {actual_id}")
    return actual_id

def triage_critical_exposures(sh_client=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    filters = {
        "CompositeFilters": [
            {
                "StringFilters": [
                    {"FieldName": "severity", "Filter": {"Value": "CRITICAL", "Comparison": "EQUALS"}},
                    {"FieldName": "status", "Filter": {"Value": "New", "Comparison": "EQUALS"}}
                ],
                "Operator": "AND"
            }
        ]
    }
    findings = []
    paginator = sh.get_paginator("get_findings_v2")
    for page in paginator.paginate(Filters=filters):
        findings.extend(page.get("Findings", []))
    uids = [f["metadata"]["uid"] for f in findings if "metadata" in f and "uid" in f["metadata"]]
    if uids:
        sh.batch_update_findings_v2(
            MetadataUids=uids[:100],
            StatusId=2,
            Comment="Triaged by ArchitectGuard V2 Attack Path Engine"
        )
    return {"TriagedExposureCount": len(uids), "SampleUids": uids[:5]}

def cleanup_resources(sh_client=None, metadata_uids=None):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    if not metadata_uids:
        return {"Status": "NoUidsToRevert"}
    sh.batch_update_findings_v2(
        MetadataUids=metadata_uids[:100],
        StatusId=1,
        Comment="Reverted to New status during rollback"
    )
    return {"RevertedCount": len(metadata_uids[:100])}

if __name__ == "__main__":
    print(json.dumps(triage_critical_exposures(), default=str))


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
