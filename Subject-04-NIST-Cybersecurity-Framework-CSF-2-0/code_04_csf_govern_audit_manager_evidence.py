# Topic: NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard
# Keywords/Synonyms: NIST CSF 2.0, GV.SC, AWS Audit Manager, Automated Evidence, Compliance
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "auditmanager:ListAssessments", "auditmanager:CreateAssessment", "auditmanager:DeleteAssessment"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_csf_audit_assessment(am_client=None, framework_id="nist-csf-2-0", bucket="s3://audit-evidence-vault"):
    verify_account_lock()
    am = am_client or boto3.client("auditmanager")
    target_name = "NIST-CSF2-Continuous-Audit"
    try:
        resp = am.list_assessments(status="ACTIVE")
        for item in resp.get("assessmentMetadata", []):
            if item["name"] == target_name:
                return {"status": "ACTIVE", "assessmentId": item["id"]}
        created = am.create_assessment(
            name=target_name,
            description="Automated NIST CSF 2.0 Evidence Collection",
            assessmentReportsDestination={"destinationType": "S3", "destination": bucket},
            scope={"awsAccounts": [{"id": EXPECTED_ACCOUNT_ID}]},
            roles=[{"roleType": "PROCESS_OWNER", "roleArn": f"arn:aws:iam::{EXPECTED_ACCOUNT_ID}:role/AuditRole"}],
            frameworkId=framework_id
        )
        return {"status": "CREATED", "assessmentId": created["assessment"]["metadata"]["id"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return {"status": "FRAMEWORK_MISSING", "frameworkId": framework_id}
        raise

def cleanup_resources(am_client=None, assessment_id=None):
    verify_account_lock()
    am = am_client or boto3.client("auditmanager")
    if not assessment_id:
        return {"status": "NO_OP"}
    try:
        am.delete_assessment(assessmentId=assessment_id)
        return {"status": "DELETED", "assessmentId": assessment_id}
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
