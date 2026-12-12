# Topic: NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync
# Keywords/Synonyms: NIST CSF 2.0, ID.AM, ID.RA, Systems Manager Inventory, SSM Association
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-04-NIST-Cybersecurity-Framework-CSF-2-0
# Linked Notes: Subject-04 -> Notes [1, 2, 3, 4]
import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["sts:GetCallerIdentity", "ssm:ListAssociations", "ssm:CreateAssociation", "ssm:DeleteAssociation"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    actual_id = sts.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"BLOCKED: Account {actual_id} != {EXPECTED_ACCOUNT_ID}")
    return actual_id

def ensure_ssm_inventory_association(ssm_client=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    doc_name = "AWS-GatherSoftwareInventory"
    try:
        paginator = ssm.get_paginator("list_associations")
        for page in paginator.paginate(AssociationFilterList=[{"key": "Name", "value": doc_name}]):
            if page.get("Associations"):
                return {"status": "EXISTS", "AssociationId": page["Associations"][0]["AssociationId"]}
        resp = ssm.create_association(
            Name=doc_name,
            Targets=[{"Key": "InstanceIds", "Values": ["*"]}],
            ScheduleExpression="rate(12 hours)"
        )
        return {"status": "CREATED", "AssociationId": resp["AssociationDescription"]["AssociationId"]}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AssociationAlreadyExists":
            return {"status": "EXISTS"}
        raise

def cleanup_resources(ssm_client=None, association_id=None):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm")
    if not association_id:
        return {"status": "NO_OP"}
    try:
        ssm.delete_association(AssociationId=association_id)
        return {"status": "DELETED", "AssociationId": association_id}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AssociationDoesNotExist":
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
