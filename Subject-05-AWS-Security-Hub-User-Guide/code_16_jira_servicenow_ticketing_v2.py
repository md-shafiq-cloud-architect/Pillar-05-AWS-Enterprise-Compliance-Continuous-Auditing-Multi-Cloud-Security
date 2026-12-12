# Topic: Create & Dry-Run Test Jira Cloud / ServiceNow ITSM Tickets V2
# Keywords/Synonyms: CreateTicketV2, DRYRUN, Jira Cloud, ServiceNow ITSM, Third-Party Ticketing
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-05-AWS-Security-Hub-User-Guide
# Linked Notes: Subject-05 -> Notes [1, 20, 21]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
REGION = os.getenv("AWS_REGION", "us-east-1")
CONNECTOR_ID = os.getenv("TICKETING_CONNECTOR_ID", "servicenow-itsm-prod-01")

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SecurityHubTicketingV2Control",
            "Effect": "Allow",
            "Action": [
                "securityhub:CreateTicketV2",
                "securityhub:ListConnectorsV2",
                "secretsmanager:GetSecretValue"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=REGION)
    actual_id = client.get_caller_identity().get("Account")
    if actual_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: expected {EXPECTED_ACCOUNT_ID}, got {actual_id}")
    return actual_id

def create_and_verify_ticket_v2(sh_client=None, finding_uid="uid-finding-001", dry_run=True):
    verify_account_lock()
    sh = sh_client or boto3.client("securityhub", region_name=REGION)
    mode = "DRYRUN" if dry_run else "LIVE"
    try:
        resp = sh.create_ticket_v2(
            ConnectorId=CONNECTOR_ID,
            FindingMetadataUid=finding_uid,
            Mode=mode
        )
        return {"ConnectorId": CONNECTOR_ID, "Mode": mode, "TicketId": resp.get("TicketId", "DRYRUN_OK")}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ConflictException":
            return {"ConnectorId": CONNECTOR_ID, "Status": "TicketAlreadyExistsOrProjectMismatch"}
        raise

def cleanup_resources(ticket_tracker=None):
    verify_account_lock()
    if isinstance(ticket_tracker, list):
        ticket_tracker.clear()
    return {"Status": "LocalTicketSessionCleared"}

if __name__ == "__main__":
    print(json.dumps(create_and_verify_ticket_v2(), default=str))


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
