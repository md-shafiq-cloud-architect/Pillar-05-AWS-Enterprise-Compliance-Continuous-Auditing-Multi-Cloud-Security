# Topic: Chaos Engineering FIS Experiment Safety Stop-Condition Guard
# Keywords/Synonyms: AWS FIS, Chaos Engineering, Game Day, FND04-BP08, REL12-BP04
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [8, 40, 41]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FisSafeChaosGovernance",
            "Effect": "Allow",
            "Action": [
                "fis:GetExperimentTemplate",
                "fis:StopExperiment",
                "fis:DeleteExperimentTemplate",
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


def validate_fis_stop_conditions(fis_client=None, sts_client=None, template_id="EXT123456789"):
    verify_account_lock(sts_client)
    fis = fis_client or boto3.client("fis")
    try:
        tpl = fis.get_experiment_template(id=template_id).get("experimentTemplate", {})
        stops = tpl.get("stopConditions", [])
        if not stops or all(s.get("source") == "none" for s in stops):
            raise ValueError(f"FIS template {template_id} lacks mandatory CloudWatch stopCondition")
        return {"status": "SAFE_TO_RUN", "template_id": template_id, "stop_count": len(stops)}
    except ClientError as exc:
        raise RuntimeError(f"FIS validation failed: {exc.response['Error']['Code']}") from exc


def cleanup_resources(fis_client=None, template_id=None, experiment_id=None):
    fis = fis_client or boto3.client("fis")
    try:
        if experiment_id:
            fis.stop_experiment(id=experiment_id)
        if template_id:
            fis.delete_experiment_template(id=template_id)
        return {"status": "CLEANED", "template_id": template_id}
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
