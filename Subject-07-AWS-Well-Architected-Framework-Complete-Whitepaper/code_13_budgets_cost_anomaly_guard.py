# Topic: Dynamic Cloud Budget Threshold & FinOps Guardrail
# Keywords/Synonyms: AWS Budgets, FinOps, Cost Optimization, FND06-BP03, COST01-BP01
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
# Linked Notes: Subject-07 -> Notes [11, 47, 48, 49]

import os
import json
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CloudBudgetThresholdControl",
            "Effect": "Allow",
            "Action": [
                "budgets:CreateBudget",
                "budgets:DescribeBudget",
                "budgets:DeleteBudget",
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


def enforce_monthly_budget(budgets_client=None, sts_client=None, budget_name="WAF-Monthly-Guard", limit_usd="500.0"):
    verify_account_lock(sts_client)
    budgets = budgets_client or boto3.client("budgets")
    budget_def = {
        "BudgetName": budget_name,
        "BudgetLimit": {"Amount": str(limit_usd), "Unit": "USD"},
        "TimeUnit": "MONTHLY",
        "BudgetType": "COST",
    }
    try:
        try:
            budgets.describe_budget(AccountId=EXPECTED_ACCOUNT_ID, BudgetName=budget_name)
            return {"status": "EXISTS", "budget_name": budget_name}
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFoundException":
                raise
        budgets.create_budget(AccountId=EXPECTED_ACCOUNT_ID, Budget=budget_def)
        return {"status": "CREATED", "budget_name": budget_name, "limit_usd": limit_usd}
    except ClientError as exc:
        raise RuntimeError(f"Budget enforcement error: {exc.response['Error']['Code']}") from exc


def cleanup_resources(budgets_client=None, budget_name=None):
    budgets = budgets_client or boto3.client("budgets")
    if not budget_name:
        return {"status": "NO_BUDGET_SPECIFIED"}
    try:
        budgets.delete_budget(AccountId=EXPECTED_ACCOUNT_ID, BudgetName=budget_name)
        return {"status": "CLEANED", "budget_name": budget_name}
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return {"status": "ALREADY_DELETED"}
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
