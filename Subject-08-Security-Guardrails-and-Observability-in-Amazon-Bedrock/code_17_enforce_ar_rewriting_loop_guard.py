# Topic: Enforce Runtime Automated Reasoning Verification and Bounded Rewriting Loop
# Keywords/Synonyms: AR Findings, Severity Precedence, Rewriting Loop, VALID, INVALID, TRANSLATION_AMBIGUOUS
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [40, 49, 52]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "InvokeAutomatedReasoningChecks",
        "Effect": "Allow",
        "Action": ["bedrock:ApplyGuardrail", "bedrock:InvokeAutomatedReasoningPolicy"],
        "Resource": "*"
    }]
}
SEVERITY_ORDER = ["tooComplex", "translationAmbiguous", "impossible", "invalid", "satisfiable", "valid", "noTranslations"]

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise RuntimeError(f"UNAUTHORIZED_ACCOUNT: {acct}")
    return acct

def evaluate_ar_severity(findings):
    if not findings:
        return "noTranslations"
    for sev in SEVERITY_ORDER:
        if any(sev in f for f in findings):
            return sev
    return "noTranslations"

def verify_and_rewrite_claim(runtime_client, gr_id, gr_ver, user_query, candidate_answer, rewrite_fn, max_iters=3):
    verify_account_lock()
    current = candidate_answer
    for attempt in range(1, max_iters + 1):
        try:
            resp = runtime_client.apply_guardrail(
                guardrailIdentifier=gr_id, guardrailVersion=str(gr_ver), source="OUTPUT",
                content=[{"text": {"text": user_query, "qualifiers": ["query"]}},
                         {"text": {"text": current, "qualifiers": ["guard_content"]}}]
            )
            assessments = resp.get("assessments", [{}])
            findings = assessments[0].get("automatedReasoningPolicy", {}).get("findings", [])
            outcome = evaluate_ar_severity(findings)
            if outcome == "valid":
                return {"status": "VERIFIED_VALID", "attempts": attempt, "response": current}
            if outcome in ("translationAmbiguous", "impossible", "tooComplex"):
                return {"status": "CLARIFICATION_REQUIRED", "outcome": outcome, "attempts": attempt}
            current = rewrite_fn(current, findings)
        except ClientError as err:
            raise RuntimeError(f"AR_RUNTIME_ERROR: {err.response['Error']['Code']}") from err
    return {"status": "BLOCKED_MAX_RETRIES", "attempts": max_iters}

def cleanup_resources():
    return {"status": "STATELESS_AR_LOOP_CLEAN"}

if __name__ == "__main__":
    print("AR Rewriting Guard Ready:", verify_account_lock())
