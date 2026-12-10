# Topic: Audit and Revoke Stale AWS KMS Grants for Imported Custom Models & Knowledge Bases
# Keywords/Synonyms: KMS Grants, Primary Grant, Secondary Grant, RetireGrant, RevokeGrant
# Cloud, Pillar & Subject: AWS | Pillar-05 | Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
# Linked Notes: Subject-08 -> Notes [4, 5, 7]

import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "AuditAndRevokeKMSGrants",
        "Effect": "Allow",
        "Action": ["kms:ListGrants", "kms:RevokeGrant", "kms:DescribeKey"],
        "Resource": "*"
    }]
}

def verify_account_lock(sts_client=None):
    sts = sts_client or boto3.client("sts")
    acct = sts.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"UNAUTHORIZED_ACCOUNT: {acct}")
    return acct

def audit_bedrock_grants(kms_client, key_id, allowed_principals):
    verify_account_lock()
    findings = []
    try:
        paginator = kms_client.get_paginator("list_grants")
        for page in paginator.paginate(KeyId=key_id):
            for grant in page.get("Grants", []):
                grantee = grant.get("GranteePrincipal", "")
                ops = set(grant.get("Operations", []))
                if grantee not in allowed_principals or "Encrypt" in ops:
                    findings.append({
                        "grantId": grant["GrantId"], "grantee": grantee,
                        "issue": "UNAUTHORIZED_PRINCIPAL_OR_OVERPRIVILEGED_OPS"
                    })
        return {"keyId": key_id, "rogueGrantCount": len(findings), "findings": findings}
    except ClientError as err:
        raise RuntimeError(f"GRANT_AUDIT_FAILED: {err.response['Error']['Code']}") from err

def cleanup_resources(kms_client=None, key_id=None, grant_ids=None):
    if not kms_client or not key_id or not grant_ids:
        return {"status": "NO_OP_CLEANUP", "revoked": 0}
    revoked = []
    for gid in reversed(grant_ids):
        try:
            kms_client.revoke_grant(KeyId=key_id, GrantId=gid)
            revoked.append(gid)
        except ClientError:
            pass
    return {"status": "REVOKED", "revokedCount": len(revoked), "grantIds": revoked}

if __name__ == "__main__":
    print("Grant Auditor Ready:", verify_account_lock())
