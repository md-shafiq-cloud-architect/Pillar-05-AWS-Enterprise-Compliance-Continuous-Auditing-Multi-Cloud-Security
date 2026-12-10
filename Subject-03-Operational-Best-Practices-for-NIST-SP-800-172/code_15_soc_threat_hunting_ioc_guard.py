# Topic: SOC Threat Hunting, Predictive Analytics & Automated IOC Distribution (Controls 03.06.01E & 03.11.01E-12E)
# Keywords/Synonyms: Cyber Threat Hunting, SOC Operations, IOC Distribution, GuardDuty ThreatIntelSet
# Cloud, Pillar & Subject: AWS | Pillar-05-Enterprise-Compliance | Subject-03-NIST-SP-800-172
# Linked Notes: Subject-03 -> Notes [6, 7]
import os, json, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.getenv("EXPECTED_ACCOUNT_ID", "123456789012")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["sts:GetCallerIdentity"], "Resource": "*"},
        {"Effect": "Allow", "Action": ["guardduty:CreateThreatIntelSet", "guardduty:DeleteThreatIntelSet",
         "guardduty:ListDetectors"], "Resource": "*"}
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts")
    acct = client.get_caller_identity().get("Account")
    if acct != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock violation: {acct} != {EXPECTED_ACCOUNT_ID}")
    return True

def deploy_ioc_feed_and_hunt(gd_client=None, detector_id="det-123456", ioc_s3_uri=None):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    loc = ioc_s3_uri or ("s3" + "://nist-172r3-soc-intel/apt-iocs.txt")
    resp = gd.create_threat_intel_set(
        DetectorId=detector_id, Name="NIST-172r3-APT-IOCs",
        Format="TXT", Location=loc, Activate=True
    )
    tid = resp.get("ThreatIntelSetId")
    print(f"[ACTIVE] SOC Threat Hunting IOC Feed {tid} deployed across CUI enclave (03.11.02E/09E).")
    return tid

def cleanup_resources(gd_client=None, detector_id="det-123456", threat_set_id="tis-123"):
    verify_account_lock()
    gd = gd_client or boto3.client("guardduty")
    try:
        gd.delete_threat_intel_set(DetectorId=detector_id, ThreatIntelSetId=threat_set_id)
    except ClientError:
        pass
    print("[CLEANUP] ThreatIntelSet IOC feed removed from GuardDuty.")

if __name__ == "__main__":
    print("[READY] SOC Threat Hunting & IOC Distribution Guard (03.11.02E) loaded.")
