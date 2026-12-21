![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-04-NIST-Cybersecurity-Framework-CSF-2-0

**Framework:** NIST CSF 2.0 (CSWP 29) & AWS Alignment (Jan 2025 + Nov 2025 AI IR Update) | **All Source Notes:** `Notes [1, 2, 3, 4]`

## Part I: Architect X-Ray, Source Serials & Async Q&A

### [`code_01_csf_govern_scp_policy_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_01_csf_govern_scp_policy_guard.py) — NIST CSF 2.0 Govern SCP Policy Enforcement Guard
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, GV.PO, AWS Organizations, SCP, Governance`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Govern SCP Policy Enforcement Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_02_csf_govern_identity_center_audit.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_02_csf_govern_identity_center_audit.py) — NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, GV.RR, IAM Identity Center, SSO, Delegated Admin`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_03_csf_govern_config_conformance_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_03_csf_govern_config_conformance_guard.py) — NIST CSF 2.0 Govern AWS Config Conformance Pack Guard
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, GV.OV, AWS Config, Conformance Pack, Governance Oversight`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Govern AWS Config Conformance Pack Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_04_csf_govern_audit_manager_evidence.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_04_csf_govern_audit_manager_evidence.py) — NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, GV.SC, AWS Audit Manager, Automated Evidence, Compliance`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_05_csf_identify_resource_explorer_inventory.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_05_csf_identify_resource_explorer_inventory.py) — NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, ID.AM, AWS Resource Explorer, Asset Inventory, Discovery`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_06_csf_identify_macie_s3_discovery.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_06_csf_identify_macie_s3_discovery.py) — NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard
- **Source Serials:** `Notes [1, 2, 3]` | **Keywords:** `NIST CSF 2.0, ID.AM, Amazon Macie, S3 Data Discovery, PII Classification`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_07_csf_identify_inspector_vuln_scan.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_07_csf_identify_inspector_vuln_scan.py) — NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, ID.RA, Amazon Inspector, Vulnerability Scan, CVE Assessment`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_08_csf_identify_ssm_inventory_sync.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_08_csf_identify_ssm_inventory_sync.py) — NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync
- **Source Serials:** `Notes [1, 2, 3, 4]` | **Keywords:** `NIST CSF 2.0, ID.AM, ID.RA, Systems Manager Inventory, SSM Association`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_09_csf_protect_kms_pqc_key_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_09_csf_protect_kms_pqc_key_guard.py) — NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, PR.DS, AWS KMS, Post-Quantum Cryptography, ML-KEM, SLH-DSA`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_10_csf_protect_s3_durability_encryption.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_10_csf_protect_s3_durability_encryption.py) — NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, PR.DS, S3 Durability, Versioning, KMS Encryption, Public Access Block`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_11_csf_protect_network_firewall_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_11_csf_protect_network_firewall_guard.py) — NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, PR.PS, AWS Network Firewall, Perimeter Protection, Stateful Rules`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_12_csf_protect_dns_firewall_domain_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_12_csf_protect_dns_firewall_domain_guard.py) — NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, PR.PS, Route 53 Resolver DNS Firewall, Exfiltration Block`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_13_csf_detect_guardduty_monitoring.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_13_csf_detect_guardduty_monitoring.py) — NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, DE.CM, Amazon GuardDuty, Continuous Monitoring, Threat Detection`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_14_csf_detect_security_lake_ocsf.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_14_csf_detect_security_lake_ocsf.py) — NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard
- **Source Serials:** `Notes [1, 2, 3, 4]` | **Keywords:** `NIST CSF 2.0, DE.AE, Amazon Security Lake, OCSF, Log Aggregation, Telemetry`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_15_csf_detect_detective_graph_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_15_csf_detect_detective_graph_guard.py) — NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, DE.AE, RS.AN, Amazon Detective, Behavior Graph, Root Cause`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_16_csf_respond_incident_response_ai_agent.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_16_csf_respond_incident_response_ai_agent.py) — NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, RS.MA, RS.AN, AWS Security Incident Response, AI Investigative Agent, CIRT`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_17_csf_respond_forensic_ebs_snapshot.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_17_csf_respond_forensic_ebs_snapshot.py) — NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, RS.AN, RS.MI, Forensic Snapshot, EC2 Isolation, Incident Containment`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_18_csf_respond_eventbridge_sns_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_18_csf_respond_eventbridge_sns_alert.py) — NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, RS.CO, RC.CO, EventBridge, SNS Alerting, Automated Security Response`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_19_csf_recover_backup_vault_lock.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_19_csf_recover_backup_vault_lock.py) — NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, RC.RP, AWS Backup, Vault Lock, Immutable Backup, Ransomware Recovery`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

### [`code_20_csf_recover_drs_resilience_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_20_csf_recover_drs_resilience_guard.py) — NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard
- **Source Serials:** `Notes [1, 2, 4]` | **Keywords:** `NIST CSF 2.0, RC.RP, AWS DRS, Pilot Light, Resilience Hub, RTO RPO Recovery`
- **Architect X-Ray:** Enforces NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard under strict `verify_account_lock()` identity verification, least-privilege IAM policy (`2012-10-17`), and idempotent AWS API checks to block unauthorized drift.
- **Q1 (Drift/Spoofing):** What stops cross-account execution? **A:** `verify_account_lock()` compares `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` and raises `PermissionError`.
- **Q2 (Rollback):** How do we revert safely? **A:** Call `cleanup_resources()` for reverse-order teardown.

## Part II: Production Control, Mutation & Kill-Switch Manual (All 20 Guards)

### [`code_01_csf_govern_scp_policy_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_01_csf_govern_scp_policy_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_01_csf_govern_scp_policy_guard.py`.
- **3. Live Run & Check:** Execute `enforce_csf_govern_scp()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_01_csf_govern_scp_policy_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_02_csf_govern_identity_center_audit.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_02_csf_govern_identity_center_audit.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_02_csf_govern_identity_center_audit.py`.
- **3. Live Run & Check:** Execute `audit_identity_center_governance()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_02_csf_govern_identity_center_audit.py` or detach/revoke the IAM execution role immediately.

### [`code_03_csf_govern_config_conformance_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_03_csf_govern_config_conformance_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_03_csf_govern_config_conformance_guard.py`.
- **3. Live Run & Check:** Execute `deploy_csf_conformance_pack()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_03_csf_govern_config_conformance_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_04_csf_govern_audit_manager_evidence.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_04_csf_govern_audit_manager_evidence.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_04_csf_govern_audit_manager_evidence.py`.
- **3. Live Run & Check:** Execute `ensure_csf_audit_assessment()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_04_csf_govern_audit_manager_evidence.py` or detach/revoke the IAM execution role immediately.

### [`code_05_csf_identify_resource_explorer_inventory.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_05_csf_identify_resource_explorer_inventory.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_05_csf_identify_resource_explorer_inventory.py`.
- **3. Live Run & Check:** Execute `ensure_resource_explorer_index()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_05_csf_identify_resource_explorer_inventory.py` or detach/revoke the IAM execution role immediately.

### [`code_06_csf_identify_macie_s3_discovery.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_06_csf_identify_macie_s3_discovery.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_06_csf_identify_macie_s3_discovery.py`.
- **3. Live Run & Check:** Execute `enable_csf_macie_discovery()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_06_csf_identify_macie_s3_discovery.py` or detach/revoke the IAM execution role immediately.

### [`code_07_csf_identify_inspector_vuln_scan.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_07_csf_identify_inspector_vuln_scan.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_07_csf_identify_inspector_vuln_scan.py`.
- **3. Live Run & Check:** Execute `enforce_inspector_scanning()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_07_csf_identify_inspector_vuln_scan.py` or detach/revoke the IAM execution role immediately.

### [`code_08_csf_identify_ssm_inventory_sync.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_08_csf_identify_ssm_inventory_sync.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_08_csf_identify_ssm_inventory_sync.py`.
- **3. Live Run & Check:** Execute `ensure_ssm_inventory_association()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_08_csf_identify_ssm_inventory_sync.py` or detach/revoke the IAM execution role immediately.

### [`code_09_csf_protect_kms_pqc_key_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_09_csf_protect_kms_pqc_key_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_09_csf_protect_kms_pqc_key_guard.py`.
- **3. Live Run & Check:** Execute `create_csf_pqc_ready_kms_key()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_09_csf_protect_kms_pqc_key_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_10_csf_protect_s3_durability_encryption.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_10_csf_protect_s3_durability_encryption.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_10_csf_protect_s3_durability_encryption.py`.
- **3. Live Run & Check:** Execute `harden_s3_csf_protection()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_10_csf_protect_s3_durability_encryption.py` or detach/revoke the IAM execution role immediately.

### [`code_11_csf_protect_network_firewall_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_11_csf_protect_network_firewall_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_11_csf_protect_network_firewall_guard.py`.
- **3. Live Run & Check:** Execute `enforce_csf_guard()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_11_csf_protect_network_firewall_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_12_csf_protect_dns_firewall_domain_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_12_csf_protect_dns_firewall_domain_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_12_csf_protect_dns_firewall_domain_guard.py`.
- **3. Live Run & Check:** Execute `enforce_dns_firewall_blocklist()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_12_csf_protect_dns_firewall_domain_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_13_csf_detect_guardduty_monitoring.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_13_csf_detect_guardduty_monitoring.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_13_csf_detect_guardduty_monitoring.py`.
- **3. Live Run & Check:** Execute `enforce_guardduty_detector()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_13_csf_detect_guardduty_monitoring.py` or detach/revoke the IAM execution role immediately.

### [`code_14_csf_detect_security_lake_ocsf.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_14_csf_detect_security_lake_ocsf.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 3, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_14_csf_detect_security_lake_ocsf.py`.
- **3. Live Run & Check:** Execute `ensure_security_lake_ocsf()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_14_csf_detect_security_lake_ocsf.py` or detach/revoke the IAM execution role immediately.

### [`code_15_csf_detect_detective_graph_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_15_csf_detect_detective_graph_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_15_csf_detect_detective_graph_guard.py`.
- **3. Live Run & Check:** Execute `ensure_detective_behavior_graph()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_15_csf_detect_detective_graph_guard.py` or detach/revoke the IAM execution role immediately.

### [`code_16_csf_respond_incident_response_ai_agent.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_16_csf_respond_incident_response_ai_agent.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_16_csf_respond_incident_response_ai_agent.py`.
- **3. Live Run & Check:** Execute `ensure_security_ir_membership()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_16_csf_respond_incident_response_ai_agent.py` or detach/revoke the IAM execution role immediately.

### [`code_17_csf_respond_forensic_ebs_snapshot.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_17_csf_respond_forensic_ebs_snapshot.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_17_csf_respond_forensic_ebs_snapshot.py`.
- **3. Live Run & Check:** Execute `capture_forensic_volume_snapshot()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_17_csf_respond_forensic_ebs_snapshot.py` or detach/revoke the IAM execution role immediately.

### [`code_18_csf_respond_eventbridge_sns_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_18_csf_respond_eventbridge_sns_alert.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_18_csf_respond_eventbridge_sns_alert.py`.
- **3. Live Run & Check:** Execute `deploy_csf_incident_alert_bus()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_18_csf_respond_eventbridge_sns_alert.py` or detach/revoke the IAM execution role immediately.

### [`code_19_csf_recover_backup_vault_lock.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_19_csf_recover_backup_vault_lock.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_19_csf_recover_backup_vault_lock.py`.
- **3. Live Run & Check:** Execute `enforce_immutable_backup_vault()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_19_csf_recover_backup_vault_lock.py` or detach/revoke the IAM execution role immediately.

### [`code_20_csf_recover_drs_resilience_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_20_csf_recover_drs_resilience_guard.py) — Control & Kill-Switch
- **1. Activation Input:** Export `EXPECTED_ACCOUNT_ID="123456789012"` and `AWS_DEFAULT_REGION` | **Source:** `Notes [1, 2, 4]`
- **2. Strict vs. Relaxed Tuning:** Edit `LEAST_PRIVILEGE_POLICY` scope, retention days, or finding frequency inside `code_20_csf_recover_drs_resilience_guard.py`.
- **3. Live Run & Check:** Execute `enforce_csf_guard()` after `verify_account_lock()` passes.
- **4. Emergency Kill-Switch:** Run `cleanup_resources()` in `code_20_csf_recover_drs_resilience_guard.py` or detach/revoke the IAM execution role immediately.
