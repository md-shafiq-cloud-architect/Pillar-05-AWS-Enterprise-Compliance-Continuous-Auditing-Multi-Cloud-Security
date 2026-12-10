# Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security — MASTER INDEX & ARCHITECTURE CATALOG

## Overview & Framework Coverage
- **Active Subject:** [Subject-04-NIST-Cybersecurity-Framework-CSF-2-0](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/tree/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0)
- **Standards:** NIST Cybersecurity Framework (CSF) 2.0 (`CSWP 29`) & AWS Alignment Whitepaper (Jan 2025 + Nov 2025 AWS Security IR AI Agent Update)
- **Total Verified Production Guards:** `20 Scripts` (`code_01` to `code_20` — 100% Colab Stress-Tested)

## 1. Quick-Search Catalog Table (All 20 Guards)

| # | Function & Direct Script Link | Security Control Summary | Linked Notes |
|---|---|---|---|
| `01` | [Govern (GV)] [`code_01_csf_govern_scp_policy_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_01_csf_govern_scp_policy_guard.py) | NIST CSF 2.0 Govern SCP Policy Enforcement Guard | `Notes [1, 2, 3]` |
| `02` | [Govern (GV)] [`code_02_csf_govern_identity_center_audit.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_02_csf_govern_identity_center_audit.py) | NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit | `Notes [1, 2, 3]` |
| `03` | [Govern (GV)] [`code_03_csf_govern_config_conformance_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_03_csf_govern_config_conformance_guard.py) | NIST CSF 2.0 Govern AWS Config Conformance Pack Guard | `Notes [1, 2, 3]` |
| `04` | [Govern (GV)] [`code_04_csf_govern_audit_manager_evidence.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_04_csf_govern_audit_manager_evidence.py) | NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard | `Notes [1, 2, 3]` |
| `05` | [Identify (ID)] [`code_05_csf_identify_resource_explorer_inventory.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_05_csf_identify_resource_explorer_inventory.py) | NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory | `Notes [1, 2, 3]` |
| `06` | [Identify (ID)] [`code_06_csf_identify_macie_s3_discovery.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_06_csf_identify_macie_s3_discovery.py) | NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard | `Notes [1, 2, 3]` |
| `07` | [Identify (ID)] [`code_07_csf_identify_inspector_vuln_scan.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_07_csf_identify_inspector_vuln_scan.py) | NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard | `Notes [1, 2, 4]` |
| `08` | [Identify (ID)] [`code_08_csf_identify_ssm_inventory_sync.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_08_csf_identify_ssm_inventory_sync.py) | NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync | `Notes [1, 2, 3, 4]` |
| `09` | [Protect (PR)] [`code_09_csf_protect_kms_pqc_key_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_09_csf_protect_kms_pqc_key_guard.py) | NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard | `Notes [1, 2, 4]` |
| `10` | [Protect (PR)] [`code_10_csf_protect_s3_durability_encryption.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_10_csf_protect_s3_durability_encryption.py) | NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard | `Notes [1, 2, 4]` |
| `11` | [Protect (PR)] [`code_11_csf_protect_network_firewall_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_11_csf_protect_network_firewall_guard.py) | NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard | `Notes [1, 2, 4]` |
| `12` | [Protect (PR)] [`code_12_csf_protect_dns_firewall_domain_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_12_csf_protect_dns_firewall_domain_guard.py) | NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist | `Notes [1, 2, 4]` |
| `13` | [Detect (DE)] [`code_13_csf_detect_guardduty_monitoring.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_13_csf_detect_guardduty_monitoring.py) | NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard | `Notes [1, 2, 4]` |
| `14` | [Detect (DE)] [`code_14_csf_detect_security_lake_ocsf.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_14_csf_detect_security_lake_ocsf.py) | NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard | `Notes [1, 2, 3, 4]` |
| `15` | [Detect (DE)] [`code_15_csf_detect_detective_graph_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_15_csf_detect_detective_graph_guard.py) | NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard | `Notes [1, 2, 4]` |
| `16` | [Respond (RS)] [`code_16_csf_respond_incident_response_ai_agent.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_16_csf_respond_incident_response_ai_agent.py) | NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard | `Notes [1, 2, 4]` |
| `17` | [Respond (RS)] [`code_17_csf_respond_forensic_ebs_snapshot.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_17_csf_respond_forensic_ebs_snapshot.py) | NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard | `Notes [1, 2, 4]` |
| `18` | [Respond (RS)] [`code_18_csf_respond_eventbridge_sns_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_18_csf_respond_eventbridge_sns_alert.py) | NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard | `Notes [1, 2, 4]` |
| `19` | [Recover (RC)] [`code_19_csf_recover_backup_vault_lock.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_19_csf_recover_backup_vault_lock.py) | NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard | `Notes [1, 2, 4]` |
| `20` | [Recover (RC)] [`code_20_csf_recover_drs_resilience_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_20_csf_recover_drs_resilience_guard.py) | NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard | `Notes [1, 2, 4]` |

## 2. Deep Architectural Breakdown & Function Mapping

### 01. [Govern (GV)] [`code_01_csf_govern_scp_policy_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_01_csf_govern_scp_policy_guard.py)
- **Architecture Control:** NIST CSF 2.0 Govern SCP Policy Enforcement Guard
- **Primary Guard Function:** `enforce_csf_govern_scp()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, GV.PO, AWS Organizations, SCP, Governance`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Govern (GV)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 02. [Govern (GV)] [`code_02_csf_govern_identity_center_audit.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_02_csf_govern_identity_center_audit.py)
- **Architecture Control:** NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit
- **Primary Guard Function:** `audit_identity_center_governance()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, GV.RR, IAM Identity Center, SSO, Delegated Admin`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Govern (GV)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 03. [Govern (GV)] [`code_03_csf_govern_config_conformance_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_03_csf_govern_config_conformance_guard.py)
- **Architecture Control:** NIST CSF 2.0 Govern AWS Config Conformance Pack Guard
- **Primary Guard Function:** `deploy_csf_conformance_pack()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, GV.OV, AWS Config, Conformance Pack, Governance Oversight`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Govern (GV)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 04. [Govern (GV)] [`code_04_csf_govern_audit_manager_evidence.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_04_csf_govern_audit_manager_evidence.py)
- **Architecture Control:** NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard
- **Primary Guard Function:** `ensure_csf_audit_assessment()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, GV.SC, AWS Audit Manager, Automated Evidence, Compliance`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Govern (GV)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 05. [Identify (ID)] [`code_05_csf_identify_resource_explorer_inventory.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_05_csf_identify_resource_explorer_inventory.py)
- **Architecture Control:** NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory
- **Primary Guard Function:** `ensure_resource_explorer_index()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, ID.AM, AWS Resource Explorer, Asset Inventory, Discovery`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Identify (ID)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 06. [Identify (ID)] [`code_06_csf_identify_macie_s3_discovery.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_06_csf_identify_macie_s3_discovery.py)
- **Architecture Control:** NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard
- **Primary Guard Function:** `enable_csf_macie_discovery()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3]` | **Search Keywords:** `NIST CSF 2.0, ID.AM, Amazon Macie, S3 Data Discovery, PII Classification`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Identify (ID)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 07. [Identify (ID)] [`code_07_csf_identify_inspector_vuln_scan.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_07_csf_identify_inspector_vuln_scan.py)
- **Architecture Control:** NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard
- **Primary Guard Function:** `enforce_inspector_scanning()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, ID.RA, Amazon Inspector, Vulnerability Scan, CVE Assessment`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Identify (ID)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 08. [Identify (ID)] [`code_08_csf_identify_ssm_inventory_sync.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_08_csf_identify_ssm_inventory_sync.py)
- **Architecture Control:** NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync
- **Primary Guard Function:** `ensure_ssm_inventory_association()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3, 4]` | **Search Keywords:** `NIST CSF 2.0, ID.AM, ID.RA, Systems Manager Inventory, SSM Association`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Identify (ID)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 09. [Protect (PR)] [`code_09_csf_protect_kms_pqc_key_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_09_csf_protect_kms_pqc_key_guard.py)
- **Architecture Control:** NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard
- **Primary Guard Function:** `create_csf_pqc_ready_kms_key()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, PR.DS, AWS KMS, Post-Quantum Cryptography, ML-KEM, SLH-DSA`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Protect (PR)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 10. [Protect (PR)] [`code_10_csf_protect_s3_durability_encryption.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_10_csf_protect_s3_durability_encryption.py)
- **Architecture Control:** NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard
- **Primary Guard Function:** `harden_s3_csf_protection()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, PR.DS, S3 Durability, Versioning, KMS Encryption, Public Access Block`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Protect (PR)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 11. [Protect (PR)] [`code_11_csf_protect_network_firewall_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_11_csf_protect_network_firewall_guard.py)
- **Architecture Control:** NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard
- **Primary Guard Function:** `enforce_csf_guard()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, PR.PS, AWS Network Firewall, Perimeter Protection, Stateful Rules`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Protect (PR)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 12. [Protect (PR)] [`code_12_csf_protect_dns_firewall_domain_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_12_csf_protect_dns_firewall_domain_guard.py)
- **Architecture Control:** NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist
- **Primary Guard Function:** `enforce_dns_firewall_blocklist()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, PR.PS, Route 53 Resolver DNS Firewall, Exfiltration Block`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Protect (PR)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 13. [Detect (DE)] [`code_13_csf_detect_guardduty_monitoring.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_13_csf_detect_guardduty_monitoring.py)
- **Architecture Control:** NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard
- **Primary Guard Function:** `enforce_guardduty_detector()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, DE.CM, Amazon GuardDuty, Continuous Monitoring, Threat Detection`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Detect (DE)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 14. [Detect (DE)] [`code_14_csf_detect_security_lake_ocsf.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_14_csf_detect_security_lake_ocsf.py)
- **Architecture Control:** NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard
- **Primary Guard Function:** `ensure_security_lake_ocsf()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 3, 4]` | **Search Keywords:** `NIST CSF 2.0, DE.AE, Amazon Security Lake, OCSF, Log Aggregation, Telemetry`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Detect (DE)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 15. [Detect (DE)] [`code_15_csf_detect_detective_graph_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_15_csf_detect_detective_graph_guard.py)
- **Architecture Control:** NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard
- **Primary Guard Function:** `ensure_detective_behavior_graph()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, DE.AE, RS.AN, Amazon Detective, Behavior Graph, Root Cause`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Detect (DE)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 16. [Respond (RS)] [`code_16_csf_respond_incident_response_ai_agent.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_16_csf_respond_incident_response_ai_agent.py)
- **Architecture Control:** NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard
- **Primary Guard Function:** `ensure_security_ir_membership()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, RS.MA, RS.AN, AWS Security Incident Response, AI Investigative Agent, CIRT`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Respond (RS)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 17. [Respond (RS)] [`code_17_csf_respond_forensic_ebs_snapshot.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_17_csf_respond_forensic_ebs_snapshot.py)
- **Architecture Control:** NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard
- **Primary Guard Function:** `capture_forensic_volume_snapshot()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, RS.AN, RS.MI, Forensic Snapshot, EC2 Isolation, Incident Containment`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Respond (RS)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 18. [Respond (RS)] [`code_18_csf_respond_eventbridge_sns_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_18_csf_respond_eventbridge_sns_alert.py)
- **Architecture Control:** NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard
- **Primary Guard Function:** `deploy_csf_incident_alert_bus()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, RS.CO, RC.CO, EventBridge, SNS Alerting, Automated Security Response`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Respond (RS)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 19. [Recover (RC)] [`code_19_csf_recover_backup_vault_lock.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_19_csf_recover_backup_vault_lock.py)
- **Architecture Control:** NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard
- **Primary Guard Function:** `enforce_immutable_backup_vault()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, RC.RP, AWS Backup, Vault Lock, Immutable Backup, Ransomware Recovery`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Recover (RC)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

### 20. [Recover (RC)] [`code_20_csf_recover_drs_resilience_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-04-NIST-Cybersecurity-Framework-CSF-2-0/code_20_csf_recover_drs_resilience_guard.py)
- **Architecture Control:** NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard
- **Primary Guard Function:** `enforce_csf_guard()` | **Rollback:** `cleanup_resources()` | **Account Gate:** `verify_account_lock()`
- **Linked Source Notes:** `Notes [1, 2, 4]` | **Search Keywords:** `NIST CSF 2.0, RC.RP, AWS DRS, Pilot Light, Resilience Hub, RTO RPO Recovery`
- **Detailed Breakdown:** Enforces NIST CSF 2.0 `Recover (RC)` controls using least-privilege IAM policy (`2012-10-17`), idempotent AWS API validation, and strict `ClientError` handling to prevent configuration drift and cross-account spoofing.

## Subject-05-AWS-Security-Hub-User-Guide (Notes `[1 - 115]`)
| Code File | Linked Notes | Search Keywords |
| :--- | :--- | :--- |
| [`code_01_securityhub_unified_enable_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_01_securityhub_unified_enable_guard.py) | `[1, 2, 23, 24]` | Security Hub V2, EnableSecurityHubV2, Access Analyzer |
| [`code_02_org_delegated_admin_enforcer.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_02_org_delegated_admin_enforcer.py) | `[2, 3, 25, 27]` | Delegated Administrator, Organizations Trusted Access |
| [`code_03_declarative_policy_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_03_declarative_policy_guard.py) | `[26, 28, 34]` | Declarative Policy, SECURITYHUB_CSPM_POLICY |
| [`code_04_cross_region_aggregator_v2.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_04_cross_region_aggregator_v2.py) | `[1, 3, 4, 31]` | Cross-Region Aggregation V2, Home Region |
| [`code_05_standards_baseline_enforcer.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_05_standards_baseline_enforcer.py) | `[2, 31, 32, 33, 34]` | FSBP v1.0.0, CIS v5.0.0, SECURITY_CONTROL |
| [`code_06_control_parameter_customizer.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_06_control_parameter_customizer.py) | `[84, 85]` | UpdateSecurityControl, ACM.1, CloudWatch.16, IAM.7 |
| [`code_07_noise_reduction_control_disabler.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_07_noise_reduction_control_disabler.py) | `[80]` | Noise Reduction, Disable Redundant Global Controls |
| [`code_08_exposure_findings_v2_triage.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_08_exposure_findings_v2_triage.py) | `[1, 8, 10]` | GetFindingsV2, OCSF v1.6, Exposure Attack Paths |
| [`code_09_unused_access_policy_recommender.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_09_unused_access_policy_recommender.py) | `[1, 17, 18]` | 90-Day Unused Access, GenerateRecommendedPolicyV2 |
| [`code_10_ai_inventory_shadow_ai_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_10_ai_inventory_shadow_ai_guard.py) | `[9, 48]` | AI Inventory, Shadow AI, GetResourcesV2, OpenClaw |
| [`code_11_network_scanning_v2_enforcer.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_11_network_scanning_v2_enforcer.py) | `[18]` | Network Scanning V2, SecurityHubNetworkScanExclusion |
| [`code_12_automation_rules_v2_engine.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_12_automation_rules_v2_engine.py) | `[18, 19, 110, 111]` | Automation Rules V2, RuleOrder, Suppress Noise |
| [`code_13_custom_insight_threat_tracker.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_13_custom_insight_threat_tracker.py) | `[108, 109, 110]` | Custom Insight, Public S3 Critical Exposure |
| [`code_14_eventbridge_auto_remediation_router.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_14_eventbridge_auto_remediation_router.py) | `[19, 20, 111, 112]` | EventBridge, Findings Imported V2, SNS Router |
| [`code_15_s3_kms_findings_exporter.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_15_s3_kms_findings_exporter.py) | `[20, 28, 113]` | S3 SSE-KMS Export, OCSF JSON Archive |
| [`code_16_jira_servicenow_ticketing_v2.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_16_jira_servicenow_ticketing_v2.py) | `[1, 20, 21]` | Jira Cloud, ServiceNow ITSM V2, DRYRUN |
| [`code_17_azure_oidc_connector_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_17_azure_oidc_connector_guard.py) | `[4, 5, 89, 90, 91]` | Azure OIDC Connector, CIS Azure v4.0.0 |
| [`code_18_gcp_wif_connector_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_18_gcp_wif_connector_guard.py) | `[5, 6, 7, 91, 92, 93]` | GCP WIF Connector, CIS GCP v4.0.0 |
| [`code_19_privatelink_vpc_endpoint_guard.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_19_privatelink_vpc_endpoint_guard.py) | `[23, 115]` | AWS PrivateLink, Interface VPC Endpoint, TLS |
| [`code_20_cost_usage_announcements_monitor.py`](./Subject-05-AWS-Security-Hub-User-Guide/code_20_cost_usage_announcements_monitor.py) | `[1, 21, 112, 113]` | SecurityHubAnnouncements SNS, Cost Explorer |

## Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules (Notes `[1 - 23]`)
| Code File | Linked Notes | Search Keywords |
| :--- | :--- | :--- |
| [`code_01_config_managed_rule_enforcer.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_01_config_managed_rule_enforcer.py) | `[1, 2]` | PutConfigRule, Managed Rule, S3 Default Encryption |
| [`code_02_cost_safe_rule_cleanup_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_02_cost_safe_rule_cleanup_guard.py) | `[1, 21]` | Cost Optimization, AWS::Config::ResourceCompliance Exclusion |
| [`code_03_custom_guard_policy_rule_builder.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_03_custom_guard_policy_rule_builder.py) | `[2, 3, 8, 9]` | CUSTOM_POLICY, CloudFormation Guard DSL, DynamoDB PITR |
| [`code_04_custom_lambda_periodic_auditor.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_04_custom_lambda_periodic_auditor.py) | `[3, 4, 9, 10]` | ScheduledNotification, ListDiscoveredResources, Quota Guard |
| [`code_05_custom_lambda_change_evaluator.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_05_custom_lambda_change_evaluator.py) | `[4, 5, 10, 11]` | Oversized ConfigurationItem, NOT_APPLICABLE Deleted Guard |
| [`code_06_proactive_resource_evaluator.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_06_proactive_resource_evaluator.py) | `[2, 6, 7, 8, 12, 13]` | Proactive Evaluation, StartResourceEvaluation, CFN Schema |
| [`code_07_detective_ondemand_reevaluator.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_07_detective_ondemand_reevaluator.py) | `[7, 13, 21]` | StartConfigRulesEvaluation, 1-Minute Cooldown Guard |
| [`code_08_securityhub_cspm_sync_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_08_securityhub_cspm_sync_guard.py) | `[5, 6, 11, 12, 21]` | Service-Linked Config Rules, Security Hub CSPM Sync |
| [`code_09_org_config_rule_deployer.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_09_org_config_rule_deployer.py) | `[5, 11, 12]` | PutOrganizationConfigRule, CLOUD_TRAIL_ENABLED Org-Wide |
| [`code_10_managed_conformance_pack_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_10_managed_conformance_pack_guard.py) | `[13, 14, 15, 16]` | AWS Managed Conformance Pack, Parameter Overrides |
| [`code_11_custom_org_conformance_pack.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_11_custom_org_conformance_pack.py) | `[14, 15, 21]` | PutOrganizationConformancePack, Custom YAML Template |
| [`code_12_config_delegated_admin_enforcer.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_12_config_delegated_admin_enforcer.py) | `[17, 18]` | Delegated Administrator, Dual Config Service Principals |
| [`code_13_multi_account_aggregator_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_13_multi_account_aggregator_guard.py) | `[16, 17, 18, 21]` | PutConfigurationAggregator, PutAggregationAuthorization |
| [`code_14_ai_data_optout_policy_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_14_ai_data_optout_policy_guard.py) | `[18]` | AISERVICES_OPT_OUT_POLICY, Config Content Privacy |
| [`code_15_s3_kms_delivery_channel_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_15_s3_kms_delivery_channel_guard.py) | `[19, 20, 21]` | Confused Deputy Guard, AWS:SourceAccount, S3 Bucket Policy |
| [`code_16_third_party_multicloud_connector.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_16_third_party_multicloud_connector.py) | `[20]` | AWSServiceRoleForConfigThirdParty, Azure/GCP Connector |
| [`code_17_global_iam_single_region_guard.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_17_global_iam_single_region_guard.py) | `[1, 20, 21]` | Single-Region Global IAM Recording, Cost & Throttle Guard |
| [`code_18_cross_account_sqs_sns_monitor.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_18_cross_account_sqs_sns_monitor.py) | `[22]` | Same-Region SQS-SNS Config Listener, aws:SourceArn Policy |
| [`code_19_eventbridge_config_remediator.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_19_eventbridge_config_remediator.py) | `[22, 23]` | EventBridge aws.config ComplianceChangeNotification Router |
| [`code_20_privatelink_config_endpoint.py`](./Subject-06-Remediating-Noncompliant-Resources-with-AWS-Config-Rules/code_20_privatelink_config_endpoint.py) | `[23]` | AWS PrivateLink Interface VPC Endpoint, PrivateDnsEnabled |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_01_well_architected_lens_governance.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_01_well_architected_lens_governance.py) | Well-Architected Custom Lens & HRI Audit | Notes [1, 18, 53, 57] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_02_org_multi_account_guardrails.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_02_org_multi_account_guardrails.py) | Multi-Account OU Preventive SCP Guardrail | Notes [2, 3, 20] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_03_root_user_zero_key_enforcer.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_03_root_user_zero_key_enforcer.py) | Root Account Access Key & MFA Enforcement | Notes [3, 4] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_04_data_perimeter_org_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_04_data_perimeter_org_guard.py) | S3 Identity & Resource Data Perimeter Guard | Notes [5, 23] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_05_central_observability_telemetry_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_05_central_observability_telemetry_guard.py) | Central Observability Sink & Log Retention Guard | Notes [6, 14, 15] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_06_mandatory_tagging_inventory_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_06_mandatory_tagging_inventory_guard.py) | Mandatory Tag Attribution & Shadow IT Audit | Notes [2, 6, 7, 48] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_07_immutable_backup_vault_lock.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_07_immutable_backup_vault_lock.py) | Ransomware-Resistant Backup Vault Lock (WORM) | Notes [7, 8, 37, 38] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_08_proactive_compliance_config_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_08_proactive_compliance_config_guard.py) | Proactive AWS Config Public S3 Rule Guard | Notes [8, 9, 20, 21] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_09_tamperproof_cloudtrail_integrity_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_09_tamperproof_cloudtrail_integrity_guard.py) | Multi-Region CloudTrail & Log File Integrity | Notes [9, 23] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_10_guardduty_securityhub_threat_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_10_guardduty_securityhub_threat_guard.py) | GuardDuty & Security Hub CSPM Activation | Notes [10, 21, 24] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_11_kms_cmk_auto_rotation_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_11_kms_cmk_auto_rotation_guard.py) | KMS CMK Provisioning & Annual Auto-Rotation | Notes [11, 26] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_12_vpc_flow_logs_network_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_12_vpc_flow_logs_network_guard.py) | VPC Flow Logs Network Traffic Visibility Guard | Notes [9, 12, 13, 24] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_13_budgets_cost_anomaly_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_13_budgets_cost_anomaly_guard.py) | Dynamic Monthly Cloud Budget Guardrail | Notes [11, 47, 48, 49] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_14_cicd_codeconnections_release_gate.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_14_cicd_codeconnections_release_gate.py) | CI/CD CodeConnections Git Source Governance | Notes [16, 29] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_15_iam_access_analyzer_least_priv_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_15_iam_access_analyzer_least_priv_guard.py) | IAM Access Analyzer External Access Guard | Notes [4, 5, 22, 23] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_16_secrets_manager_rotation_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_16_secrets_manager_rotation_guard.py) | Secrets Manager 90-Day Rotation Audit Guard | Notes [5, 22] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_17_ec2_imdsv2_compute_hardening.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_17_ec2_imdsv2_compute_hardening.py) | EC2 IMDSv2 Session-Token Hardening Guard | Notes [25] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_18_s3_tls_in_transit_encryption_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_18_s3_tls_in_transit_encryption_guard.py) | S3 SecureTransport TLS In-Transit Guard | Notes [27] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_19_chaos_fis_stop_condition_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_19_chaos_fis_stop_condition_guard.py) | Chaos Engineering FIS Stop-Condition Guard | Notes [8, 40, 41] |
| [Subject-07](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper) | [code_20_sustainability_graviton_idle_ebs_guard.py](./Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper/code_20_sustainability_graviton_idle_ebs_guard.py) | Sustainability & FinOps Unattached EBS Audit | Notes [51, 53, 55, 56] |
