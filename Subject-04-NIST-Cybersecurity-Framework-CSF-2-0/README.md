# Subject-04-NIST-Cybersecurity-Framework-CSF-2-0

**Framework:** NIST CSF 2.0 (CSWP 29) & AWS Alignment (Jan 2025 + Nov 2025 AI IR Update) | **Linked Notes:** `[1, 2, 3, 4]`

## Part I: Architect X-Ray & Async Q&A

### `code_01_csf_govern_scp_policy_guard.py` — NIST CSF 2.0 Govern SCP Policy Enforcement Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, GV.PO, AWS Organizations, SCP, Governance under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_02_csf_govern_identity_center_audit.py` — NIST CSF 2.0 Govern IAM Identity Center Delegated Admin Audit
- **Threat Blocked:** Enforces NIST CSF 2.0, GV.RR, IAM Identity Center, SSO, Delegated Admin under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_03_csf_govern_config_conformance_guard.py` — NIST CSF 2.0 Govern AWS Config Conformance Pack Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, GV.OV, AWS Config, Conformance Pack, Governance Oversight under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_04_csf_govern_audit_manager_evidence.py` — NIST CSF 2.0 Govern AWS Audit Manager Evidence Assessment Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, GV.SC, AWS Audit Manager, Automated Evidence, Compliance under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_05_csf_identify_resource_explorer_inventory.py` — NIST CSF 2.0 Identify AWS Resource Explorer Cross-Account Asset Inventory
- **Threat Blocked:** Enforces NIST CSF 2.0, ID.AM, AWS Resource Explorer, Asset Inventory, Discovery under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_06_csf_identify_macie_s3_discovery.py` — NIST CSF 2.0 Identify Amazon Macie S3 Sensitive Data Discovery Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, ID.AM, Amazon Macie, S3 Data Discovery, PII Classification under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_07_csf_identify_inspector_vuln_scan.py` — NIST CSF 2.0 Identify Amazon Inspector Vulnerability Assessment Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, ID.RA, Amazon Inspector, Vulnerability Scan, CVE Assessment under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_08_csf_identify_ssm_inventory_sync.py` — NIST CSF 2.0 Identify Systems Manager Software & Patch Inventory Sync
- **Threat Blocked:** Enforces NIST CSF 2.0, ID.AM, ID.RA, Systems Manager Inventory, SSM Association under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_09_csf_protect_kms_pqc_key_guard.py` — NIST CSF 2.0 Protect AWS KMS Post-Quantum Cryptography Key Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, PR.DS, AWS KMS, Post-Quantum Cryptography, ML-KEM, SLH-DSA under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_10_csf_protect_s3_durability_encryption.py` — NIST CSF 2.0 Protect S3 Eleven 9s Durability Versioning & Encryption Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, PR.DS, S3 Durability, Versioning, KMS Encryption, Public Access Block under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_11_csf_protect_network_firewall_guard.py` — NIST CSF 2.0 Protect AWS Network Firewall Stateful Inspection Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, PR.PS, AWS Network Firewall, Perimeter Protection, Stateful Rules under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_12_csf_protect_dns_firewall_domain_guard.py` — NIST CSF 2.0 Protect Route 53 Resolver DNS Firewall Domain Blocklist
- **Threat Blocked:** Enforces NIST CSF 2.0, PR.PS, Route 53 Resolver DNS Firewall, Exfiltration Block under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_13_csf_detect_guardduty_monitoring.py` — NIST CSF 2.0 Detect Amazon GuardDuty Continuous Threat Monitoring Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, DE.CM, Amazon GuardDuty, Continuous Monitoring, Threat Detection under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_14_csf_detect_security_lake_ocsf.py` — NIST CSF 2.0 Detect Amazon Security Lake OCSF Central Telemetry Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, DE.AE, Amazon Security Lake, OCSF, Log Aggregation, Telemetry under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_15_csf_detect_detective_graph_guard.py` — NIST CSF 2.0 Detect Amazon Detective Behavior Graph Root-Cause Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, DE.AE, RS.AN, Amazon Detective, Behavior Graph, Root Cause under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_16_csf_respond_incident_response_ai_agent.py` — NIST CSF 2.0 Respond AWS Security Incident Response & AI Investigative Agent Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, RS.MA, RS.AN, AWS Security Incident Response, AI Investigative Agent, CIRT under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_17_csf_respond_forensic_ebs_snapshot.py` — NIST CSF 2.0 Respond Automated Forensic EBS Snapshot & Quarantine Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, RS.AN, RS.MI, Forensic Snapshot, EC2 Isolation, Incident Containment under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_18_csf_respond_eventbridge_sns_alert.py` — NIST CSF 2.0 Respond EventBridge & SNS Real-Time Security Alerting Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, RS.CO, RC.CO, EventBridge, SNS Alerting, Automated Security Response under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_19_csf_recover_backup_vault_lock.py` — NIST CSF 2.0 Recover AWS Backup Immutable Vault Lock Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, RC.RP, AWS Backup, Vault Lock, Immutable Backup, Ransomware Recovery under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.

### `code_20_csf_recover_drs_resilience_guard.py` — NIST CSF 2.0 Recover AWS Elastic Disaster Recovery & Resilience Readiness Guard
- **Threat Blocked:** Enforces NIST CSF 2.0, RC.RP, AWS DRS, Pilot Light, Resilience Hub, RTO RPO Recovery under `verify_account_lock()` guard.
- **Q1:** How does it stop cross-account drift? **A:** Blocks mismatched `sts:GetCallerIdentity` with `PermissionError`.
- **Q2:** How are resources reverted safely? **A:** Invoke `cleanup_resources()` for reverse-order teardown.


## Part II: Production Control & Kill-Switch Manual
- **Trigger:** Set `EXPECTED_ACCOUNT_ID` env var and call the primary guard function.
- **Emergency Kill-Switch:** Execute `cleanup_resources()` per module or revoke IAM execution role.
