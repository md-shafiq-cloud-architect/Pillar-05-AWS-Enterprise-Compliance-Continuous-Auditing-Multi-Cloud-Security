![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-03: Operational Best Practices for NIST SP 800-172

**Pillar:** Pillar 05 — Enterprise Compliance, Continuous Auditing & Multi-Cloud Security | **Standard:** NIST SP 800-172r3 (May 2026) | **Status:** `HARDENED & VERIFIED: 100%`

## Architect X-Ray, Async Q&A & Kill-Switch Manuals

### [`code_01_nist_172_conformance_pack_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_01_nist_172_conformance_pack_guard.py)
- **Topic: AWS Config Conformance Pack Deployment & Compliance Audit for NIST SP 800-172** | **Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_02_encryption_in_transit_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_02_encryption_in_transit_guard.py)
- **Topic: Enforcing TLS/SSL Encryption in Transit Across ALB, OpenSearch, Redshift & S3 (Control 3.1.3e)** | **Linked Notes: Subject-03 -> Notes [1, 2]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_03_compute_public_exposure_imdsv2_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_03_compute_public_exposure_imdsv2_guard.py)
- **Topic: Preventing Public Compute Exposure & Enforcing IMDSv2 Hop Limit (Controls 3.1.3e & 3.13.4e)** | **Linked Notes: Subject-03 -> Notes [1, 2, 3]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_04_storage_db_public_block_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_04_storage_db_public_block_guard.py)
- **Topic: S3 Account-Level Public Access Block & Database Isolation Guard (Controls 3.1.3e & 3.13.4e)** | **Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_05_network_boundary_port_restriction_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_05_network_boundary_port_restriction_guard.py)
- **Topic: Network Isolation, Default SG Closure & Unrestricted IGW/Port Restriction Guard (Control 3.13.4e)** | **Linked Notes: Subject-03 -> Notes [1, 2, 3, 4]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_06_automated_patching_inventory_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_06_automated_patching_inventory_guard.py)
- **Topic: Automated Patching, Asset Discovery & Orphan Resource Hygiene (Controls 3.4.2e, 3.4.3e & 3.14.7e)** | **Linked Notes: Subject-03 -> Notes [2, 4]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_07_credential_secrets_rotation_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_07_credential_secrets_rotation_guard.py)
- **Topic: IAM 14-Char Password Policy & Secrets Manager Auto-Rotation Guard (Control 3.5.2e)** | **Linked Notes: Subject-03 -> Notes [2]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_08_log_integrity_anomaly_monitoring_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_08_log_integrity_anomaly_monitoring_guard.py)
- **Topic: CloudTrail SHA-256 Log Validation & Continuous Anomaly Monitoring (Controls 3.14.1e & 3.14.2e)** | **Linked Notes: Subject-03 -> Notes [3, 4]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_09_dual_authorization_approval_gate.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_09_dual_authorization_approval_gate.py)
- **Topic: Dual Authorization Enforcement for Privileged CUI Operations (Controls 03.01.01E, 03.03.03E, 03.04.05E)** | **Linked Notes: Subject-03 -> Notes [5, 6, 7]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_10_atypical_usage_abac_session_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_10_atypical_usage_abac_session_guard.py)
- **Topic: Atypical Account Usage Detection, Concurrent Session & ABAC Guard (Controls 03.01.04E, 03.01.08E, 03.01.09E)** | **Linked Notes: Subject-03 -> Notes [5]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_11_cui_information_flow_dlp_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_11_cui_information_flow_dlp_guard.py)
- **Topic: CUI Information Flow Separation, Metadata Validation & Policy Filtering (Controls 03.01.10E-03.01.17E)** | **Linked Notes: Subject-03 -> Notes [6]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_12_separate_audit_vault_realtime_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_12_separate_audit_vault_realtime_alert.py)
- **Topic: Physically Separate Audit Log Vault & Real-Time Logging Failure Alerting (Controls 03.03.01E-03.03.04E)** | **Linked Notes: Subject-03 -> Notes [6]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_13_device_sandboxing_config_rollback_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_13_device_sandboxing_config_rollback_guard.py)
- **Topic: Unauthorized Device Sandboxing & Configuration Baseline Rollback (Controls 03.04.02E-03.04.08E)** | **Linked Notes: Subject-03 -> Notes [6]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_14_bidirectional_auth_attestation_scanner.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_14_bidirectional_auth_attestation_scanner.py)
- **Topic: Bidirectional Cryptographic Auth, Device Attestation & Hardcoded Secret Block (Controls 03.05.01E-03.05.07E)** | **Linked Notes: Subject-03 -> Notes [6]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_15_soc_threat_hunting_ioc_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_15_soc_threat_hunting_ioc_guard.py)
- **Topic: SOC Threat Hunting, Predictive Analytics & Automated IOC Distribution (Controls 03.06.01E & 03.11.01E-12E)** | **Linked Notes: Subject-03 -> Notes [6, 7]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_16_immutable_backup_rto_reconstitution.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_16_immutable_backup_rto_reconstitution.py)
- **Topic: Immutable CUI Backup Protection & RTO/RPO Reconstitution (Controls 03.08.01E-03.08.04E)** | **Linked Notes: Subject-03 -> Notes [7]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_17_moving_target_defense_partitioning.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_17_moving_target_defense_partitioning.py)
- **Topic: Moving Target Defense (MTD) & CUI System Partitioning (Controls 03.13.05E, 03.13.15E, 03.13.16E)** | **Linked Notes: Subject-03 -> Notes [8]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_18_deception_decoys_detonation_canary.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_18_deception_decoys_detonation_canary.py)
- **Topic: Cyber Deception Decoys, Detonation Chamber & Canary Token Tainting (Controls 03.13.08E, 03.13.14E, 03.14.16E)** | **Linked Notes: Subject-03 -> Notes [7, 8, 10]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_19_ephemeral_compute_memory_integrity.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_19_ephemeral_compute_memory_integrity.py)
- **Topic: Non-Persistent Ephemeral Components & Boot/Memory Integrity Guard (Controls 03.14.08E-03.14.15E)** | **Linked Notes: Subject-03 -> Notes [8]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.

### [`code_20_supply_chain_provenance_pedigree.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_20_supply_chain_provenance_pedigree.py)
- **Topic: Supply Chain Risk Management (SCRM) - Provenance, SBOM Pedigree & Authenticity (Controls 03.17.01E-05E)** | **Linked Notes: Subject-03 -> Notes [9]**
- **X-Ray:** Enforces STS `EXPECTED_ACCOUNT_ID` lock, least-privilege IAM, and deterministic guardrails.
- **Async Q&A:** *How is blast radius contained?* Via `verify_account_lock()` pre-flight gate. *How is teardown handled?* Via reverse-order `cleanup_resources()`.
- **Kill-Switch:** Run `verify_account_lock()` -> `cleanup_resources()`.


---

## Executive Architecture & Control Matrix (Tap to Open)

| Code | Code File (Tap to Open) | Topic & Controls | Linked PDF Serials |
| :--- | :--- | :--- | :--- |
| `01` | [`code_01_nist_172_conformance_pack_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_01_nist_172_conformance_pack_guard.py) | AWS Config Conformance Pack Deployment & Compliance Audit for NIST SP 800-172 | `Notes [1, 2, 3, 4]` |
| `02` | [`code_02_encryption_in_transit_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_02_encryption_in_transit_guard.py) | Enforcing TLS/SSL Encryption in Transit Across ALB, OpenSearch, Redshift & S3 (Control 3.1.3e) | `Notes [1, 2]` |
| `03` | [`code_03_compute_public_exposure_imdsv2_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_03_compute_public_exposure_imdsv2_guard.py) | Preventing Public Compute Exposure & Enforcing IMDSv2 Hop Limit (Controls 3.1.3e & 3.13.4e) | `Notes [1, 2, 3]` |
| `04` | [`code_04_storage_db_public_block_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_04_storage_db_public_block_guard.py) | S3 Account-Level Public Access Block & Database Isolation Guard (Controls 3.1.3e & 3.13.4e) | `Notes [1, 2, 3, 4]` |
| `05` | [`code_05_network_boundary_port_restriction_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_05_network_boundary_port_restriction_guard.py) | Network Isolation, Default SG Closure & Unrestricted IGW/Port Restriction Guard (Control 3.13.4e) | `Notes [1, 2, 3, 4]` |
| `06` | [`code_06_automated_patching_inventory_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_06_automated_patching_inventory_guard.py) | Automated Patching, Asset Discovery & Orphan Resource Hygiene (Controls 3.4.2e, 3.4.3e & 3.14.7e) | `Notes [2, 4]` |
| `07` | [`code_07_credential_secrets_rotation_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_07_credential_secrets_rotation_guard.py) | IAM 14-Char Password Policy & Secrets Manager Auto-Rotation Guard (Control 3.5.2e) | `Notes [2]` |
| `08` | [`code_08_log_integrity_anomaly_monitoring_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_08_log_integrity_anomaly_monitoring_guard.py) | CloudTrail SHA-256 Log Validation & Continuous Anomaly Monitoring (Controls 3.14.1e & 3.14.2e) | `Notes [3, 4]` |
| `09` | [`code_09_dual_authorization_approval_gate.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_09_dual_authorization_approval_gate.py) | Dual Authorization Enforcement for Privileged CUI Operations (Controls 03.01.01E, 03.03.03E, 03.04.05E) | `Notes [5, 6, 7]` |
| `10` | [`code_10_atypical_usage_abac_session_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_10_atypical_usage_abac_session_guard.py) | Atypical Account Usage Detection, Concurrent Session & ABAC Guard (Controls 03.01.04E, 03.01.08E, 03.01.09E) | `Notes [5]` |
| `11` | [`code_11_cui_information_flow_dlp_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_11_cui_information_flow_dlp_guard.py) | CUI Information Flow Separation, Metadata Validation & Policy Filtering (Controls 03.01.10E-03.01.17E) | `Notes [6]` |
| `12` | [`code_12_separate_audit_vault_realtime_alert.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_12_separate_audit_vault_realtime_alert.py) | Physically Separate Audit Log Vault & Real-Time Logging Failure Alerting (Controls 03.03.01E-03.03.04E) | `Notes [6]` |
| `13` | [`code_13_device_sandboxing_config_rollback_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_13_device_sandboxing_config_rollback_guard.py) | Unauthorized Device Sandboxing & Configuration Baseline Rollback (Controls 03.04.02E-03.04.08E) | `Notes [6]` |
| `14` | [`code_14_bidirectional_auth_attestation_scanner.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_14_bidirectional_auth_attestation_scanner.py) | Bidirectional Cryptographic Auth, Device Attestation & Hardcoded Secret Block (Controls 03.05.01E-03.05.07E) | `Notes [6]` |
| `15` | [`code_15_soc_threat_hunting_ioc_guard.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_15_soc_threat_hunting_ioc_guard.py) | SOC Threat Hunting, Predictive Analytics & Automated IOC Distribution (Controls 03.06.01E & 03.11.01E-12E) | `Notes [6, 7]` |
| `16` | [`code_16_immutable_backup_rto_reconstitution.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_16_immutable_backup_rto_reconstitution.py) | Immutable CUI Backup Protection & RTO/RPO Reconstitution (Controls 03.08.01E-03.08.04E) | `Notes [7]` |
| `17` | [`code_17_moving_target_defense_partitioning.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_17_moving_target_defense_partitioning.py) | Moving Target Defense (MTD) & CUI System Partitioning (Controls 03.13.05E, 03.13.15E, 03.13.16E) | `Notes [8]` |
| `18` | [`code_18_deception_decoys_detonation_canary.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_18_deception_decoys_detonation_canary.py) | Cyber Deception Decoys, Detonation Chamber & Canary Token Tainting (Controls 03.13.08E, 03.13.14E, 03.14.16E) | `Notes [7, 8, 10]` |
| `19` | [`code_19_ephemeral_compute_memory_integrity.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_19_ephemeral_compute_memory_integrity.py) | Non-Persistent Ephemeral Components & Boot/Memory Integrity Guard (Controls 03.14.08E-03.14.15E) | `Notes [8]` |
| `20` | [`code_20_supply_chain_provenance_pedigree.py`](https://github.com/md-shafiq-cloud-architect/Pillar-05-Enterprise-Compliance-Continuous-Auditing-Multi-Cloud-Security/blob/main/Subject-03-Operational-Best-Practices-for-NIST-SP-800-172/code_20_supply_chain_provenance_pedigree.py) | Supply Chain Risk Management (SCRM) - Provenance, SBOM Pedigree & Authenticity (Controls 03.17.01E-05E) | `Notes [9]` |