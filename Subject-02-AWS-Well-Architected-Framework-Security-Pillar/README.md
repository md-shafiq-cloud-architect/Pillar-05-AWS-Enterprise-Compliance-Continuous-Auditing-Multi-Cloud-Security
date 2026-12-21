![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-02: AWS Well-Architected Framework Security Pillar

**Verified Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (22 Guards)

---

## Part I: Architect X-Ray, Linked Note Serials & Async Q&A (22 Guards)

### 01. `code_01_sec01_account_separation_root_mfa_guard.py`
- **Topic:** SEC01 Account Separation & Root User MFA Hardware Lock Guard
- **Linked Notes:** `Subject-02 -> Notes [1]`
- **Keywords:** SEC01-BP01, SEC01-BP02, AWS Organizations, Account Separation, Root User MFA, Access Key Removal, Two-Person Rule
- **Architect X-Ray:** Enforces SEC01 Account Separation & Root User MFA Hardware Lock Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 02. `code_02_sec01_threat_model_tam_bulletin_guard.py`
- **Topic:** SEC01 Threat Bulletins AWS Health Lifecycle & STRIDE Baseline Guard
- **Linked Notes:** `Subject-02 -> Notes [1, 2]`
- **Keywords:** SEC01-BP03, SEC01-BP04, SEC01-BP05, SEC01-BP07, SEC01-BP08, AWS Health, Security Bulletins, STRIDE, Threat Composer
- **Architect X-Ray:** Enforces SEC01 Threat Bulletins AWS Health Lifecycle & STRIDE Baseline Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 03. `code_03_sec02_temporary_credentials_roles_anywhere_guard.py`
- **Topic:** SEC02 Temporary Credentials & IAM Roles Anywhere X509 Trust Guard
- **Linked Notes:** `Subject-02 -> Notes [2, 3]`
- **Keywords:** SEC02-BP01, SEC02-BP02, Temporary Credentials, STS, IAM Roles Anywhere, X509 Trust Anchor, Zero Static Keys
- **Architect X-Ray:** Enforces SEC02 Temporary Credentials & IAM Roles Anywhere X509 Trust Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 04. `code_04_sec02_secrets_rotation_scim_abac_guard.py`
- **Topic:** SEC02 Secrets Manager Auto-Rotation Credential Audit & ABAC Policy Guard
- **Linked Notes:** `Subject-02 -> Notes [3]`
- **Keywords:** SEC02-BP03, SEC02-BP04, SEC02-BP05, SEC02-BP06, AWS Secrets Manager, Rotation, IAM Credential Report, ABAC, PrincipalTag
- **Architect X-Ray:** Enforces SEC02 Secrets Manager Auto-Rotation Credential Audit & ABAC Policy Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 05. `code_05_sec03_least_privilege_calledvia_break_glass_guard.py`
- **Topic:** SEC03 Least Privilege CalledVia Guard & Break-Glass Emergency Alerting
- **Linked Notes:** `Subject-02 -> Notes [4]`
- **Keywords:** SEC03-BP01, SEC03-BP02, SEC03-BP03, Least Privilege, aws CalledVia, Break-Glass Access, Emergency Role Alert
- **Architect X-Ray:** Enforces SEC03 Least Privilege CalledVia Guard & Break-Glass Emergency Alerting per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 06. `code_06_sec03_access_analyzer_policy_gen_team_guard.py`
- **Topic:** SEC03 Access Analyzer Policy Generation & Temporary Elevated Access Guard
- **Linked Notes:** `Subject-02 -> Notes [4, 5]`
- **Keywords:** SEC03-BP04, SEC03-BP05, SEC03-BP06, IAM Access Analyzer, Policy Generation, CloudTrail Data Events, TEAM, JIT Access
- **Architect X-Ray:** Enforces SEC03 Access Analyzer Policy Generation & Temporary Elevated Access Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 07. `code_07_sec03_ram_external_id_confused_deputy_guard.py`
- **Topic:** SEC03 AWS RAM Internal Sharing & Third-Party UUID ExternalId Confused Deputy Guard
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Keywords:** SEC03-BP07, SEC03-BP08, SEC03-BP09, AWS RAM, Resource Share, ExternalId, Confused Deputy, Cross-Account Role
- **Architect X-Ray:** Enforces SEC03 AWS RAM Internal Sharing & Third-Party UUID ExternalId Confused Deputy Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 08. `code_08_sec04_cloudtrail_lake_7yr_vpc_flow_guard.py`
- **Topic:** SEC04 CloudTrail Lake 7-Year Event Data Store & VPC Flow Logs Guard
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Keywords:** SEC04-BP01, CloudTrail Lake, Event Data Store, 2557 Days Retention, VPC Flow Logs, SQL Audit
- **Architect X-Ray:** Enforces SEC04 CloudTrail Lake 7-Year Event Data Store & VPC Flow Logs Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 09. `code_09_sec04_detective_security_hub_ssm_remediation.py`
- **Topic:** SEC04 Detective Correlation & Automated Security Hub SSM Remediation
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Keywords:** SEC04-BP02, SEC04-BP03, SEC04-BP04, Amazon Detective, MITRE ATTCK, Security Hub Custom Action, SSM Automation
- **Architect X-Ray:** Enforces SEC04 Detective Correlation & Automated Security Hub SSM Remediation per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 10. `code_10_sec05_network_layers_privatelink_tgw_guard.py`
- **Topic:** SEC05 Zero-Trust Network Layers PrivateLink Endpoints & Transit Gateway Guard
- **Linked Notes:** `Subject-02 -> Notes [5]`
- **Keywords:** SEC05-BP01, SEC05-BP02, Zero Trust Networking, AWS PrivateLink, VPC Interface Endpoint, AWS Transit Gateway
- **Architect X-Ray:** Enforces SEC05 Zero-Trust Network Layers PrivateLink Endpoints & Transit Gateway Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 11. `code_11_sec05_gwlb_traffic_mirroring_waf_guard.py`
- **Topic:** SEC05 Gateway Load Balancer Traffic Mirroring & WAFv2 Inspection Guard
- **Linked Notes:** `Subject-02 -> Notes [5, 6]`
- **Keywords:** SEC05-BP03, SEC05-BP04, Gateway Load Balancer, GWLB, VPC Traffic Mirroring, AWS WAFv2, Inline Inspection
- **Architect X-Ray:** Enforces SEC05 Gateway Load Balancer Traffic Mirroring & WAFv2 Inspection Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 12. `code_12_sec06_image_builder_signer_provenance_guard.py`
- **Topic:** SEC06 Hardened Image Pipeline & AWS Signer Cryptographic Provenance Guard
- **Linked Notes:** `Subject-02 -> Notes [6]`
- **Keywords:** SEC06-BP01, SEC06-BP02, SEC06-BP04, SEC06-BP05, EC2 Image Builder, Hardened AMI, AWS Signer, Software Integrity
- **Architect X-Ray:** Enforces SEC06 Hardened Image Pipeline & AWS Signer Cryptographic Provenance Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 13. `code_13_sec07_data_classification_macie_dlm_guard.py`
- **Topic:** SEC07 Data Classification Tag Policy & Automated PII Discovery Guard
- **Linked Notes:** `Subject-02 -> Notes [6, 7]`
- **Keywords:** SEC07-BP01, SEC07-BP02, SEC07-BP03, SEC07-BP04, Data Classification, Tag Policy, Amazon Macie, PII Discovery, DLM
- **Architect X-Ray:** Enforces SEC07 Data Classification Tag Policy & Automated PII Discovery Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 14. `code_14_sec08_kms_cmk_backup_vault_lock_guard.py`
- **Topic:** SEC08 Encryption at Rest CMK & Immutable AWS Backup Vault Lock Guard
- **Linked Notes:** `Subject-02 -> Notes [7, 8]`
- **Keywords:** SEC08-BP01, SEC08-BP02, SEC08-BP03, SEC08-BP04, Encryption at Rest, AWS KMS, AWS Backup Vault Lock, Ransomware Protection
- **Architect X-Ray:** Enforces SEC08 Encryption at Rest CMK & Immutable AWS Backup Vault Lock Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 15. `code_15_sec09_tls13_enforce_mtls_acm_guard.py`
- **Topic:** SEC09 Data in Transit TLS 1.3 Enforcement & ACM Certificate Guard
- **Linked Notes:** `Subject-02 -> Notes [8]`
- **Keywords:** SEC09-BP01, SEC09-BP02, SEC09-BP03, Data in Transit, TLS 1.3, ACM Certificate, HTTPS Only, mTLS
- **Architect X-Ray:** Enforces SEC09 Data in Transit TLS 1.3 Enforcement & ACM Certificate Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 16. `code_16_sec10_incident_manager_forensics_isolation_guard.py`
- **Topic:** SEC10 Incident Manager Response Plan & Per-Region Forensics Isolation Guard
- **Linked Notes:** `Subject-02 -> Notes [8, 9]`
- **Keywords:** SEC10-BP01, SEC10-BP02, SEC10-BP03, SEC10-BP04, Incident Response, SSM Incident Manager, Forensics OU, NIST SP 800-61
- **Architect X-Ray:** Enforces SEC10 Incident Manager Response Plan & Per-Region Forensics Isolation Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 17. `code_17_sec10_break_glass_role_cloudwatch_alarm_guard.py`
- **Topic:** SEC10 Pre-Provisioned Break-Glass Role & CloudWatch Metric Alarm Guard
- **Linked Notes:** `Subject-02 -> Notes [9, 10]`
- **Keywords:** SEC10-BP05, SEC10-BP06, SEC10-BP07, SEC10-BP08, Break-Glass Role, CloudWatch Metric Filter, Tabletop Purple Red Team
- **Architect X-Ray:** Enforces SEC10 Pre-Provisioned Break-Glass Role & CloudWatch Metric Alarm Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 18. `code_18_sec11_sast_sbom_inspector_codeguru_guard.py`
- **Topic:** SEC11 AppSec SAST CodeGuru Security & Inspector SBOM Generator Guard
- **Linked Notes:** `Subject-02 -> Notes [10]`
- **Keywords:** SEC11-BP01, SEC11-BP02, SEC11-BP03, SEC11-BP04, SAST, DAST, SBOM, CycloneDX, CodeGuru Security, Amazon Inspector
- **Architect X-Ray:** Enforces SEC11 AppSec SAST CodeGuru Security & Inspector SBOM Generator Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 19. `code_19_sec11_codeartifact_upstream_dependency_guard.py`
- **Topic:** SEC11 AWS CodeArtifact Central Package Vault & Dependency Confusion Guard
- **Linked Notes:** `Subject-02 -> Notes [10]`
- **Keywords:** SEC11-BP05, AWS CodeArtifact, Package Domain, Upstream Repository, PyPI npm Maven, Dependency Confusion
- **Architect X-Ray:** Enforces SEC11 AWS CodeArtifact Central Package Vault & Dependency Confusion Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 20. `code_20_sec11_codeconnections_canary_deploy_guard.py`
- **Topic:** SEC11 AWS CodeConnections Source Link & CodeDeploy Canary Rollback Guard
- **Linked Notes:** `Subject-02 -> Notes [10, 11]`
- **Keywords:** SEC11-BP06, AWS CodeConnections, CodeDeploy, Canary Deployment, Automated Rollback, SSM Parameter Store
- **Architect X-Ray:** Enforces SEC11 AWS CodeConnections Source Link & CodeDeploy Canary Rollback Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 21. `code_21_sec11_cicd_pipeline_tamper_separation_guard.py`
- **Topic:** SEC11 CI/CD Pipeline Tamper Protection & Separation of Duties Guard
- **Linked Notes:** `Subject-02 -> Notes [11]`
- **Keywords:** SEC11-BP07, CI CD Security, Separation of Duties, CodePipeline Tamper Alert, EventBridge Pipeline Guard
- **Architect X-Ray:** Enforces SEC11 CI/CD Pipeline Tamper Protection & Separation of Duties Guard per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.

### 22. `code_22_sec11_security_guardians_service_catalog_guard.py`
- **Topic:** SEC11 Security Guardians Program & Service Catalog Approved Guardrails
- **Linked Notes:** `Subject-02 -> Notes [11]`
- **Keywords:** SEC11-BP08, Security Guardians, Security Champions, AWS Service Catalog, Approved Reference Templates, Shift-Left
- **Architect X-Ray:** Enforces SEC11 Security Guardians Program & Service Catalog Approved Guardrails per AWS Well-Architected Security Pillar best practices, isolating privileges via `LEAST_PRIVILEGE_POLICY` and blocking unauthorized accounts via `verify_account_lock()`.
- **Async Q&A 1:** *How does this mitigate blast radius?* — Scopes IAM and resource guardrails to minimum required actions.
- **Async Q&A 2:** *What is the rollback mechanism?* — Calls `cleanup_resources()` to reverse provisioned policies and controls.


---

## Part II: Production Control, Mutation & Kill-Switch Manual (22 Guards)

* **1. `code_01_sec01_account_separation_root_mfa_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(defaults)`, then call `enforce_sec01_root_and_env_isolation()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **2. `code_02_sec01_threat_model_tam_bulletin_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(secops_email)`, then call `deploy_sec01_bulletin_and_health_watch()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **3. `code_03_sec02_temporary_credentials_roles_anywhere_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(pca_arn, workload_role_arn)`, then call `deploy_roles_anywhere_zero_static_keys()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **4. `code_04_sec02_secrets_rotation_scim_abac_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(rotation_lambda_arn)`, then call `enforce_secrets_rotation_and_abac()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **5. `code_05_sec03_least_privilege_calledvia_break_glass_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(alert_sns_arn)`, then call `deploy_calledvia_and_break_glass_alarm()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **6. `code_06_sec03_access_analyzer_policy_gen_team_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(target_role_arn, trail_arn)`, then call `start_least_privilege_policy_generation()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **7. `code_07_sec03_ram_external_id_confused_deputy_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(vendor_account_id, org_arn)`, then call `deploy_internal_ram_and_third_party_role()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **8. `code_08_sec04_cloudtrail_lake_7yr_vpc_flow_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(vpc_id, log_bucket_arn)`, then call `deploy_cloudtrail_lake_and_vpc_flow()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **9. `code_09_sec04_detective_security_hub_ssm_remediation.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(defaults)`, then call `deploy_detective_and_sh_remediation()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **10. `code_10_sec05_network_layers_privatelink_tgw_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(vpc_id, subnet_ids, sg_ids)`, then call `deploy_privatelink_and_tgw_hub()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **11. `code_11_sec05_gwlb_traffic_mirroring_waf_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(subnet_ids, region)`, then call `deploy_gwlb_and_waf_acl()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **12. `code_12_sec06_image_builder_signer_provenance_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(repo_name, region)`, then call `deploy_signer_profile_and_ecr_scan()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **13. `code_13_sec07_data_classification_macie_dlm_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(target_bucket)`, then call `enforce_classification_tags_and_macie_scan()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **14. `code_14_sec08_kms_cmk_backup_vault_lock_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(vault_name, region)`, then call `deploy_immutable_backup_vault()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **15. `code_15_sec09_tls13_enforce_mtls_acm_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(domain, bucket)`, then call `enforce_tls13_and_request_acm()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **16. `code_16_sec10_incident_manager_forensics_isolation_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(compromised_volume_id, region)`, then call `deploy_incident_plan_and_forensic_snapshot()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **17. `code_17_sec10_break_glass_role_cloudwatch_alarm_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(log_group, sns_arn)`, then call `deploy_break_glass_role_and_alarm()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **18. `code_18_sec11_sast_sbom_inspector_codeguru_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(sbom_bucket, kms_arn, region)`, then call `trigger_cyclonedx_sbom_and_sast()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **19. `code_19_sec11_codeartifact_upstream_dependency_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(domain_name, repo_name, region)`, then call `deploy_codeartifact_central_vault()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **20. `code_20_sec11_codeconnections_canary_deploy_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_codeconnections_and_canary_app()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **21. `code_21_sec11_cicd_pipeline_tamper_separation_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(alert_sns_arn)`, then call `enforce_pipeline_tamper_guard()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **22. `code_22_sec11_security_guardians_service_catalog_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(guardian_lead, region)`, then call `deploy_security_guardians_portfolio()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
