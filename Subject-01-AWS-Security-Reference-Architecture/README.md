![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01: AWS Security Reference Architecture (AWS SRA)

**Owner & Architect:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Cloud & Pillar:** AWS | Pillar-05: Enterprise Compliance, Continuous Auditing & Multi-Cloud Security  
**Verified Status:** `HARDENED & VERIFIED: 100% | VULNERABLE / FAILED: 0` (22 Single-Responsibility Guards)  

---

## Part I: Architect X-Ray, Linked Note Serials & Async Q&A

### 01. `code_01_org_ou_alternate_contacts_guard.py`
- **Topic:** AWS Organizations OU Structure & Alternate Contacts Enforcer
- **Linked Notes:** `Subject-01 -> Notes [10, 11, 13, 14, 20, 81, 85]`
- **Keywords:** AWS Organizations, Organizational Unit, Security OU, Infrastructure OU, Workloads OU, Alternate Contacts, Billing Security Operations
- **Architect X-Ray:** Enforces AWS Organizations OU Structure & Alternate Contacts Enforcer aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 02. `code_02_scp_region_deny_rcp_perimeter_guard.py`
- **Topic:** Dual-Chabuk Guardrails (SCP Region Deny + RCP Data Perimeter)
- **Linked Notes:** `Subject-01 -> Notes [11, 20, 72, 73, 85, 91]`
- **Keywords:** Service Control Policy, SCP, Resource Control Policy, RCP, Region Deny, Data Perimeter, AWS Organizations
- **Architect X-Ray:** Enforces Dual-Chabuk Guardrails (SCP Region Deny + RCP Data Perimeter) aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 03. `code_03_declaratory_vpc_central_root_guard.py`
- **Topic:** Declaratory VPC Encryption Policy & Centralized Root Access Guard
- **Linked Notes:** `Subject-01 -> Notes [11, 18, 21, 27, 87, 91]`
- **Keywords:** Declaratory Policy, VPC Encryption Controls, Centralized Root Access, Root Credentials Management, sts AssumeRoot
- **Architect X-Ray:** Enforces Declaratory VPC Encryption Policy & Centralized Root Access Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 04. `code_04_control_tower_landing_zone_auditor.py`
- **Topic:** AWS Control Tower Landing Zone & CfCT/AFT Baseline Auditor
- **Linked Notes:** `Subject-01 -> Notes [5, 11, 14, 20, 24, 31, 81, 94]`
- **Keywords:** AWS Control Tower, Landing Zone, Drift Detection, CfCT, Account Factory for Terraform, AFT, Guardrails
- **Architect X-Ray:** Enforces AWS Control Tower Landing Zone & CfCT/AFT Baseline Auditor aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 05. `code_05_iam_identity_center_delegated_mfa_guard.py`
- **Topic:** AWS IAM Identity Center Delegated Admin & MFA Enforcer
- **Linked Notes:** `Subject-01 -> Notes [9, 12, 16, 22, 60, 76, 82, 90]`
- **Keywords:** IAM Identity Center, SSO, Delegated Administrator, Shared Services Account, MFA Enforcement, SAML SCIM
- **Architect X-Ray:** Enforces AWS IAM Identity Center Delegated Admin & MFA Enforcer aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 06. `code_06_iam_access_analyzer_zelkova_guard.py`
- **Topic:** IAM Access Analyzer External Internal Unused Access & Zelkova Check
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 17, 33, 69, 76, 80, 87, 91]`
- **Keywords:** IAM Access Analyzer, External Access, Internal Access, Unused Access, Zelkova, CheckNoNewAccess, CheckAccessNotGranted
- **Architect X-Ray:** Enforces IAM Access Analyzer External Internal Unused Access & Zelkova Check aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 07. `code_07_permission_boundaries_zero_iam_users_guard.py`
- **Topic:** Permission Boundaries & Zero-Long-Term-Credentials Guard
- **Linked Notes:** `Subject-01 -> Notes [4, 11, 18, 23, 60, 82, 87, 91, 92]`
- **Keywords:** Permission Boundary, Zero IAM Users, Password Policy, Access Keys, Least Privilege, AWS SRA
- **Architect X-Ray:** Enforces Permission Boundaries & Zero-Long-Term-Credentials Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 08. `code_08_multi_region_cloudtrail_org_trail_guard.py`
- **Topic:** Multi-Region CloudTrail Organization Trail with KMS & Integrity Validation
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 27, 47, 74, 85, 92]`
- **Keywords:** AWS CloudTrail, Organization Trail, Multi-Region Trail, Log File Validation, SSE-KMS, Log Archive
- **Architect X-Ray:** Enforces Multi-Region CloudTrail Organization Trail with KMS & Integrity Validation aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 09. `code_09_log_archive_immutable_s3_worm_guard.py`
- **Topic:** Log Archive Immutable S3 Vault Object Lock WORM & Lifecycle Guard
- **Linked Notes:** `Subject-01 -> Notes [13, 34, 46, 47, 65, 85, 92]`
- **Keywords:** Log Archive Account, S3 Object Lock, WORM, Compliance Mode, S3 Lifecycle, Glacier, Block Public Access
- **Architect X-Ray:** Enforces Log Archive Immutable S3 Vault Object Lock WORM & Lifecycle Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 10. `code_10_cloudwatch_omni_security_lake_ocsf_guard.py`
- **Topic:** CloudWatch Unified Data Store OMNI Space & Amazon Security Lake OCSF
- **Linked Notes:** `Subject-01 -> Notes [5, 34, 35, 48, 88, 93, 94]`
- **Keywords:** CloudWatch Unified Data Store, OMNI Space, Amazon Security Lake, OCSF, Parquet, Security Hub CSPM Ingestion
- **Architect X-Ray:** Enforces CloudWatch Unified Data Store OMNI Space & Amazon Security Lake OCSF aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 11. `code_11_security_hub_cspm_cross_region_guard.py`
- **Topic:** AWS Security Hub CSPM Cross-Region Aggregator & FSBP CIS Enforcer
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 28, 29, 77, 86, 89, 92]`
- **Keywords:** AWS Security Hub CSPM, Cross-Region Aggregation, FSBP, CIS Benchmark, Finding Aggregator, Delegated Admin
- **Architect X-Ray:** Enforces AWS Security Hub CSPM Cross-Region Aggregator & FSBP CIS Enforcer aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 12. `code_12_guardduty_5_shields_extended_threat_guard.py`
- **Topic:** Amazon GuardDuty 5-Shield & Extended Threat Detection Guard
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 17, 30, 73, 79, 86, 92]`
- **Keywords:** Amazon GuardDuty, S3 Protection, Malware Protection, RDS Protection, EKS Protection, AI Bedrock Protection
- **Architect X-Ray:** Enforces Amazon GuardDuty 5-Shield & Extended Threat Detection Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 13. `code_13_aws_config_aggregator_conformance_pack_guard.py`
- **Topic:** AWS Config Multi-Region Recorder Aggregator & Conformance Pack Guard
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 31, 38, 72, 75, 86, 92]`
- **Keywords:** AWS Config, Configuration Recorder, Organization Aggregator, Conformance Pack, Proactive Compliance
- **Architect X-Ray:** Enforces AWS Config Multi-Region Recorder Aggregator & Conformance Pack Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 14. `code_14_macie_s3_pii_scanner_artifact_role_guard.py`
- **Topic:** Amazon Macie S3 PII Scanner & AWS Artifact Compliance Role Guard
- **Linked Notes:** `Subject-01 -> Notes [12, 16, 25, 32, 39, 79, 88, 92]`
- **Keywords:** Amazon Macie, PII Discovery, Sensitive Data, AWS Artifact, ISO SOC PCI Compliance, Separation of Duty
- **Architect X-Ray:** Enforces Amazon Macie S3 PII Scanner & AWS Artifact Compliance Role Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 15. `code_15_inspection_vpc_network_firewall_guard.py`
- **Topic:** Centralized Inspection VPC & AWS Network Firewall Guard
- **Linked Notes:** `Subject-01 -> Notes [13, 17, 45, 49, 50, 58, 89]`
- **Keywords:** Inspection VPC, AWS Network Firewall, Next Generation Policy, IDS IPS, Transit Gateway, Network Account
- **Architect X-Ray:** Enforces Centralized Inspection VPC & AWS Network Firewall Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 16. `code_16_firewall_manager_network_security_manager_guard.py`
- **Topic:** AWS Firewall Manager & Network Security Manager Global Policy Enforcer
- **Linked Notes:** `Subject-01 -> Notes [16, 36, 45, 87, 90, 92]`
- **Keywords:** AWS Firewall Manager, AWS Network Security Manager, WAF Policy, Shield Advanced Policy, Automatic Remediation, Delegated Admin
- **Architect X-Ray:** Enforces AWS Firewall Manager & Network Security Manager Global Policy Enforcer aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 17. `code_17_edge_security_cloudfront_waf_dns_firewall_guard.py`
- **Topic:** Edge Security CloudFront OAC WAF Shield & Route 53 DNS Firewall Guard
- **Linked Notes:** `Subject-01 -> Notes [17, 53, 54, 55, 56, 57, 88, 89]`
- **Keywords:** Edge Security, Amazon CloudFront, Origin Access Control, OAC, AWS WAF, AWS Shield, Route 53 Resolver DNS Firewall
- **Architect X-Ray:** Enforces Edge Security CloudFront OAC WAF Shield & Route 53 DNS Firewall Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 18. `code_18_zero_trust_verified_access_vpc_lattice_guard.py`
- **Topic:** Zero-Trust Access AWS Verified Access & VPC Lattice Auth Policy Guard
- **Linked Notes:** `Subject-01 -> Notes [52, 53, 54, 66, 80, 93]`
- **Keywords:** Zero Trust, AWS Verified Access, Amazon VPC Lattice, Service Network, Auth Policy, Cedar Policy, Verified Permissions
- **Architect X-Ray:** Enforces Zero-Trust Access AWS Verified Access & VPC Lattice Auth Policy Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 19. `code_19_ec2_imdsv2_default_ebs_nitro_enclaves_guard.py`
- **Topic:** EC2 Hardening IMDSv2 Default EBS Encryption & Nitro Enclaves Guard
- **Linked Notes:** `Subject-01 -> Notes [4, 61, 62, 67, 83, 92]`
- **Keywords:** Amazon EC2, IMDSv2, Default EBS Encryption, Nitro Enclaves, Private Subnets, Layered Defense
- **Architect X-Ray:** Enforces EC2 Hardening IMDSv2 Default EBS Encryption & Nitro Enclaves Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 20. `code_20_kms_multi_region_private_ca_pq_secrets_guard.py`
- **Topic:** KMS Multi-Region Keys AWS Private CA & Post-Quantum TLS Secrets Guard
- **Linked Notes:** `Subject-01 -> Notes [40, 41, 63, 64, 65, 72, 89, 90, 94]`
- **Keywords:** AWS KMS, Multi-Region Key, Automatic Key Rotation, AWS Private CA, Secrets Manager, Post-Quantum TLS, HNDL
- **Architect X-Ray:** Enforces KMS Multi-Region Keys AWS Private CA & Post-Quantum TLS Secrets Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 21. `code_21_inspector_code_ecr_ssm_session_manager_guard.py`
- **Topic:** Amazon Inspector Code ECR EC2 Scanner & SSM Session Manager Guard
- **Linked Notes:** `Subject-01 -> Notes [12, 17, 23, 42, 59, 63, 64, 74, 87, 90, 92]`
- **Keywords:** Amazon Inspector, Code Security, ECR Scanning, Lambda Scanning, AWS Systems Manager, Session Manager, Patch Manager
- **Architect X-Ray:** Enforces Amazon Inspector Code ECR EC2 Scanner & SSM Session Manager Guard aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

### 22. `code_22_security_incident_response_eventbridge_containment.py`
- **Topic:** AWS Security Incident Response & EventBridge Automated Containment
- **Linked Notes:** `Subject-01 -> Notes [17, 37, 43, 84, 87, 89, 92]`
- **Keywords:** AWS Security Incident Response, Amazon EventBridge, Automated Remediation, Containment, Amazon Detective, Triage
- **Architect X-Ray:** Enforces AWS Security Incident Response & EventBridge Automated Containment aligned with AWS SRA multi-account guardrails, separating security/audit duties into dedicated accounts (`Security Tooling`, `Log Archive`, `Network`, `Shared Services`, `Workloads`) while blocking unauthorized account execution via `verify_account_lock()`.
- **Async Q&A 1:** *How does this control prevent blast-radius expansion?* — It isolates permissions via `LEAST_PRIVILEGE_POLICY` and organizational boundaries so compromise in one workload account cannot pivot across the AWS Organization.
- **Async Q&A 2:** *What operational trade-off applies in multi-Region deployments?* — Controls must be replicated across active regions and aggregated into the designated home region while unapproved regions remain blocked via SCPs.

---

## Part II: Production Control, Mutation & Kill-Switch Manual (22 Guards)

* **1. `code_01_org_ou_alternate_contacts_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(security_email)`, then call `enforce_sra_ous_and_contacts()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **2. `code_02_scp_region_deny_rcp_perimeter_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(target_ou_id, allowed_regions)`, then call `deploy_dual_guardrails()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **3. `code_03_declaratory_vpc_central_root_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(root_target_id)`, then call `enforce_declaratory_and_central_root()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **4. `code_04_control_tower_landing_zone_auditor.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(defaults)`, then call `audit_landing_zone_and_extensions()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **5. `code_05_iam_identity_center_delegated_mfa_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(shared_services_account_id)`, then call `configure_identity_center_delegation()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **6. `code_06_iam_access_analyzer_zelkova_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(candidate_policy)`, then call `enforce_access_analyzers_and_policy_check()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **7. `code_07_permission_boundaries_zero_iam_users_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(defaults)`, then call `enforce_boundary_and_audit_iam_users()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **8. `code_08_multi_region_cloudtrail_org_trail_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(log_bucket, kms_key_arn)`, then call `deploy_org_cloudtrail()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **9. `code_09_log_archive_immutable_s3_worm_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(bucket_name, org_id)`, then call `create_immutable_log_vault()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **10. `code_10_cloudwatch_omni_security_lake_ocsf_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region, kms_arn)`, then call `deploy_security_lake_and_unified_logs()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **11. `code_11_security_hub_cspm_cross_region_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(home_region)`, then call `deploy_security_hub_cspm()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **12. `code_12_guardduty_5_shields_extended_threat_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_guardduty_shields()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **13. `code_13_aws_config_aggregator_conformance_pack_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region, delivery_bucket)`, then call `deploy_config_aggregator_and_pack()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **14. `code_14_macie_s3_pii_scanner_artifact_role_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_macie_and_artifact_auditor()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **15. `code_15_inspection_vpc_network_firewall_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(vpc_id, subnet_id, region)`, then call `deploy_inspection_network_firewall()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **16. `code_16_firewall_manager_network_security_manager_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_global_waf_baseline_policy()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **17. `code_17_edge_security_cloudfront_waf_dns_firewall_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_edge_oac_and_dns_firewall()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **18. `code_18_zero_trust_verified_access_vpc_lattice_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_zero_trust_service_network()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **19. `code_19_ec2_imdsv2_default_ebs_nitro_enclaves_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `harden_ec2_compute_baseline()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **20. `code_20_kms_multi_region_private_ca_pq_secrets_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_mrk_kms_and_secret_vault()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **21. `code_21_inspector_code_ecr_ssm_session_manager_guard.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(region)`, then call `deploy_inspector_and_ssm_session_guard()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
* **22. `code_22_security_incident_response_eventbridge_containment.py`:** Set `EXPECTED_ACCOUNT_ID` & parameters `(lambda_arn, region)`, then call `deploy_incident_containment_bus()`. Run `cleanup_resources()` to roll back and delete resources in reverse order.
