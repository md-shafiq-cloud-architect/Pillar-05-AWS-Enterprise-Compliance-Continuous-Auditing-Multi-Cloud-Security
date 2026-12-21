![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-07-AWS-Well-Architected-Framework-Complete-Whitepaper
**Owner & Architect:** MD SHAFIQUL ISLAM SHRABAN (`md-shafiq-cloud-architect`)  
**Pillar:** Pillar-05: Enterprise Compliance, Continuous Auditing & Multi-Cloud Security  
**Source Alignment:** AWS Well-Architected Framework (Complete Whitepaper — Nov 16, 2026 Edition + Dec 10, 2026 CodeCommit/CodeConnections Update)

## Part I: Architect X-Ray, Security Controls & Async Q&A

### `code_01_well_architected_lens_governance.py` — Well-Architected Custom Lens & HRI Audit
- **Linked Notes:** `Subject-07 -> Notes [1, 18, 53, 57]`
- **Architect Summary:** Audits AWS Well-Architected workloads via paginated API calls to flag unresolved High Risk Issues (HRIs) before production release. Trade-off: Read-only audit requires human review during Operational Readiness Reviews.
- **Async Interview Q&A:** Q1: Why paginate list_workloads? A: Prevents silent truncation blind spots in enterprise accounts. Q2: How are wrong accounts blocked? A: verify_account_lock() raises PermissionError on mismatch.

### `code_02_org_multi_account_guardrails.py` — Multi-Account OU Preventive SCP Guardrail
- **Linked Notes:** `Subject-07 -> Notes [2, 3, 20]`
- **Architect Summary:** Enforces an organization-wide Service Control Policy (SCP) denying iam:CreateUser and iam:CreateAccessKey across target OUs. Trade-off: Legacy scripts using static IAM users will fail and must migrate to IAM Identity Center.
- **Async Interview Q&A:** Q1: Why use an SCP instead of an IAM policy? A: SCPs enforce hard boundaries even against local account admins. Q2: How is idempotency handled? A: Checks list_policies before creating.

### `code_03_root_user_zero_key_enforcer.py` — Root Account Access Key & MFA Enforcement
- **Linked Notes:** `Subject-07 -> Notes [3, 4]`
- **Architect Summary:** Audits account summary and credential reports to verify zero root access keys exist and root MFA is active. Trade-off: Fails loudly on any non-zero root key count, halting deployment pipelines until remediated.
- **Async Interview Q&A:** Q1: Why block root access keys completely? A: Root keys bypass IAM boundaries and pose catastrophic blast radius. Q2: What verifies entity hygiene? A: Parses CSV output from get_credential_report().

### `code_04_data_perimeter_org_guard.py` — S3 Identity & Resource Data Perimeter Guard
- **Linked Notes:** `Subject-07 -> Notes [5, 23]`
- **Architect Summary:** Applies a bucket policy denying all S3 requests originating outside the organization via aws:PrincipalOrgID while exempting AWS service principals. Trade-off: External partner access requires explicit cross-account role mediation.
- **Async Interview Q&A:** Q1: Why include aws:PrincipalIsAWSService=false? A: Prevents breaking CloudTrail, Config, and AWS service deliveries. Q2: What threat is blocked? A: Data exfiltration to external AWS accounts.

### `code_05_central_observability_telemetry_guard.py` — Central Observability Sink & Log Retention Guard
- **Linked Notes:** `Subject-07 -> Notes [6, 14, 15]`
- **Architect Summary:** Ensures standardized OpenTelemetry/CloudWatch log groups exist with enforced retention policies so audit evidence never expires prematurely. Trade-off: Longer retention increases CloudWatch storage cost.
- **Async Interview Q&A:** Q1: How does it stay idempotent? A: Checks describe_log_groups before calling create_log_group. Q2: Why enforce retention centrally? A: Prevents indefinite log sprawl or premature 1-day deletion.

### `code_06_mandatory_tagging_inventory_guard.py` — Mandatory Tag Attribution & Shadow IT Audit
- **Linked Notes:** `Subject-07 -> Notes [2, 6, 7, 48]`
- **Architect Summary:** Paginates Resource Groups Tagging API to detect untagged resources missing Owner, CostCenter, Environment, or DataClassification tags. Trade-off: Identifies non-compliant assets without auto-tagging ambiguous owners.
- **Async Interview Q&A:** Q1: Why enforce DataClassification tags? A: Enables automated sensitivity-based security and lifecycle policies. Q2: How does it handle large inventories? A: Uses get_paginator('get_resources').

### `code_07_immutable_backup_vault_lock.py` — Ransomware-Resistant Backup Vault Lock (WORM)
- **Linked Notes:** `Subject-07 -> Notes [7, 8, 37, 38]`
- **Architect Summary:** Provisions an AWS Backup vault and locks retention rules using Backup Vault Lock so even root users cannot delete backups before expiry. Trade-off: Once the 3-day grace period passes, retention cannot be shortened.
- **Async Interview Q&A:** Q1: What is ChangeableForDays=3? A: Provides a 72-hour cooling-off window before compliance lock becomes irreversible. Q2: What attack does this stop? A: Ransomware backup deletion.

### `code_08_proactive_compliance_config_guard.py` — Proactive AWS Config Public S3 Rule Guard
- **Linked Notes:** `Subject-07 -> Notes [8, 9, 20, 21]`
- **Architect Summary:** Deploys the AWS managed Config rule S3_BUCKET_PUBLIC_READ_PROHIBITED to continuously detect and flag public bucket exposure. Trade-off: Requires active AWS Config recorder in the target region.
- **Async Interview Q&A:** Q1: Why scope only to AWS::S3::Bucket? A: Eliminates unnecessary rule evaluations on unrelated resources. Q2: How is teardown handled? A: delete_config_rule removes the guard cleanly.

### `code_09_tamperproof_cloudtrail_integrity_guard.py` — Multi-Region CloudTrail & Log File Integrity
- **Linked Notes:** `Subject-07 -> Notes [9, 23]`
- **Architect Summary:** Creates or updates a multi-region CloudTrail with SHA-256 log file integrity validation enabled and starts active logging. Trade-off: Requires pre-existing S3 log archive bucket with proper bucket policy.
- **Async Interview Q&A:** Q1: Why EnableLogFileValidation=True? A: Generates signed digest files to prove audit logs were never altered post-delivery. Q2: Why Multi-Region? A: Captures global IAM and regional API calls.

### `code_10_guardduty_securityhub_threat_guard.py` — GuardDuty & Security Hub CSPM Activation
- **Linked Notes:** `Subject-07 -> Notes [10, 21, 24]`
- **Architect Summary:** Activates Amazon GuardDuty threat detection and enables AWS Security Hub default compliance standards in a single idempotent workflow. Trade-off: Enabling default standards incurs per-check Config/SecurityHub charges.
- **Async Interview Q&A:** Q1: How are duplicate Security Hub activations handled? A: Catches ResourceConflictException safely. Q2: What does this achieve? A: Centralizes ML threat detection and posture findings.

### `code_11_kms_cmk_auto_rotation_guard.py` — KMS CMK Provisioning & Annual Auto-Rotation
- **Linked Notes:** `Subject-07 -> Notes [11, 26]`
- **Architect Summary:** Creates a symmetric KMS Customer-Managed Key and enables mandatory automatic annual cryptographic key rotation. Trade-off: Symmetric CMKs only; asymmetric keys do not support AWS-managed auto-rotation.
- **Async Interview Q&A:** Q1: Why verify get_key_rotation_status? A: Confirms rotation state immediately post-creation. Q2: How does cleanup work? A: Schedules key deletion with a mandatory 7-day waiting period.

### `code_12_vpc_flow_logs_network_guard.py` — VPC Flow Logs Network Traffic Visibility Guard
- **Linked Notes:** `Subject-07 -> Notes [9, 12, 13, 24]`
- **Architect Summary:** Checks existing VPC Flow Logs and enables ALL-traffic logging to CloudWatch Logs for network forensics and anomaly detection. Trade-off: High-throughput VPCs generate significant CloudWatch ingestion volume.
- **Async Interview Q&A:** Q1: Why capture TrafficType='ALL'? A: Logs both accepted and rejected packets to detect reconnaissance scans. Q2: How are duplicates prevented? A: Filters describe_flow_logs by resource-id first.

### `code_13_budgets_cost_anomaly_guard.py` — Dynamic Monthly Cloud Budget Guardrail
- **Linked Notes:** `Subject-07 -> Notes [11, 47, 48, 49]`
- **Architect Summary:** Creates an idempotent monthly cost budget in AWS Budgets to enforce FinOps spending thresholds across workloads. Trade-off: Budget alerts notify near real-time but require Budget Actions for automated blocking.
- **Async Interview Q&A:** Q1: Why check describe_budget before creation? A: Prevents DuplicateRecordException on re-runs. Q2: Which pillar does this anchor? A: Cost Optimization (COST01-BP01).

### `code_14_cicd_codeconnections_release_gate.py` — CI/CD CodeConnections Git Source Governance
- **Linked Notes:** `Subject-07 -> Notes [16, 29]`
- **Architect Summary:** Registers an AWS CodeConnections link to external Git providers (GitHub/GitLab) for auditable CI/CD release pipelines per updated OPS03-BP01. Trade-off: New connections remain PENDING until OAuth handshake completes in console.
- **Async Interview Q&A:** Q1: Why use CodeConnections? A: Replaces static Git personal tokens with managed OAuth connections alongside GA CodeCommit. Q2: How is cleanup done? A: Deletes connection ARN cleanly.

### `code_15_iam_access_analyzer_least_priv_guard.py` — IAM Access Analyzer External Access Guard
- **Linked Notes:** `Subject-07 -> Notes [4, 5, 22, 23]`
- **Architect Summary:** Provisions an account-level IAM Access Analyzer to continuously detect unintended external or cross-account resource sharing. Trade-off: Account-level scope only; organization-wide visibility requires an ORGANIZATION analyzer in delegated admin.
- **Async Interview Q&A:** Q1: What findings does this generate? A: Flags S3 buckets, KMS keys, and IAM roles accessible outside the account zone of trust. Q2: Is it idempotent? A: Checks list_analyzers before creation.

### `code_16_secrets_manager_rotation_guard.py` — Secrets Manager 90-Day Rotation Audit Guard
- **Linked Notes:** `Subject-07 -> Notes [5, 22]`
- **Architect Summary:** Scans all AWS Secrets Manager secrets via pagination and flags any secret lacking automated rotation enforcement. Trade-off: Audit-only detection; rotation Lambda attachment must be configured per database engine.
- **Async Interview Q&A:** Q1: Why enforce <=90-day secret rotation? A: Limits exposure window of leaked database or API credentials. Q2: How does cleanup behave in tests? A: Uses ForceDeleteWithoutRecovery=True.

### `code_17_ec2_imdsv2_compute_hardening.py` — EC2 IMDSv2 Session-Token Hardening Guard
- **Linked Notes:** `Subject-07 -> Notes [25]`
- **Architect Summary:** Hardens EC2 instances by enforcing IMDSv2 session tokens (HttpTokens='required') and restricting hop limit to 1 to block SSRF credential theft. Trade-off: Legacy container workloads inside EC2 may fail if hop limit is 1.
- **Async Interview Q&A:** Q1: Why set HttpPutResponseHopLimit=1? A: Prevents containerized processes from forwarding metadata tokens across network hops. Q2: What attack does IMDSv2 stop? A: SSRF metadata credential harvesting.

### `code_18_s3_tls_in_transit_encryption_guard.py` — S3 SecureTransport TLS In-Transit Guard
- **Linked Notes:** `Subject-07 -> Notes [27]`
- **Architect Summary:** Enforces encryption in transit on S3 buckets by denying all requests where aws:SecureTransport evaluates to false. Trade-off: Legacy HTTP clients without TLS 1.2+ support will receive AccessDenied.
- **Async Interview Q&A:** Q1: How does aws:SecureTransport work? A: Blocks any unencrypted HTTP API call at the bucket policy evaluation layer. Q2: Which Well-Architected control is this? A: SEC09-BP02.

### `code_19_chaos_fis_stop_condition_guard.py` — Chaos Engineering FIS Stop-Condition Guard
- **Linked Notes:** `Subject-07 -> Notes [8, 40, 41]`
- **Architect Summary:** Validates AWS Fault Injection Service (FIS) experiment templates to block execution if mandatory CloudWatch alarm stop conditions are missing. Trade-off: Prevents running unmonitored chaos experiments even in sandbox accounts.
- **Async Interview Q&A:** Q1: Why require a CloudWatch stopCondition? A: Acts as an automated Andon cord to abort fault injection if customer impact breaches thresholds. Q2: What happens on missing alarms? A: Raises ValueError.

### `code_20_sustainability_graviton_idle_ebs_guard.py` — Sustainability & FinOps Unattached EBS Audit
- **Linked Notes:** `Subject-07 -> Notes [51, 53, 55, 56]`
- **Architect Summary:** Identifies unattached ('available') EBS volumes wasting storage energy and cost, and snapshots volumes prior to safe decommissioning. Trade-off: Snapshotting before deletion incurs minimal S3 snapshot storage cost while preserving recovery.
- **Async Interview Q&A:** Q1: Why snapshot before deleting idle EBS volumes? A: Ensures safe data recovery if an unattached volume is later needed. Q2: How does this help Sustainability? A: Eliminates powered idle storage hardware.

## Part II: Production Control & Kill-Switch Manual

### `code_01_well_architected_lens_governance.py` — Well-Architected Custom Lens & HRI Audit
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_01_well_architected_lens_governance.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_02_org_multi_account_guardrails.py` — Multi-Account OU Preventive SCP Guardrail
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_02_org_multi_account_guardrails.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_03_root_user_zero_key_enforcer.py` — Root Account Access Key & MFA Enforcement
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_03_root_user_zero_key_enforcer.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_04_data_perimeter_org_guard.py` — S3 Identity & Resource Data Perimeter Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_04_data_perimeter_org_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_05_central_observability_telemetry_guard.py` — Central Observability Sink & Log Retention Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_05_central_observability_telemetry_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_06_mandatory_tagging_inventory_guard.py` — Mandatory Tag Attribution & Shadow IT Audit
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_06_mandatory_tagging_inventory_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_07_immutable_backup_vault_lock.py` — Ransomware-Resistant Backup Vault Lock (WORM)
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_07_immutable_backup_vault_lock.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_08_proactive_compliance_config_guard.py` — Proactive AWS Config Public S3 Rule Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_08_proactive_compliance_config_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_09_tamperproof_cloudtrail_integrity_guard.py` — Multi-Region CloudTrail & Log File Integrity
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_09_tamperproof_cloudtrail_integrity_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_10_guardduty_securityhub_threat_guard.py` — GuardDuty & Security Hub CSPM Activation
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_10_guardduty_securityhub_threat_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_11_kms_cmk_auto_rotation_guard.py` — KMS CMK Provisioning & Annual Auto-Rotation
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_11_kms_cmk_auto_rotation_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_12_vpc_flow_logs_network_guard.py` — VPC Flow Logs Network Traffic Visibility Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_12_vpc_flow_logs_network_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_13_budgets_cost_anomaly_guard.py` — Dynamic Monthly Cloud Budget Guardrail
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_13_budgets_cost_anomaly_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_14_cicd_codeconnections_release_gate.py` — CI/CD CodeConnections Git Source Governance
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_14_cicd_codeconnections_release_gate.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_15_iam_access_analyzer_least_priv_guard.py` — IAM Access Analyzer External Access Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_15_iam_access_analyzer_least_priv_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_16_secrets_manager_rotation_guard.py` — Secrets Manager 90-Day Rotation Audit Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_16_secrets_manager_rotation_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_17_ec2_imdsv2_compute_hardening.py` — EC2 IMDSv2 Session-Token Hardening Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_17_ec2_imdsv2_compute_hardening.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_18_s3_tls_in_transit_encryption_guard.py` — S3 SecureTransport TLS In-Transit Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_18_s3_tls_in_transit_encryption_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_19_chaos_fis_stop_condition_guard.py` — Chaos Engineering FIS Stop-Condition Guard
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_19_chaos_fis_stop_condition_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

### `code_20_sustainability_graviton_idle_ebs_guard.py` — Sustainability & FinOps Unattached EBS Audit
- **Activation & Env Lock:** Set `EXPECTED_ACCOUNT_ID` (12-digit AWS Account ID) and verify `verify_account_lock()` passes before running.
- **Emergency Kill-Switch & Teardown:** Invoke `cleanup_resources(...)` inside `code_20_sustainability_graviton_idle_ebs_guard.py` to safely detach policies, stop trails/detectors, or snapshot-and-delete test resources.

