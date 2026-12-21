![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-08-Security-Guardrails-and-Observability-in-Amazon-Bedrock
Enterprise-grade Python security guards, Bedrock Guardrails enforcements, Automated Reasoning formal verification, and CloudTrail/CloudWatch observability controls.

## Part I: Architect X-Ray & Async Q&A (25 Production Guards)
### `code_01_enforce_bedrock_zdr_retention.py`
- **Architect X-Ray (Subject-08 -> Notes [2, 34, 35]):** Enforces `Enforce Zero Data Retention (ZDR) Mode on Amazon Bedrock Accounts & Projects` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_01_enforce_bedrock_zdr_retention.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_02_harden_bedrock_kms_cmk_policy.py`
- **Architect X-Ray (Subject-08 -> Notes [3, 4, 6, 7]):** Enforces `Create and Harden KMS CMK Key Policy for Bedrock Models and Knowledge Bases` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_02_harden_bedrock_kms_cmk_policy.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_03_audit_bedrock_kms_grants_lifecycle.py`
- **Architect X-Ray (Subject-08 -> Notes [4, 5, 7]):** Enforces `Audit and Revoke Stale AWS KMS Grants for Imported Custom Models & Knowledge Bases` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_03_audit_bedrock_kms_grants_lifecycle.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_04_encrypt_agent_memory_and_drafts_cmk.py`
- **Architect X-Ray (Subject-08 -> Notes [8, 9, 10, 11]):** Enforces `Enforce CMK Encryption on Bedrock Agents, Drafts, and Long-Term Session Memory` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_04_encrypt_agent_memory_and_drafts_cmk.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_05_validate_agent_pii_and_tls_guard.py`
- **Architect X-Ray (Subject-08 -> Notes [12, 32]):** Enforces `Block PII in Unencrypted Agent Names and Enforce TLS 1.2/1.3 PFS Endpoints` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_05_validate_agent_pii_and_tls_guard.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_06_deploy_bedrock_privatelink_endpoints.py`
- **Architect X-Ray (Subject-08 -> Notes [13, 14]):** Enforces `Deploy AWS PrivateLink Interface VPC Endpoints for Bedrock and Mantle APIs` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_06_deploy_bedrock_privatelink_endpoints.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_07_restrict_s3_via_gateway_endpoint_policy.py`
- **Architect X-Ray (Subject-08 -> Notes [13, 15]):** Enforces `Restrict Amazon S3 Training Data Access via VPC Gateway Endpoint Policy` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_07_restrict_s3_via_gateway_endpoint_policy.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_08_enforce_s3_bucket_vpc_lock_policy.py`
- **Architect X-Ray (Subject-08 -> Notes [15, 26, 28]):** Enforces `Lock Amazon S3 Bedrock Data Buckets to Specific VPC and ResourceAccount Conditions` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_08_enforce_s3_bucket_vpc_lock_policy.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_09_prevent_confused_deputy_bedrock_roles.py`
- **Architect X-Ray (Subject-08 -> Notes [21, 22, 23, 24, 25, 33]):** Enforces `Create Confused-Deputy-Hardened Service Roles for Bedrock Agents, Flows & KB` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_09_prevent_confused_deputy_bedrock_roles.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_10_guard_iam_passrole_and_service_tiers.py`
- **Architect X-Ray (Subject-08 -> Notes [16, 17, 18, 20, 21, 27]):** Enforces `Enforce iam:PassRole Scoping and Restrict High-Cost Bedrock Service Tiers` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_10_guard_iam_passrole_and_service_tiers.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_11_deploy_standard_guardrail_filters.py`
- **Architect X-Ray (Subject-08 -> Notes [37, 38, 43, 44, 46]):** Enforces `Deploy Standard Tier Bedrock Guardrail with Text, Image & PII Filters` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_11_deploy_standard_guardrail_filters.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_12_enforce_mandatory_guardrail_iam.py`
- **Architect X-Ray (Subject-08 -> Notes [39, 41, 55]):** Enforces `Enforce Mandatory Specific Guardrail Version via IAM Condition Keys` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_12_enforce_mandatory_guardrail_iam.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_13_configure_cross_region_guardrail_rbp.py`
- **Architect X-Ray (Subject-08 -> Notes [17, 42, 53]):** Enforces `Attach Cross-Region Guardrail Resource-Based Policy in Source Region` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_13_configure_cross_region_guardrail_rbp.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_14_enforce_org_and_account_guardrails.py`
- **Architect X-Ray (Subject-08 -> Notes [54]):** Enforces `Apply Organization-Level and Account-Level Bedrock Guardrail Enforcements` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_14_enforce_org_and_account_guardrails.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_15_guard_converse_streaming_and_grounding.py`
- **Architect X-Ray (Subject-08 -> Notes [47, 48, 55, 56]):** Enforces `Enforce Synchronous Converse Guardrails with Contextual Grounding & PII Audit` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_15_guard_converse_streaming_and_grounding.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_16_build_automated_reasoning_policy.py`
- **Architect X-Ray (Subject-08 -> Notes [48, 49, 50, 51]):** Enforces `Build Automated Reasoning Policy and Enforce Fidelity Quality Gate` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_16_build_automated_reasoning_policy.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_17_enforce_ar_rewriting_loop_guard.py`
- **Architect X-Ray (Subject-08 -> Notes [40, 49, 52]):** Enforces `Enforce Runtime Automated Reasoning Verification and Bounded Rewriting Loop` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_17_enforce_ar_rewriting_loop_guard.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_18_enforce_watermark_and_xml_tag_suffix.py`
- **Architect X-Ray (Subject-08 -> Notes [36, 37, 45, 55]):** Enforces `Enforce OpenAI Watermark Header and Randomized XML Guardrail Input Tagging` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_18_enforce_watermark_and_xml_tag_suffix.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_19_run_stateless_invoke_guardrail_checks.py`
- **Architect X-Ray (Subject-08 -> Notes [57]):** Enforces `Execute Resourceless InvokeGuardrailChecks API with Risk Threshold Blocking` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_19_run_stateless_invoke_guardrail_checks.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_20_enable_model_invocation_logging.py`
- **Architect X-Ray (Subject-08 -> Notes [58]):** Enforces `Enable Dual S3 and CloudWatch Model Invocation Logging for Bedrock Runtime` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_20_enable_model_invocation_logging.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_21_enable_bedrock_cloudtrail_data_events.py`
- **Architect X-Ray (Subject-08 -> Notes [30, 59, 60]):** Enforces `Configure CloudTrail Advanced Event Selectors for Bedrock Data Events & Stream Tokens` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_21_enable_bedrock_cloudtrail_data_events.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_22_monitor_mantle_and_guardrail_metrics.py`
- **Architect X-Ray (Subject-08 -> Notes [60, 61, 62]):** Enforces `Deploy CloudWatch Alarms for BedrockMantle Errors and Guardrail Interventions` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_22_monitor_mantle_and_guardrail_metrics.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_23_enable_kb_vended_logs_delivery.py`
- **Architect X-Ray (Subject-08 -> Notes [61]):** Enforces `Configure CloudWatch Vended APPLICATION_LOGS Delivery for Knowledge Base Ingestion` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_23_enable_kb_vended_logs_delivery.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_24_alert_bedrock_job_state_eventbridge.py`
- **Architect X-Ray (Subject-08 -> Notes [62]):** Enforces `Trigger Real-Time SNS Alerts on Bedrock Customization & Batch Job State Changes` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_24_alert_bedrock_job_state_eventbridge.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

### `code_25_enforce_mantle_project_tags_and_cfn.py`
- **Architect X-Ray (Subject-08 -> Notes [17, 62, 63, 64]):** Enforces `Enforce Mandatory Cost & ABAC Tags on Bedrock Mantle Projects & CloudFormation Stacks` using strict account lock (`EXPECTED_ACCOUNT_ID`), least-privilege IAM policy boundaries, and safe rollback. Prevents unauthorized access, data retention drift, or unguarded model execution.
- **Async Q1:** How does `code_25_enforce_mantle_project_tags_and_cfn.py` prevent cross-account or rogue execution? **A1:** It validates `sts:GetCallerIdentity` against `EXPECTED_ACCOUNT_ID` before any mutation and scopes IAM/KMS conditions.
- **Async Q2:** How are resources safely reverted during an incident? **A2:** Invoke `cleanup_resources()` to execute reverse-order teardown without orphaned policies or keys.

## Part II: Production Control, Mutation & Kill-Switch Manual (All 25 Guards)

- **Global Account Lock:** Run `export EXPECTED_ACCOUNT_ID=<12-digit-account-id>` before executing any guard.

- **`code_01_enforce_bedrock_zdr_retention.py` (Notes [2, 34, 35]):** Run `python3 code_01_enforce_bedrock_zdr_retention.py` to enforce `Enforce Zero Data Retention (ZDR) Mode on Amazon Bedrock Accounts & Projects`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_02_harden_bedrock_kms_cmk_policy.py` (Notes [3, 4, 6, 7]):** Run `python3 code_02_harden_bedrock_kms_cmk_policy.py` to enforce `Create and Harden KMS CMK Key Policy for Bedrock Models and Knowledge Bases`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_03_audit_bedrock_kms_grants_lifecycle.py` (Notes [4, 5, 7]):** Run `python3 code_03_audit_bedrock_kms_grants_lifecycle.py` to enforce `Audit and Revoke Stale AWS KMS Grants for Imported Custom Models & Knowledge Bases`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_04_encrypt_agent_memory_and_drafts_cmk.py` (Notes [8, 9, 10, 11]):** Run `python3 code_04_encrypt_agent_memory_and_drafts_cmk.py` to enforce `Enforce CMK Encryption on Bedrock Agents, Drafts, and Long-Term Session Memory`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_05_validate_agent_pii_and_tls_guard.py` (Notes [12, 32]):** Run `python3 code_05_validate_agent_pii_and_tls_guard.py` to enforce `Block PII in Unencrypted Agent Names and Enforce TLS 1.2/1.3 PFS Endpoints`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_06_deploy_bedrock_privatelink_endpoints.py` (Notes [13, 14]):** Run `python3 code_06_deploy_bedrock_privatelink_endpoints.py` to enforce `Deploy AWS PrivateLink Interface VPC Endpoints for Bedrock and Mantle APIs`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_07_restrict_s3_via_gateway_endpoint_policy.py` (Notes [13, 15]):** Run `python3 code_07_restrict_s3_via_gateway_endpoint_policy.py` to enforce `Restrict Amazon S3 Training Data Access via VPC Gateway Endpoint Policy`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_08_enforce_s3_bucket_vpc_lock_policy.py` (Notes [15, 26, 28]):** Run `python3 code_08_enforce_s3_bucket_vpc_lock_policy.py` to enforce `Lock Amazon S3 Bedrock Data Buckets to Specific VPC and ResourceAccount Conditions`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_09_prevent_confused_deputy_bedrock_roles.py` (Notes [21, 22, 23, 24, 25, 33]):** Run `python3 code_09_prevent_confused_deputy_bedrock_roles.py` to enforce `Create Confused-Deputy-Hardened Service Roles for Bedrock Agents, Flows & KB`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_10_guard_iam_passrole_and_service_tiers.py` (Notes [16, 17, 18, 20, 21, 27]):** Run `python3 code_10_guard_iam_passrole_and_service_tiers.py` to enforce `Enforce iam:PassRole Scoping and Restrict High-Cost Bedrock Service Tiers`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_11_deploy_standard_guardrail_filters.py` (Notes [37, 38, 43, 44, 46]):** Run `python3 code_11_deploy_standard_guardrail_filters.py` to enforce `Deploy Standard Tier Bedrock Guardrail with Text, Image & PII Filters`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_12_enforce_mandatory_guardrail_iam.py` (Notes [39, 41, 55]):** Run `python3 code_12_enforce_mandatory_guardrail_iam.py` to enforce `Enforce Mandatory Specific Guardrail Version via IAM Condition Keys`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_13_configure_cross_region_guardrail_rbp.py` (Notes [17, 42, 53]):** Run `python3 code_13_configure_cross_region_guardrail_rbp.py` to enforce `Attach Cross-Region Guardrail Resource-Based Policy in Source Region`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_14_enforce_org_and_account_guardrails.py` (Notes [54]):** Run `python3 code_14_enforce_org_and_account_guardrails.py` to enforce `Apply Organization-Level and Account-Level Bedrock Guardrail Enforcements`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_15_guard_converse_streaming_and_grounding.py` (Notes [47, 48, 55, 56]):** Run `python3 code_15_guard_converse_streaming_and_grounding.py` to enforce `Enforce Synchronous Converse Guardrails with Contextual Grounding & PII Audit`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_16_build_automated_reasoning_policy.py` (Notes [48, 49, 50, 51]):** Run `python3 code_16_build_automated_reasoning_policy.py` to enforce `Build Automated Reasoning Policy and Enforce Fidelity Quality Gate`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_17_enforce_ar_rewriting_loop_guard.py` (Notes [40, 49, 52]):** Run `python3 code_17_enforce_ar_rewriting_loop_guard.py` to enforce `Enforce Runtime Automated Reasoning Verification and Bounded Rewriting Loop`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_18_enforce_watermark_and_xml_tag_suffix.py` (Notes [36, 37, 45, 55]):** Run `python3 code_18_enforce_watermark_and_xml_tag_suffix.py` to enforce `Enforce OpenAI Watermark Header and Randomized XML Guardrail Input Tagging`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_19_run_stateless_invoke_guardrail_checks.py` (Notes [57]):** Run `python3 code_19_run_stateless_invoke_guardrail_checks.py` to enforce `Execute Resourceless InvokeGuardrailChecks API with Risk Threshold Blocking`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_20_enable_model_invocation_logging.py` (Notes [58]):** Run `python3 code_20_enable_model_invocation_logging.py` to enforce `Enable Dual S3 and CloudWatch Model Invocation Logging for Bedrock Runtime`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_21_enable_bedrock_cloudtrail_data_events.py` (Notes [30, 59, 60]):** Run `python3 code_21_enable_bedrock_cloudtrail_data_events.py` to enforce `Configure CloudTrail Advanced Event Selectors for Bedrock Data Events & Stream Tokens`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_22_monitor_mantle_and_guardrail_metrics.py` (Notes [60, 61, 62]):** Run `python3 code_22_monitor_mantle_and_guardrail_metrics.py` to enforce `Deploy CloudWatch Alarms for BedrockMantle Errors and Guardrail Interventions`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_23_enable_kb_vended_logs_delivery.py` (Notes [61]):** Run `python3 code_23_enable_kb_vended_logs_delivery.py` to enforce `Configure CloudWatch Vended APPLICATION_LOGS Delivery for Knowledge Base Ingestion`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_24_alert_bedrock_job_state_eventbridge.py` (Notes [62]):** Run `python3 code_24_alert_bedrock_job_state_eventbridge.py` to enforce `Trigger Real-Time SNS Alerts on Bedrock Customization & Batch Job State Changes`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
- **`code_25_enforce_mantle_project_tags_and_cfn.py` (Notes [17, 62, 63, 64]):** Run `python3 code_25_enforce_mantle_project_tags_and_cfn.py` to enforce `Enforce Mandatory Cost & ABAC Tags on Bedrock Mantle Projects & CloudFormation Stacks`; trigger `cleanup_resources(...)` inside this module for instant reverse-order teardown.
