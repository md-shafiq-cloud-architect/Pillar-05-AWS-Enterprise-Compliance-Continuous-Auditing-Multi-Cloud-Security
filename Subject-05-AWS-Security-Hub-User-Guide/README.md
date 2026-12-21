![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-05: AWS Security Hub User Guide (Unified V2, CSPM & Multi-Cloud)
**Linked Source PDF Serials:** `Subject-05 -> Notes [1 - 115]`

---

## Part I: Compact Architect X-Ray & Async Q&A (`code_01` to `code_20`)

### `code_01_securityhub_unified_enable_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 2, 23, 24]`
* **Threat Blocked & Architecture:** Enforces unified AWS Security Hub V2 activation (`EnableSecurityHubV2`) alongside IAM Access Analyzer verification while locking execution strictly to `EXPECTED_ACCOUNT_ID`.
* **Trade-offs:** Triggers `AWSServiceRoleForSecurityHubV2` creation and starts resource/finding ingestion billing.
* **Async Q&A:** *Q: Why check exceptions before `enable_security_hub_v2`?* **A:** Guarantees idempotent CI/CD re-runs without conflict errors. *Q: How does `verify_account_lock()` stop accidents?* **A:** Validates `sts:GetCallerIdentity` and raises `PermissionError` on mismatch.

### `code_02_org_delegated_admin_enforcer.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 3, 25, 27]`
* **Threat Blocked & Architecture:** Activates AWS Organizations trusted access and designates `DELEGATED_ADMIN_ID` as central Security Hub admin to isolate SecOps from the management account.
* **Trade-offs:** Must run from the management account per AWS Region.
* **Async Q&A:** *Q: Why separate Delegated Admin from Management Account?* **A:** Isolates daily SecOps triage from root organization takeover risk. *Q: How are duplicates avoided?* **A:** Paginates `list_organization_admin_accounts` first.

### `code_03_declarative_policy_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [26, 28, 34]`
* **Threat Blocked & Architecture:** Enforces organization-wide `SECURITYHUB_CSPM_POLICY` declarative policies so member accounts cannot disable Security Hub CSPM or FSBP baselines.
* **Trade-offs:** Restricts local account autonomy across all enabled regions.
* **Async Q&A:** *Q: Why use Declarative Policies?* **A:** Member accounts cannot override root-attached policies even with local AdministratorAccess. *Q: How is idempotency handled?* **A:** Paginates `list_policies` first.

### `code_04_cross_region_aggregator_v2.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 3, 4, 31]`
* **Threat Blocked & Architecture:** Configures bi-directional cross-region finding aggregation (`CreateAggregatorV2`) into a single Home Region so attackers cannot hide in unmonitored regions.
* **Trade-offs:** Requires explicit `LinkedRegions` updates when new regions opt in.
* **Async Q&A:** *Q: How does bi-directional sync work?* **A:** Status updates in the Home Region propagate back to linked regions automatically. *Q: Why check `list_aggregators_v2`?* **A:** Only one aggregator is allowed per account.

### `code_05_standards_baseline_enforcer.py`
* **Linked Notes:** `Subject-05 -> Notes [2, 31, 32, 33, 34]`
* **Threat Blocked & Architecture:** Activates FSBP v1.0.0 and CIS v5.0.0 with `SECURITY_CONTROL` consolidated findings to eliminate duplicate alerts across overlapping compliance frameworks.
* **Trade-offs:** Consolidated mode changes finding generator IDs.
* **Async Q&A:** *Q: How does `SECURITY_CONTROL` cut cost?* **A:** One check generates a single finding mapped to multiple standards. *Q: Does `AutoEnableControls=True` cover future controls?* **A:** Yes, automatically.

### `code_06_control_parameter_customizer.py`
* **Linked Notes:** `Subject-05 -> Notes [84, 85]`
* **Threat Blocked & Architecture:** Hardens control thresholds (`ACM.1` 30-day expiry, `CloudWatch.16` 365-day log retention, `IAM.7` uppercase enforcement) via `UpdateSecurityControl`.
* **Trade-offs:** Stricter thresholds increase initial non-compliant finding volume.
* **Async Q&A:** *Q: How do you revert a custom parameter?* **A:** Pass `ValueType: DEFAULT` in `UpdateSecurityControl`. *Q: Why call `batch_get_security_controls`?* **A:** Confirms parameter propagation.

### `code_07_noise_reduction_control_disabler.py`
* **Linked Notes:** `Subject-05 -> Notes [80]`
* **Threat Blocked & Architecture:** Disables redundant global controls (`IAM.*`, `CloudFront.1`, `Route53.2`) in non-home regions to cut duplicate findings and evaluation costs.
* **Trade-offs:** Must remain enabled in `HOME_REGION` for global coverage.
* **Async Q&A:** *Q: Why are global controls noisy?* **A:** IAM/Route53 resources re-evaluate identically in every active region. *Q: How is Home Region protected?* **A:** Exits immediately if `ACTIVE_REGION == HOME_REGION`.
### `code_08_exposure_findings_v2_triage.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 8, 10]`
* **Threat Blocked & Architecture:** Queries CRITICAL `New` OCSF v1.6 exposure findings via `GetFindingsV2` and transitions up to 100 findings per batch to `In Progress` (`StatusId=2`).
* **Trade-offs:** Batch updates cap at 100 `MetadataUids` per API call.
* **Async Q&A:** *Q: How does Exposure Findings V2 prioritize risk?* **A:** Correlates reachability, vulnerabilities, and IAM permissions into toxic attack paths. *Q: Why slice `uids[:100]`?* **A:** Enforces the 100-item API limit.

### `code_09_unused_access_policy_recommender.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 17, 18]`
* **Threat Blocked & Architecture:** Identifies 90-day `UnusedPermission` findings and invokes `GenerateRecommendedPolicyV2` to produce scoped-down least-privilege IAM policies.
* **Trade-offs:** Requires IAM Access Analyzer unused-access analyzer running for 90 days of CloudTrail history.
* **Async Q&A:** *Q: Why scope down unused IAM access?* **A:** Over-privileged dormant roles give attackers lateral movement if compromised. *Q: Which errors are safely ignored?* **A:** `InvalidInputException` and `ResourceNotFoundException`.

### `code_10_ai_inventory_shadow_ai_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [9, 48]`
* **Threat Blocked & Architecture:** Scans `GetResourcesV2` (`ResourceCategory=AI/ML`) to detect unsanctioned Shadow AI workloads (`SelfHosted::AI::Model`, `InferenceEndpoint`, `Agent`).
* **Trade-offs:** Relies on Security Hub resource inventory collectors being active.
* **Async Q&A:** *Q: Why track `SelfHosted::AI::*` separately?* **A:** Self-hosted models (Ollama/vLLM/OpenClaw) bypass Bedrock guardrails and logging. *Q: What does `cleanup_resources` purge?* **A:** Clears local in-memory audit dictionaries.

### `code_11_network_scanning_v2_enforcer.py`
* **Linked Notes:** `Subject-05 -> Notes [18]`
* **Threat Blocked & Architecture:** Enables agentless external `NETWORK_SCANNING` V2 and audits `SecurityHubNetworkScanExclusion` tags to prevent unauthorized scan opt-outs.
* **Trade-offs:** External port probing requires explicit governance on sensitive appliances.
* **Async Q&A:** *Q: How are fragile hosts excluded?* **A:** By attaching the `SecurityHubNetworkScanExclusion` tag. *Q: Why audit excluded ARNs?* **A:** Attackers might tag public hosts to hide open ports.

### `code_12_automation_rules_v2_engine.py`
* **Linked Notes:** `Subject-05 -> Notes [18, 19, 110, 111]`
* **Threat Blocked & Architecture:** Deploys priority-ordered `CreateAutomationRuleV2` rules (`RuleOrder=10`) to auto-suppress `INFORMATIONAL` noise in real time.
* **Trade-offs:** Broad criteria can accidentally suppress actionable findings.
* **Async Q&A:** *Q: How does `RuleOrder` work?* **A:** Lower numbers execute first (1-1000). *Q: How are duplicates prevented?* **A:** Checks `list_automation_rules_v2` by `RuleName` first.

### `code_13_custom_insight_threat_tracker.py`
* **Linked Notes:** `Subject-05 -> Notes [108, 109, 110]`
* **Threat Blocked & Architecture:** Creates a custom `AwsS3Bucket` CRITICAL active exposure insight grouped by `ResourceId` to pinpoint public or compromised buckets.
* **Trade-offs:** Regional unless queried from the Cross-Region Aggregator Home Region.
* **Async Q&A:** *Q: Why group by `ResourceId`?* **A:** Aggregates multiple failing controls onto the single worst-offending S3 bucket. *Q: What prevents stale data?* **A:** `RecordState=ACTIVE`.

### `code_14_eventbridge_auto_remediation_router.py`
* **Linked Notes:** `Subject-05 -> Notes [19, 20, 111, 112]`
* **Threat Blocked & Architecture:** Routes `Findings Imported V2` events with `CRITICAL`/`HIGH` severity via EventBridge (`PutRule`/`PutTargets`) to SecOps SNS/Lambda pipelines.
* **Trade-offs:** High bursts can trigger downstream throttling if concurrency is not tuned.
* **Async Q&A:** *Q: Why match `Findings Imported V2`?* **A:** Delivers normalized OCSF payloads natively. *Q: What order must teardown follow?* **A:** `remove_targets` before `delete_rule`.
### `code_15_s3_kms_findings_exporter.py`
* **Linked Notes:** `Subject-05 -> Notes [20, 28, 113]`
* **Threat Blocked & Architecture:** Archives OCSF findings into a private, `BlockPublicAcls`-locked S3 bucket encrypted with `aws:kms` CMK (`SSEKMSKeyId`) for immutable compliance audits.
* **Trade-offs:** Requires `kms:GenerateDataKey` permissions and incurs S3/KMS storage costs.
* **Async Q&A:** *Q: Why enforce Public Access Block + SSE-KMS?* **A:** Prevents accidental exposure and enforces cryptographic access control. *Q: How does rollback clean up?* **A:** Deletes snapshot object first, then empty bucket.

### `code_16_jira_servicenow_ticketing_v2.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 20, 21]`
* **Threat Blocked & Architecture:** Automates bidirectional Jira Cloud / ServiceNow ITSM ticket creation (`CreateTicketV2`) with `DRYRUN` validation mode to verify Secrets Manager & KMS integration safely.
* **Trade-offs:** Live mode can flood ITSM queues without severity gating.
* **Async Q&A:** *Q: Why default to `dry_run=True`?* **A:** Validates connector credentials without polluting production Jira/ServiceNow boards. *Q: How are duplicates handled?* **A:** Catches `ConflictException` gracefully.

### `code_17_azure_oidc_connector_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [4, 5, 89, 90, 91]`
* **Threat Blocked & Architecture:** Establishes passwordless Azure posture ingestion via OIDC (`CreateConnectorV2`) and enables `CIS Microsoft Azure Foundations Benchmark v4.0.0` without static client secrets.
* **Trade-offs:** Requires matching Federated Identity Credential configuration inside Microsoft Entra ID.
* **Async Q&A:** *Q: Why use OIDC over Azure Client Secrets?* **A:** Eliminates long-lived secret rotation overhead and credential theft risk. *Q: Which standard validates Azure?* **A:** CIS Azure Benchmark v4.0.0.

### `code_18_gcp_wif_connector_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [5, 6, 7, 91, 92, 93]`
* **Threat Blocked & Architecture:** Connects GCP Organizations via keyless Workload Identity Federation (`CreateConnectorV2`) and activates `CIS GCP Foundation Benchmark v4.0.0` with zero JSON service account keys.
* **Trade-offs:** Relies on proper GCP Org-level Pub/Sub topic labels and IAM bindings.
* **Async Q&A:** *Q: Why is WIF superior to exported GCP JSON keys?* **A:** WIF issues short-lived federated tokens instead of static keys that never expire. *Q: How is connector health checked?* **A:** Calls `get_connector_v2`.

### `code_19_privatelink_vpc_endpoint_guard.py`
* **Linked Notes:** `Subject-05 -> Notes [23, 115]`
* **Threat Blocked & Architecture:** Provisions an Interface VPC Endpoint (`com.amazonaws.<region>.securityhub`) with Private DNS and an `aws:PrincipalAccount`-locked endpoint policy so API traffic never traverses the public internet.
* **Trade-offs:** Interface VPC Endpoints incur hourly per-AZ ENI charges plus data processing fees.
* **Async Q&A:** *Q: How does the endpoint policy block exfiltration?* **A:** The `aws:PrincipalAccount` condition rejects API calls from external accounts inside the VPC. *Q: Why enable `PrivateDnsEnabled=True`?* **A:** Boto3 SDK calls resolve to private VPC IPs automatically.

### `code_20_cost_usage_announcements_monitor.py`
* **Linked Notes:** `Subject-05 -> Notes [1, 21, 112, 113]`
* **Threat Blocked & Architecture:** Subscribes SecOps email alerts to the official AWS `SecurityHubAnnouncements` SNS topic (`876386246756`) and tracks monthly Security Hub spend via Cost Explorer (`GetCostAndUsage`).
* **Trade-offs:** Email SNS subscriptions require manual confirmation click before notifications flow.
* **Async Q&A:** *Q: Why monitor `SecurityHubAnnouncements`?* **A:** Alerts SecOps immediately when AWS releases or retires controls. *Q: How does `cleanup_resources` handle pending subs?* **A:** Only unsubscribes confirmed `arn:aws:sns:` ARNs.

---

## Part II: Production Control, Mutation & Kill-Switch Manual (`code_01` to `code_20`)

* **`code_01_securityhub_unified_enable_guard.py`**: Set `EXPECTED_ACCOUNT_ID` and `AWS_REGION`; run `enforce_securityhub_unified()` to activate Security Hub V2 or `cleanup_resources()` to disable V2 safely.
* **`code_02_org_delegated_admin_enforcer.py`**: Set `EXPECTED_ACCOUNT_ID` (management account) and `DELEGATED_ADMIN_ID`; run `enforce_delegated_admin()` to register or `cleanup_resources()` to revoke delegated admin access.
* **`code_03_declarative_policy_guard.py`**: Set `TARGET_ROOT_ID` (`r-xxxx`) and `DECLARATIVE_POLICY_NAME`; run `deploy_declarative_policy()` to attach `SECURITYHUB_CSPM_POLICY` or `cleanup_resources(policy_id=...)` to detach and delete.
* **`code_04_cross_region_aggregator_v2.py`**: Configure `HOME_REGION` and `LINKED_REGIONS`; run `enforce_cross_region_aggregator()` to sync findings or `cleanup_resources()` to remove the aggregator.
* **`code_05_standards_baseline_enforcer.py`**: Run `enforce_standards_and_consolidation()` to activate FSBP v1.0.0 and CIS v5.0.0 under `SECURITY_CONTROL` mode, or `cleanup_resources()` to disable enabled standards.
* **`code_06_control_parameter_customizer.py`**: Run `apply_custom_control_parameters()` to enforce stricter `ACM.1`, `CloudWatch.16`, and `IAM.7` thresholds, or `cleanup_resources()` to revert all parameters to `DEFAULT`.
* **`code_07_noise_reduction_control_disabler.py`**: Set `HOME_REGION` and non-home `AWS_REGION`; run `disable_redundant_global_controls()` to disable duplicate global checks or `cleanup_resources()` to re-enable them.
* **`code_08_exposure_findings_v2_triage.py`**: Run `triage_critical_exposures()` to move up to 100 CRITICAL `New` OCSF findings to `In Progress` (`StatusId=2`), or `cleanup_resources(metadata_uids=...)` to revert to `New` (`StatusId=1`).
* **`code_09_unused_access_policy_recommender.py`**: Run `generate_scoped_down_policies(max_items=5)` to generate least-privilege IAM policies from 90-day unused permissions, or `cleanup_resources()` to purge local recommendation cache.
* **`code_10_ai_inventory_shadow_ai_guard.py`**: Run `audit_ai_inventory()` to detect `SelfHosted::AI::*` shadow assets via `GetResourcesV2`, or `cleanup_resources()` to clear local audit state.* **`code_11_network_scanning_v2_enforcer.py`**: Run `enforce_network_scanning()` to activate external `NETWORK_SCANNING` and audit `SecurityHubNetworkScanExclusion` tags, or `cleanup_resources()` to disable scanning.
* **`code_12_automation_rules_v2_engine.py`**: Run `deploy_automation_rule_v2()` to suppress `INFORMATIONAL` noise at `RuleOrder=10`, or `cleanup_resources(rule_arn=...)` to delete the automation rule.
* **`code_13_custom_insight_threat_tracker.py`**: Run `create_s3_exposure_insight()` to group active CRITICAL S3 findings by `ResourceId`, or `cleanup_resources(insight_arn=...)` to delete the insight.
* **`code_14_eventbridge_auto_remediation_router.py`**: Set `TARGET_SNS_ARN`; run `deploy_eventbridge_router()` to route CRITICAL/HIGH `Findings Imported V2` events or `cleanup_resources()` to remove targets and delete the rule.
* **`code_15_s3_kms_findings_exporter.py`**: Set `EXPORT_BUCKET` and `KMS_KEY_ARN`; run `export_ocsf_findings_to_s3()` to archive encrypted OCSF JSON findings or `cleanup_resources()` to delete the object and bucket.
* **`code_16_jira_servicenow_ticketing_v2.py`**: Set `TICKETING_CONNECTOR_ID`; run `create_and_verify_ticket_v2(dry_run=True)` for safe validation (switch to `dry_run=False` for live tickets) or `cleanup_resources()` to clear session state.
* **`code_17_azure_oidc_connector_guard.py`**: Set `AZURE_TENANT_ID` and `AZURE_CLIENT_ID`; run `enforce_azure_oidc_connector()` to enable passwordless Azure OIDC ingestion and CIS Azure v4.0.0, or `cleanup_resources()` to remove the connector.
* **`code_18_gcp_wif_connector_guard.py`**: Set `GCP_ORG_ID`; run `enforce_gcp_wif_connector()` to connect GCP via keyless Workload Identity Federation and CIS GCP v4.0.0, or `cleanup_resources()` to remove the connector.
* **`code_19_privatelink_vpc_endpoint_guard.py`**: Set `TARGET_VPC_ID`, `SUBNET_IDS`, and `SECURITY_GROUP_IDS`; run `enforce_securityhub_privatelink()` to deploy the Interface VPC Endpoint or `cleanup_resources()` to delete it.
* **`code_20_cost_usage_announcements_monitor.py`**: Set `SECOPS_ALERT_EMAIL`; run `subscribe_announcements_and_check_usage()` to subscribe to `SecurityHubAnnouncements` SNS and audit monthly spend, or `cleanup_resources(subscription_arn=...)` to unsubscribe.
