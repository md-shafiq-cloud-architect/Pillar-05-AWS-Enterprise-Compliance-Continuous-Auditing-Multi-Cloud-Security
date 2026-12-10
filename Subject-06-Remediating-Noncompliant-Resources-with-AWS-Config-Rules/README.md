# Subject-06: Remediating Noncompliant Resources with AWS Config Rules
**Linked Source PDF Serials:** `Subject-06 -> Notes [1 - 23]`

---

## Part I: Compact Architect X-Ray & Async Q&A (`code_01` to `code_20`)

### `code_01_config_managed_rule_enforcer.py`
* **Linked Notes:** `Subject-06 -> Notes [1, 2]`
* **Threat Blocked & Architecture:** Deploys AWS Config Managed Rules via `PutConfigRule` with explicit `InputParameters` (`sseAlgorithm: aws:kms`) and `AWS::S3::Bucket` scope while locking execution to `EXPECTED_ACCOUNT_ID`.
* **Trade-offs:** API/SDK rule creation requires explicit parameter values (unlike pre-populated Console defaults) and only supports general-purpose S3 buckets, not S3 Directory Buckets.
* **Async Q&A:** *Q: Why pass `InputParameters` explicitly in Boto3?* **A:** Console defaults are UI-only; omitting required parameters in `PutConfigRule` throws `InvalidParameterValueException`. *Q: Are S3 Directory Buckets evaluated?* **A:** No, managed rules skip S3 Express One Zone directory buckets.

### `code_02_cost_safe_rule_cleanup_guard.py`
* **Linked Notes:** `Subject-06 -> Notes [1, 21]`
* **Threat Blocked & Architecture:** Temporarily excludes `AWS::Config::ResourceCompliance` from the Configuration Recorder before invoking `DeleteConfigRule` to prevent massive configuration item recording spikes during rule deletion.
* **Trade-offs:** Compliance evaluation history is not recorded while `AWS::Config::ResourceCompliance` is excluded (up to 1+ hour during deletion).
* **Async Q&A:** *Q: Why exclude `AWS::Config::ResourceCompliance` before deleting a rule?* **A:** Deleting a rule generates compliance state changes for every evaluated resource, causing unexpected AWS Config recording bills. *Q: How does `cleanup_resources()` restore normal tracking?* **A:** Re-enables `ALL_SUPPORTED_RESOURCE_TYPES` recording.

### `code_03_custom_guard_policy_rule_builder.py`
* **Linked Notes:** `Subject-06 -> Notes [2, 3, 8, 9]`
* **Threat Blocked & Architecture:** Creates a `CUSTOM_POLICY` rule using CloudFormation Guard DSL (`guard-2.x.x`) to verify active `AWS::DynamoDB::Table` resources enforce Point-In-Time Recovery (`pointInTimeRecoveryStatus == ENABLED`).
* **Trade-offs:** Guard DSL rules execute serverless without Lambda billing but require strict schema path accuracy (`supplementaryConfiguration`).
* **Async Q&A:** *Q: Why check `when configuration.tableStatus == ACTIVE` first?* **A:** Prevents false `NON_COMPLIANT` alerts while a newly created DynamoDB table is still provisioning. *Q: What `Owner` string is mandatory?* **A:** `CUSTOM_POLICY`.

### `code_04_custom_lambda_periodic_auditor.py`
* **Linked Notes:** `Subject-06 -> Notes [3, 4, 9, 10]`
* **Threat Blocked & Architecture:** Handles `ScheduledNotification` periodic events, paginates `ListDiscoveredResources`, and submits `COMPLIANT`/`NON_COMPLIANT` quota evaluations via `PutEvaluations`.
* **Trade-offs:** Periodic rules run across all configured regions if deployed globally; scope and frequency must be tuned to avoid API throttling.
* **Async Q&A:** *Q: Why paginate `list_discovered_resources`?* **A:** Accounts with >100 resources truncate results unless all pages are traversed. *Q: What resource type represents account-level checks?* **A:** `AWS::::Account`.

### `code_05_custom_lambda_change_evaluator.py`
* **Linked Notes:** `Subject-06 -> Notes [4, 5, 10, 11]`
* **Threat Blocked & Architecture:** Processes `ConfigurationItemChangeNotification` and `OversizedConfigurationItemChangeNotification` (via `GetResourceConfigHistory`), returning `NOT_APPLICABLE` for deleted or out-of-scope resources.
* **Trade-offs:** Oversized items require an extra `GetResourceConfigHistory` API call per event.
* **Async Q&A:** *Q: Why return `NOT_APPLICABLE` for `ResourceDeleted` items?* **A:** Evaluating deleted resources causes billing spikes during rule deletion and pollutes compliance dashboards. *Q: When is `GetResourceConfigHistory` triggered?* **A:** Whenever `messageType == OversizedConfigurationItemChangeNotification`.

### `code_06_proactive_resource_evaluator.py`
* **Linked Notes:** `Subject-06 -> Notes [2, 6, 7, 8, 12, 13]`
* **Threat Blocked & Architecture:** Validates resource configurations pre-deployment via `StartResourceEvaluation` (`EvaluationMode=PROACTIVE`) and polls `GetResourceEvaluationSummary` using CloudFormation resource schemas.
* **Trade-offs:** Proactive evaluation flags non-compliant payloads before deployment but does not block infrastructure provisioning on its own.
* **Async Q&A:** *Q: Does Proactive mode block a CloudFormation stack from deploying?* **A:** No, it returns a compliance verdict that CI/CD gates must enforce. *Q: Which schema format is used?* **A:** `CFN_RESOURCE_SCHEMA`.

### `code_07_detective_ondemand_reevaluator.py`
* **Linked Notes:** `Subject-06 -> Notes [7, 13, 21]`
* **Threat Blocked & Architecture:** Triggers immediate detective compliance checks via `StartConfigRulesEvaluation` (capped at 25 rules) while gracefully catching `LimitExceededException` 1-minute cooldowns.
* **Trade-offs:** Excessive on-demand re-evaluations increase AWS Config rule evaluation charges.
* **Async Q&A:** *Q: What is the cooldown window for `StartConfigRulesEvaluation`?* **A:** AWS enforces a 1-minute cooldown per rule between on-demand re-evaluations. *Q: What is the maximum rules per API call?* **A:** 25 rules.
### `code_08_securityhub_cspm_sync_guard.py`
* **Linked Notes:** `Subject-06 -> Notes [5, 6, 11, 12, 21]`
* **Threat Blocked & Architecture:** Audits read-only Service-Linked Config Rules (`CreatedBy` / `securityhub-*`) and verifies AWS Security Hub CSPM integration status without triggering `INSUFFICIENT_SLCR_PERMISSIONS` errors.
* **Trade-offs:** Service-linked rules cannot be edited or deleted directly via Config APIs; they must be managed in the originating service.
* **Async Q&A:** *Q: Why do `PutConfigRule` or `DeleteConfigRule` fail on Security Hub rules?* **A:** Service-linked rules are owned by the source AWS service and throw `INSUFFICIENT_SLCR_PERMISSIONS`. *Q: How do you disable them?* **A:** Disable the control inside Security Hub CSPM.

### `code_09_org_config_rule_deployer.py`
* **Linked Notes:** `Subject-06 -> Notes [5, 11, 12]`
* **Threat Blocked & Architecture:** Deploys organization-wide `CLOUD_TRAIL_ENABLED` rules across all member accounts via `PutOrganizationConfigRule` with explicit `ExcludedAccounts` governance.
* **Trade-offs:** API/CLI-only deployment per region; new accounts without a Config Recorder retry for up to 7 hours.
* **Async Q&A:** *Q: Can Organization Admins see rules created by a Delegated Admin?* **A:** No, rules deployed by a Delegated Admin and Management Account are isolated in visibility. *Q: How long does AWS retry new member accounts?* **A:** Up to 7 hours.

### `code_10_managed_conformance_pack_guard.py`
* **Linked Notes:** `Subject-06 -> Notes [13, 14, 15, 16]`
* **Threat Blocked & Architecture:** Deploys single-account AWS Managed Conformance Packs (`Operational-Best-Practices-for-Amazon-S3.yaml`) with custom `ConformancePackInputParameters`.
* **Trade-offs:** AWS Managed Conformance Packs only support single-account/region deployment and cannot be deployed via `PutOrganizationConformancePack`.
* **Async Q&A:** *Q: Can you add or remove rules inside an AWS Managed Conformance Pack?* **A:** No, membership is read-only, though rule parameters can be customized. *Q: How are AWS updates announced?* **A:** Via CloudWatch Metrics.

### `code_11_custom_org_conformance_pack.py`
* **Linked Notes:** `Subject-06 -> Notes [14, 15, 21]`
* **Threat Blocked & Architecture:** Enforces immutable organization-wide compliance baselines via `PutOrganizationConformancePack` using custom YAML templates and `NameOfRuleParamNameOfRuleParameter` parameters.
* **Trade-offs:** Requires a `DeliveryS3Bucket` prefixed with `awsconfigconforms` and regional rule availability verification before deployment.
* **Async Q&A:** *Q: What formula names parameters in custom conformance packs?* **A:** `NameOfRule + Param + NameOfRuleParameter`. *Q: Does a conformance pack guarantee legal compliance?* **A:** No, it verifies technical configuration only.

### `code_12_config_delegated_admin_enforcer.py`
* **Linked Notes:** `Subject-06 -> Notes [17, 18]`
* **Threat Blocked & Architecture:** Registers a Delegated Administrator on the Management Account for both `https://amazonaws.com` and `https://amazonaws.com` service principals.
* **Trade-offs:** Must be executed via AWS CLI/API from the Organizations Management Account.
* **Async Q&A:** *Q: Why register two separate service principals for AWS Config?* **A:** `https://amazonaws.com` handles multi-account data aggregation while `https://amazonaws.com` governs org rules and conformance packs.

### `code_13_multi_account_aggregator_guard.py`
* **Linked Notes:** `Subject-06 -> Notes [16, 17, 18, 21]`
* **Threat Blocked & Architecture:** Centralizes multi-account, multi-region configuration and compliance visibility via `PutConfigurationAggregator` and `PutAggregationAuthorization` at zero extra aggregator fee.
* **Trade-offs:** Provides a read-only centralized view; rules cannot be pushed from the aggregator account to source accounts.
* **Async Q&A:** *Q: How long does a console authorization request stay pending in a source account?* **A:** 7 days. *Q: Is explicit authorization needed for Organization Aggregators?* **A:** No, only for individual non-organization source accounts.

### `code_14_ai_data_optout_policy_guard.py`
* **Linked Notes:** `Subject-06 -> Notes [18]`
* **Threat Blocked & Architecture:** Attaches an AWS Organizations `AISERVICES_OPT_OUT_POLICY` at the Root level so AWS Config content is never used for AI model training or service improvement.
* **Trade-offs:** Locks opt-out across all child OUs and accounts (`@@operators_allowed_for_child_policies: [@@none]`).
* **Async Q&A:** *Q: What happens to historical content when `AISERVICES_OPT_OUT_POLICY` is enabled?* **A:** Any previously stored content is deleted and future collection is blocked. *Q: Which other security services honor this policy?* **A:** GuardDuty, Security Lake, and Security Hub.
