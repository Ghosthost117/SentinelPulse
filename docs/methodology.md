# Assessment methodology and data contract

## Input

`fixtures/demo.json` is the reference for the normalized schema (version 1). `source_type` is `synthetic` or `offline_export`; neither is independently authenticated. `workspace` is a display name, `as_of` is the snapshot date. `scope` declares nonempty unique telemetry sources, ATT&CK technique IDs, identity scenarios and automation scenarios. Inventory arrays: `sources` (unique name, enabled, last_event), `rules` (unique ID, name, severity, enabled, owner, last_review, tested, runbook, techniques, identity_scenarios, required_sources and 90-day alert counts), `automations` (unique scenario, enabled, tested, disruptive, approval_gate). Dates use YYYY-MM-DD and may not be later than as_of. Missing or null last_event/last_review means no evidence. Alert counts require 0 <= benign_alerts <= reviewed_alerts <= alerts_90d. Booleans must be JSON booleans. The engine does not authenticate the input or verify claims about rule testing.

## Scoring

| Dimension | Denominator | Pass condition |
|---|---|---|
| Telemetry coverage | In-scope sources | Enabled and last event at most one calendar day old |
| Rule quality | Four checks per enabled rule | Assigned owner; review in last 90 days; tested flag; all declared source dependencies healthy |
| MITRE coverage | In-scope technique IDs | At least one enabled, tested rule with healthy dependencies mapped to exact technique |
| Identity monitoring | In-scope scenarios | At least one enabled, tested rule with healthy dependencies mapped to scenario |
| Automation maturity | In-scope scenarios | Enabled, tested and approval gate for disruptive actions |
| IR integration | Enabled high/critical rules | Owner and runbook present |

Dimension scores = 100 * passed / total rounded to one decimal. Overall = equal-weight mean of the six rounded dimension scores, rounded to one decimal. Empty dimensions are N/A and suppress the overall score. Scope, input evidence and thresholds must match for meaningful comparisons; a smaller scope can artificially increase the score. The fixed one-day freshness threshold may be unsuitable for quiet data sources. These heuristics are not validated estimates of breach risk. Correlated gaps can affect multiple dimensions by design.

## Findings and roadmap

High priority includes missing/stale scoped sources, unhealthy rule prerequisites, identity gaps, unapproved disruptive automation and missing ownership/runbooks on high-severity detections. Medium includes rule hygiene, scoped ATT&CK gaps, incomplete automation and high benign share among at least 20 reviewed alerts (>=60%). Low includes zero alerts over 90 days. Time horizons are illustrative recommendations, not service commitments. Multiple findings can refer to the same root cause; deduplicate during remediation planning. No alerts are disabled and no containment action is executed.

## Threat model and deployment boundary

The local CLI trusts the operator to supply a correctly scoped, authorized inventory. It validates types, IDs, date boundaries and counts; escapes untrusted strings in HTML; makes no network calls. The report contains internal control gaps and should be considered sensitive when using real data. No access control or encryption is implemented for local files. Do not expose the report as a public service or feed untrusted oversized files. A future Azure adapter should use least-privilege read access, explicit consent, pagination, rate-limit handling, snapshot consistency and provenance. Store tokens outside code and avoid exporting raw sensitive logs. Rule quality is an assessment of documented metadata, not actual KQL correctness.

## Snapshot comparison (v0.2)

The comparison takes two raw version-1 inventories and reassesses both using methodology 1.0. Dates must increase; workspace display name and source type must match. Scope fingerprints compare the four defined scope lists ignoring list order. The workspace name is not a stable authenticated resource identifier. For actual use, independently verify the workspace identity and collection process.

Each dimension reports before/after scores, point differences and check counts. Checks are joined by dimension and check name. A gap becoming a pass is improved; a pass becoming a gap is regressed; absent/present keys are added or removed. These changes are only as trustworthy as the supplied inventory. Changing rule populations can change denominators even if declared scope matches; inspect added and removed checks. N/A differences remain N/A.

The inventory SHA-256 is computed over canonical JSON (sorted object keys, compact separators, UTF-8); array order is preserved. Scope SHA-256 sorts the four scope lists. Neither fingerprint authenticates the origin or proves evidence integrity unless independently trusted. No raw customer data should be committed to the public repository.
