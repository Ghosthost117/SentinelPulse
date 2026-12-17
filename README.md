# SentinelPulse

**Evidence-driven detection health assessment for Microsoft Sentinel.**

![Status](https://img.shields.io/badge/status-prototype-blue) ![Python](https://img.shields.io/badge/Python-3.11%2B-blue) [![CI](https://github.com/Ghosthost117/SentinelPulse/actions/workflows/ci.yml/badge.svg)](https://github.com/Ghosthost117/SentinelPulse/actions/workflows/ci.yml)

SentinelPulse evaluates a normalized, offline inventory of detection rules, telemetry, identity coverage and automation controls. It generates a transparent, scoped scorecard, a prioritized remediation roadmap, and comparable assessment snapshots. Built as an AI-assisted security engineering portfolio project; all demo inputs are fictional.

## Why this exists

A rule count is not a measure of protection. Detection teams need to understand which rules lack ownership or test evidence, which data dependencies are unhealthy, and where response processes are missing. SentinelPulse makes the assessment repeatable and each score traceable to specific evidence.

## Quick start

Python 3.11+; no third-party dependencies. From the repository root:

```bash
python -m sentinelpulse fixtures/demo.json --out reports
python -m sentinelpulse fixtures/followup.json --baseline fixtures/demo.json --out reports/followup
python -m unittest discover -s tests -t . -v
```

Open `reports/assessment.html` in a browser. The report is self-contained and also available in [`examples/assessment.html`](examples/assessment.html); download the raw HTML to open it locally. Machine-readable results are written to `reports/assessment.json`.

## Example assessment (synthetic)

| Dimension | Score | Passing checks |
|---|---:|---:|
| Telemetry coverage | 60.0 | 3/5 |
| Detection rule quality | 80.0 | 16/20 |
| MITRE coverage | 60.0 | 3/5 |
| Automation maturity | 50.0 | 2/4 |
| Identity monitoring | 75.0 | 3/4 |
| IR integration | 66.7 | 2/3 |
| Overall | 65.3 | Equal-weight mean |

14 findings are generated from six fictional rules, five of them enabled. Findings are observations, not confirmed incidents. See [`examples/assessment.json`](examples/assessment.json) for evidence and remediation actions.

## New in v0.2.0: track remediation over time

The fictional follow-up snapshot improves the overall score from **65.3 to 86.1 (+20.8 points)** and reduces findings from 14 to 8. Identity monitoring, however, regresses from 75 to 50. Comparison makes that deterioration visible.

| Dimension | Baseline | Follow-up | Change |
|---|---:|---:|---:|
| Telemetry coverage | 60.0 | 100.0 | +40.0 |
| Detection rule quality | 80.0 | 91.7 | +11.7 |
| MITRE coverage | 60.0 | 100.0 | +40.0 |
| Automation maturity | 50.0 | 75.0 | +25.0 |
| Identity monitoring | 75.0 | 50.0 | -25.0 |
| IR integration | 66.7 | 100.0 | +33.3 |

- Reassess both raw inventories using the same methodology.
- Reject changed declared scope, mismatched workspace labels or source types, and non-increasing snapshot dates.
- Distinguish improved, regressed, added and removed checks. Added/removed checks are not proof of remediation.
- Record canonical inventory and scope SHA-256 fingerprints and methodology version. These are reproducibility aids, not signatures or evidence of authenticity.
- Surface denominator changes and unavailable scores explicitly.

Open the [follow-up HTML report](examples/followup/assessment.html) locally or review the [structured results](examples/followup/assessment.json). The January 2027 follow-up is simulated, not a real future assessment. For a public demo, GitHub Pages can serve `docs/demo/index.html` by selecting the `main` branch and `/docs` folder in Settings → Pages. Only publish the synthetic example; never put customer reports in this repository.

## Architecture

```mermaid
flowchart TD
  A[Normalized offline inventory] --> B[Schema and integrity validation]
  B --> C[Six dimension scoring engine]
  C --> D[Evidence and prioritized findings]
  D --> E[JSON assessment]
  D --> F[Standalone HTML dashboard]
  G[Earlier inventory] --> H[Scope and provenance guard]
  A --> H
  H --> I[Check-level snapshot comparison]
  I --> F
  I --> E
```

## Scoring and safety

Each dimension is the percentage of its explicit checks passing. The overall score is the equal-weighted mean of the six dimension scores; if any dimension has no applicable checks, the overall score is unavailable. Missing evidence does not count as a pass. Coverage means eligible mapped rules for a declared scope, not comprehensive ATT&CK coverage or demonstrated effectiveness. Zero alerts are a review signal, not proof that a rule is broken. The benign proportion among reviewed alerts is not a population false-positive rate.

See [methodology](docs/methodology.md) for formulas, assumptions and data contract. The engine does not connect to Azure, run KQL, change rules, collect secrets or execute response actions. Real customer exports should be assessed locally, with explicit authorization, and never committed to public repositories.

## Tests and CI

38 unit tests cover scoring, validation, evidence handling, snapshot comparison, provenance, HTML escaping and CLI output. GitHub Actions runs the tests and verifies deterministic report output across Python 3.11–3.13. Local validation was performed on Python 3.13.5; hosted matrix results depend on successful repository upload.

## Roadmap

- v0.1: offline scoring, evidence, HTML dashboard and remediation roadmap.
- v0.2: longitudinal comparisons, scope guardrails, provenance and synthetic demo.
- v0.3 (planned): normalized read-only inventory adapter and explicit collection completeness.
- v0.4 (planned): lab-based KQL validation and review workflows.

This is a prototype, not an audited security certification or validated risk model. The thresholds are illustrative and should be calibrated to the organization's threat model and data collection cadence.
