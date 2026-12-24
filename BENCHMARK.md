# Benchmark

**31 cases, all maintainer-written. 16 checks that have detectors are not scored at all, including NM-PRIV-005 (high), NM-AI-002 (high), NM-AI-003 (high).** The percentages below say the detectors match these cases; they are not a measure of real-world accuracy.

Deterministic layer only, against the nfr-goat corpus in `corpus/` (flawed and compliant fixtures with traps). Agent judgement is not scored here. Reproduce with `nfr-magic bench`.

> Caveat: every case is maintainer-written. The `self` set was written alongside the detectors, so it shows they behave as specified. The `real-world` set reproduces false positives and misses found by running on public repos (below); before 0.3.0 it scored 89% precision and 93% recall, and the CloudFormation case crashed the scan. The `regression` set (r1-*) reproduces detector defects fixed in release 1. No set is an independent, labelled benchmark. Independent fixtures are welcome (see CONTRIBUTING.md).

| Metric | Value |
|---|---|
| Precision | 100% |
| Recall | 100% |
| True positives | 87 |
| False negatives | 0 |
| False positives | 0 |
| True negatives | 71 |

## By corpus set

| Set | Precision | Recall | TP | FN | FP | TN |
|---|---|---|---|---|---|---|
| real-world | 100% | 100% | 4 | 0 | 0 | 11 |
| regression | 100% | 100% | 33 | 0 | 0 | 18 |
| self | 100% | 100% | 50 | 0 | 0 | 42 |

## Real repositories

Open `fail` findings at default settings (code, iac, docs; uk-fs). Not labelled ground truth: juice-shop and terragoat are deliberately vulnerable, django is a framework. The drop is false positives removed (field names, translations, test fixtures, deliberate narrow excepts, Deny guardrails, values set by variables), checked by hand on samples.

| Repo | Commit | 0.2.0 | 0.3.0 | Main change |
|---|---|---|---|---|
| django/django | 75c3564 | 404 | 56 | 165 test-fixture secrets now review items; field names no longer credentials |
| juice-shop/juice-shop | e8f71c9 | 339 | 95 | 193 test-fixture secrets now review items; i18n strings no longer credentials |
| bridgecrewio/terragoat | 729f8da | 34 | 34 | Same findings; AWS doc example keys stay out |
| awslabs/aws-cloudformation-templates | a0f43bc | crash | 163 | YAML dates fixed; scan time 173 s → 3 s |

## Per check

| Check | TP | FN | FP | TN |
|---|---|---|---|---|
| NM-COST-001 | 1 | 0 | 0 | 1 |
| NM-MAINT-001 | 2 | 0 | 0 | 1 |
| NM-MAINT-002 | 1 | 0 | 0 | 0 |
| NM-MAINT-003 | 1 | 0 | 0 | 0 |
| NM-MAINT-004 | 3 | 0 | 0 | 2 |
| NM-OBS-001 | 0 | 0 | 0 | 1 |
| NM-OBS-002 | 1 | 0 | 0 | 1 |
| NM-OBS-005 | 2 | 0 | 0 | 1 |
| NM-OPS-001 | 1 | 0 | 0 | 1 |
| NM-OPS-002 | 1 | 0 | 0 | 1 |
| NM-PAY-001 | 0 | 0 | 0 | 1 |
| NM-PERF-001 | 1 | 0 | 0 | 1 |
| NM-PERF-002 | 1 | 0 | 0 | 2 |
| NM-PERF-003 | 1 | 0 | 0 | 0 |
| NM-PRIV-001 | 1 | 0 | 0 | 1 |
| NM-PRIV-002 | 1 | 0 | 0 | 1 |
| NM-PRIV-003 | 1 | 0 | 0 | 0 |
| NM-RES-001 | 1 | 0 | 0 | 1 |
| NM-RES-002 | 1 | 0 | 0 | 1 |
| NM-RES-003 | 6 | 0 | 0 | 8 |
| NM-RES-004 | 1 | 0 | 0 | 1 |
| NM-RES-005 | 1 | 0 | 0 | 1 |
| NM-RES-006 | 2 | 0 | 0 | 2 |
| NM-RES-007 | 3 | 0 | 0 | 5 |
| NM-RES-008 | 1 | 0 | 0 | 0 |
| NM-SEC-001 | 4 | 0 | 0 | 2 |
| NM-SEC-003 | 1 | 0 | 0 | 1 |
| NM-SEC-010 | 2 | 0 | 0 | 2 |
| NM-SEC-012 | 4 | 0 | 0 | 8 |
| NM-SEC-013 | 3 | 0 | 0 | 2 |
| NM-SEC-014 | 1 | 0 | 0 | 2 |
| NM-SEC-015 | 2 | 0 | 0 | 1 |
| NM-SEC-020 | 2 | 0 | 0 | 2 |
| NM-SEC-021 | 2 | 0 | 0 | 2 |
| NM-SEC-025 | 1 | 0 | 0 | 2 |
| NM-SEC-026 | 1 | 0 | 0 | 1 |
| NM-SEC-027 | 1 | 0 | 0 | 1 |
| NM-SEC-030 | 7 | 0 | 0 | 1 |
| NM-SEC-031 | 10 | 0 | 0 | 2 |
| NM-SEC-032 | 1 | 0 | 0 | 1 |
| NM-SEC-033 | 6 | 0 | 0 | 4 |
| NM-SUP-001 | 1 | 0 | 0 | 1 |
| NM-SUP-002 | 1 | 0 | 0 | 0 |
| NM-SUP-004 | 1 | 0 | 0 | 1 |
| NM-SUP-005 | 1 | 0 | 0 | 1 |

## Misses

None.
