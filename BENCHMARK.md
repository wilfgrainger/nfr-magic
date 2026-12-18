# Benchmark

Deterministic layer only, against the nfr-goat corpus in `corpus/` (flawed and compliant fixtures with traps). Agent judgement is not scored here. Reproduce with `nfr-magic bench`.

> Caveat: the corpus was written by the maintainers alongside the detectors, so these numbers show the detectors behave as specified, not real-world accuracy. Independent fixtures and real-repo results are welcome (see CONTRIBUTING.md).

| Metric | Value |
|---|---|
| Precision | 100% |
| Recall | 100% |
| True positives | 46 |
| False negatives | 0 |
| False positives | 0 |
| True negatives | 38 |

## Per check

| Check | TP | FN | FP | TN |
|---|---|---|---|---|
| NM-COST-001 | 1 | 0 | 0 | 1 |
| NM-MAINT-001 | 1 | 0 | 0 | 1 |
| NM-MAINT-004 | 2 | 0 | 0 | 2 |
| NM-OBS-001 | 0 | 0 | 0 | 1 |
| NM-OBS-002 | 1 | 0 | 0 | 1 |
| NM-OBS-005 | 2 | 0 | 0 | 1 |
| NM-OPS-001 | 1 | 0 | 0 | 1 |
| NM-OPS-002 | 1 | 0 | 0 | 1 |
| NM-PERF-001 | 1 | 0 | 0 | 1 |
| NM-PRIV-001 | 1 | 0 | 0 | 1 |
| NM-PRIV-002 | 1 | 0 | 0 | 1 |
| NM-PRIV-003 | 1 | 0 | 0 | 0 |
| NM-RES-001 | 1 | 0 | 0 | 1 |
| NM-RES-002 | 1 | 0 | 0 | 1 |
| NM-RES-003 | 2 | 0 | 0 | 1 |
| NM-RES-004 | 1 | 0 | 0 | 1 |
| NM-RES-005 | 1 | 0 | 0 | 1 |
| NM-RES-006 | 1 | 0 | 0 | 1 |
| NM-RES-007 | 2 | 0 | 0 | 1 |
| NM-RES-008 | 1 | 0 | 0 | 0 |
| NM-SEC-001 | 1 | 0 | 0 | 1 |
| NM-SEC-003 | 1 | 0 | 0 | 1 |
| NM-SEC-010 | 1 | 0 | 0 | 1 |
| NM-SEC-012 | 2 | 0 | 0 | 1 |
| NM-SEC-013 | 2 | 0 | 0 | 2 |
| NM-SEC-014 | 1 | 0 | 0 | 1 |
| NM-SEC-015 | 2 | 0 | 0 | 1 |
| NM-SEC-020 | 1 | 0 | 0 | 1 |
| NM-SEC-021 | 1 | 0 | 0 | 1 |
| NM-SEC-025 | 1 | 0 | 0 | 1 |
| NM-SEC-026 | 1 | 0 | 0 | 1 |
| NM-SEC-027 | 1 | 0 | 0 | 1 |
| NM-SEC-030 | 2 | 0 | 0 | 1 |
| NM-SEC-031 | 2 | 0 | 0 | 1 |
| NM-SEC-033 | 1 | 0 | 0 | 1 |
| NM-SUP-001 | 1 | 0 | 0 | 1 |
| NM-SUP-004 | 1 | 0 | 0 | 1 |
| NM-SUP-005 | 1 | 0 | 0 | 1 |

## Misses

None.
