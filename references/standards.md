# Standards packs

Run `python3 scripts/nfr_magic.py standards` for the live list. `nfr_magic/data/standards.json` is the source of truth, including every valid control ID per pack.

| Pack | Standard | Version | IDs cited as | Licence handling |
|---|---|---|---|---|
| `owasp-asvs` | OWASP ASVS | 5.0.0 (May 2025) | Section, e.g. `V8.2` | CC BY-SA 4.0. Full requirement text bundled in `nfr_magic/data/asvs/asvs-5.0.0.csv` |
| `owasp-top10` | OWASP Top 10 | 2025 | `A01:2025` | CC BY-SA 4.0. CWE lists in `nfr_magic/data/cwe-top10-2025.json` |
| `owasp-llm` | OWASP Top 10 for LLM Apps | 2025 | `LLM01:2025` | CC BY-SA 4.0 |
| `cis-controls` | CIS Controls | 8.1 | Control `6` or safeguard `6.5` | CC BY-NC-ND 4.0. IDs only, no text |
| `cis-aws` | CIS AWS Foundations Benchmark | 7.1.0 | Section (IAM, Storage, Logging, Monitoring, Networking) | IDs only. Recommendation-level IDs arrive via SARIF from benchmark scanners |
| `ncsc-caf` | NCSC Cyber Assessment Framework | 4.0 | Principle `B2` or outcome `B2.a` | IDs only |
| `cyber-essentials` | Cyber Essentials IT Infrastructure | 3.3 | `CE-FW`, `CE-SC`, `CE-SUM`, `CE-UAC`, `CE-MP` | IDs only |
| `nist-csf` | NIST CSF | 2.0 | Category, e.g. `PR.AA` | Public domain |
| `uk-gdpr` | UK GDPR / DPA 2018 (as amended) | current | `Art.32` | Open Government Licence |
| `pra-opres` | PRA Operational Resilience, SS1/21, SS1/26 | current | Topic, e.g. `SS1/21:ImpactTolerance` | References only |
| `pra-outsourcing` | PRA SS2/21 (March 2026 update) | current | Topic, e.g. `SS2/21:ExitPlanning` | References only |
| `fca-sysc` | FCA SYSC 15A, SYSC 8, PS26/2 | current | Chapter or policy statement | References only |
| `pra-model-risk` | PRA SS1/23 | current | `SS1/23:P1`–`P5` | References only |
| `dora` | EU DORA 2022/2554 | in force 2025-01-17 | `Art.9` | EU law |
| `pci-dss` | PCI DSS | 4.0.1 | `Req.8.4` | IDs only |
| `iso27001` | ISO/IEC 27001:2022 Annex A | 2022 | `A.8.24` | IDs only |
| `iso25010` | ISO/IEC 25010:2023 quality model | 2023 | Characteristic name | Names only |
| `wcag22` | WCAG | 2.2 | Conformance level | W3C licence |

## How mappings work

- Each check maps to the most specific ID the maintainers are confident of. Control-level IDs (`CIS 6`, `CAF B5`) are used where a safeguard-level mapping would be guesswork.
- A control's status is the worst status of all checks mapped to it. This is deliberately conservative.
- Imported SARIF findings attach to a check through CWE. Anything unmatched is listed separately with its OWASP Top 10:2025 category derived from CWE.

## Adding a check or pack

1. Add the check to `nfr_magic/data/checks.json` with `id`, `title`, `severity`, `applies`, `method` (`auto`, `auto+agent` or `agent`), `requirement`, `verify`, `fix`, `mappings`, `detectors`, `cwes` and `keywords`.
2. For a new pack, add it to `nfr_magic/data/standards.json` with its full list of valid `ids` and its licence note.
3. Write any new detector as `det_<name>(ctx)` in `nfr_magic/detectors.py`, returning `Hit` objects.
4. Run `python3 scripts/nfr_magic.py validate`. It rejects unknown standards, unknown control IDs and unknown detectors. Then regenerate `references/checks.md` with `python3 scripts/nfr_magic.py catalogue --output references/checks.md`.

## Version drift

Standards update on their own cycles (Cyber Essentials yearly in April, CIS Benchmarks monthly, OWASP Top 10 roughly every four years). Check the versions in `standards.json` against the issuing bodies before an audit, and update the IDs and versions together.

## Citations and provenance

- Citations carry the pack version: `pack@version:ID`, e.g. `ncsc-caf@4.0:B5`, `pci-dss@4.0.1:Req.8.4`.
- Every check-to-control mapping has a record in `nfr_magic/data/provenance.json`: relationship (`direct`, `partial`, `related`), a one-line rationale in our own words, source, status (`proposed` or `reviewed`), reviewer and date. `nfr-magic validate` fails if a mapping has no record.
- A mapping becomes `reviewed` only when a named person with relevant expertise has checked it against the standard (see GOVERNANCE.md). The report shows reviewed and proposed mappings differently.
