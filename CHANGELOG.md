# Changelog

## 0.2.0 (2026-12-18)

- Renamed from Bulwark to nfr-magic. Licence changed to Apache-2.0; ASVS text separated under CC BY-SA 4.0.
- Verdicts are validated (`verify`): cited files, lines and quotes must check out. New `not_determinable` status and per-verdict confidence. Verdicts go stale when evidence changes.
- Agent workflow: `status`, `summary`, `arch`; assumptions for compensating controls; inline `nfr-magic: ignore` markers.
- Versioned citations (`pack@version:ID`) and per-mapping provenance.
- Stable finding IDs; SARIF `partialFingerprints`.
- Exports: AWS Security Hub ASFF, OSCAL 1.1.2 assessment results, CSV.
- Imports: Checkov, Trivy, Prowler OCSF, Semgrep, gitleaks, OSV-Scanner and any SARIF.
- MCP server (`nfr-magic mcp`).
- nfr-goat benchmark corpus, `bench` command and unit tests.
- Report redesign: mission-control dark theme, severity shapes, coverage rings, minimap, keyboard shortcuts, audit and print view, provenance block.
- GitHub Action, GitLab template, pre-commit hook, release workflow with Trusted Publishing, attestations and SBOM; project website and AWS hosting template.

## 0.1.0

- First version: 69 checks, 52 detectors, 18 standards packs, interactive map, CI gate.
