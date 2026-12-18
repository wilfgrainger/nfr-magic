# Changelog

## 0.3.0 (2026-12-18)

From a three-loop review (code read, real-repo runs, product). Every fix has a regression test.

- **Fixed:** scan crash on CloudFormation YAML with unquoted dates when PyYAML is installed.
- **Trust:** pass, fail and partial verdicts that cite a file need a line and a quote of 12+ characters; path containment uses realpath; severity is validated; stale and rejected verdicts return to the front of the queue; `report` no longer rewrites agent-findings.json (fingerprints live in verdict-state.json).
- **Accuracy:** credentials judged on the value; test-fixture secrets are review items; IAM Deny guardrails no longer flagged; `model.eval()` no longer flagged; resource links need real references; values set by variables are review items; unexpanded modules and non-AWS IaC are reported. django went from 404 to 47 failing findings, juice-shop from 339 to 85.
- **New:** `--tf-plan` (terraform show -json), Kubernetes pack, `diff` and `ci --base` (gate on new findings, sticky PR comment), `init`, `doctor`, `--json` output, Claude Code plugin (command, skill, verifier agent, MCP, pre-push gate).
- **MCP:** protocol negotiation, resource templates, `nfr_review` prompt, batch verdicts, atomic locked writes.
- **Score:** undecided checks count as 0, and the report shows % decided and how many control mappings a person has reviewed.
- **Speed:** linear architecture derivation and cached line offsets (aws-cloudformation-templates: 173 s to 3 s).
- **Benchmark:** real-world corpus set and before/after counts on four public repos.
- **Install:** the GitHub Action installs its own checkout; docs install from GitHub until a PyPI release.
- **Static sites and edge platforms:** found by scanning a Cloudflare Pages PWA. `_headers`, netlify.toml and vercel.json count as security headers; wrangler, Netlify, Vercel, Fly, Render, App Engine, Firebase and Pulumi configs are reported as outside the detectors instead of "no IaC"; ignoring an error from close() or similar cleanup is a review item; Playwright or Testing Library accessibility assertions count as partial.
- **Safe outputs:** CSV cells that start like a formula are defused; SARIF locations are percent-encoded URIs (checked against the SARIF 2.1.0 schema); UTF-16 and BOM files are read; one lock per output folder, so parallel scans, reports and verdict writes don't read half-written files.
- **Hardening:** stress-tested on hostile files, ten public repos and fuzzed verdicts and MCP messages. Files not read (over 2 MB, broken links) are reported; symlinks never lead out of the repo; a missing path or unreadable plan exits cleanly; malformed verdicts are rejected, not crashes; the MCP server survives any input line. Fewer false positives on secret names, ARNs and hashes, docs examples, log message text, js-yaml, `def eval` and Lambda base images.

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
