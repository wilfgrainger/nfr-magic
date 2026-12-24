# Changelog

## 0.4.0 (2026-12-24)

Release 1 of the oversight-layer plan: no new features, a gate that cannot be switched off from inside the change it is gating. Every fix has a regression test (`tests/test_gate_r1.py`, `test_detectors_r1.py`, `test_outputs_r1.py`).

**Changes that can alter an existing pipeline's result**

- A suppression needs a target (`check`, `finding` or `path`), `reason`, `by` and `expires` as a real date. Anything less is not applied.
- An inline `nfr-magic: ignore` needs a reason and counts only on the cited line or the comment line directly above it. Inline and config suppressions are counted in the gate output and the PR comment.
- With `--base`, `.nfr-magic.json` is read from the base branch. `ci` ignores a verdict file found in the output folder; pass `--reviews FILE`.
- Tool and input errors exit 2; a failed gate still exits 1. A missing or unreadable `--import` file is an error, not a warning.
- Detectors answer "needs review" where they cannot see (Terraform modules, unread CloudFormation resources, Helm templates, languages with no rule), so scores on existing repos will move.

**Gate**

- Dismissing a finding as a false positive needs file, line and quote, and only for that check's own findings.
- A stale fail verdict keeps blocking until re-reviewed.
- Pull-request mode: a repeat of an existing violation counts as new; `--strict` and unmapped scanner findings are honoured; the baseline scans the same sub-folder.
- Imports: package vulnerabilities in one file are no longer merged into one finding; a merge keeps the higher severity; malformed files are rejected without a traceback.
- `gate` refuses a findings.json edited after it was written, treats unknown statuses and severities as blocking, and fails when nothing was scanned.
- Config values are type-checked. PR comment content from scanned files is inert.

**Detectors**

- Fixed a scan hang on Kubernetes manifests using `generateName`; long single lines are capped.
- Terraform: trailing and block comments, `dynamic` and list-form ingress, 80-443 ranges, wildcard IAM actions anywhere in a list, managed admin policies, unquoted `AWS = "*"`, `*.tf.json`, more data-store types.
- CloudFormation YAML without PyYAML: resources whose first key is not `Type`, list-form actions, `DeletionPolicy`.
- False alarms removed: `nodes/` and similar paths read as DES, calls cut at the first bracket, `FROM <earlier stage>`, card numbers triggered by file names like `company`.
- A keyword in `package.json` or a commented-out CI step no longer counts as a control. `nfr-magic: ignore-file` files are listed as skipped.

**Outputs, MCP, supply chain**

- Report: script injection through `architecture.json` closed, a Content-Security-Policy added, a file name can no longer blank the report or inject Markdown.
- MCP server is confined to the folder it starts in, or `--root`.
- Every documented install is pinned to a commit; `init` emits a release tag, not `main`. The pre-push hook fails closed.
- Release workflow checks the tag against the version and the default branch, and runs tests first. The project now scans itself in CI.
- Benchmark: 31 cases, with the unscored checks named in the headline.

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
