# CI and integrations

`nfr-magic ci` runs scan, render and gate in one step. It exits 1 when anything at or above `--fail-on` is open. It makes no network calls and never calls a model.

## GitHub Action

```yaml
name: nfr-magic
on: [pull_request, workflow_dispatch]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  nfr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # v4
        with: {persist-credentials: false}
      - uses: OWNER/nfr-magic@<sha>  # v0.2.0
        with:
          standards: uk-fs
          fail-on: high
          import: "reports/*.json reports/*.sarif"   # optional scanner output
```

The action installs from PyPI, runs `ci`, writes the summary to the job summary, uploads SARIF (category `nfr-magic-<inputs>`), keeps `.nfr-magic/` as an artifact and then applies the gate. It needs no secrets. Pin every action to a full commit SHA; NM-SUP-005 flags tag-pinned third-party actions.

Without the action: `uvx nfr-magic ci . --standards uk-fs --fail-on high`, or vendor the skill and call `python3 tools/nfr-magic/scripts/nfr_magic.py ci ...`.

## GitLab CI

`include:` [`ci-templates/gitlab-ci.yml`](../ci-templates/gitlab-ci.yml). Set `NFR_STANDARDS`, `NFR_FAIL_ON` and `NFR_INPUTS` as variables.

## pre-commit

```yaml
repos:
  - repo: https://github.com/OWNER/nfr-magic
    rev: v0.2.0
    hooks: [{id: nfr-magic}]
```

Runs at `pre-push` with `--fail-on high`.

## Scanner imports

`--import` (and `--sarif-in`) accept SARIF from any tool plus the native JSON of Checkov, Trivy, Prowler (OCSF), Semgrep, gitleaks and OSV-Scanner. Findings are mapped to checks by CWE first, then by rule ID and text; anything unmapped is listed separately. Where a detector and an import report the same file and line, they merge into one finding with both sources.

## Exports

| Command | Output | For |
|---|---|---|
| `nfr-magic export --format asff --account 123456789012 --region eu-west-2` | `securityhub-asff.json` | `aws securityhub batch-import-findings` |
| `nfr-magic export --format oscal` | `oscal-assessment-results.json` | OSCAL 1.1.2 tooling and GRC platforms |
| `nfr-magic export --format csv` | `findings.csv` | Spreadsheets |

## MCP server

`nfr-magic mcp` speaks MCP over stdio (standard library only). Register it with `{"command": "uvx", "args": ["nfr-magic", "mcp"]}`. `nfr_record_verdict` validates evidence server-side and returns the reason when it rejects.

## Agent review in CI (optional)

[`ci-templates/github-agent-review.yml`](../ci-templates/github-agent-review.yml) runs the judgement layer with Claude on Amazon Bedrock:

- `pull_request` only, never `pull_request_target`, and skipped for forks.
- AWS access through GitHub OIDC; scope the role to `bedrock:InvokeModel` on one model.
- The agent may only write `.nfr-magic/agent-findings.json`; `nfr-magic verify` checks every verdict before the report renders.
- Scanned content is treated as data.

## Gate policy suggestions

| Stage | Setting |
|---|---|
| Pull requests | `--fail-on high` |
| Release to production | `--fail-on high --strict` (unresolved and abstained items also block) |
| Nightly on main | `--fail-on medium`, report kept as an artifact |

The deterministic gate covers detector findings, imports and previously recorded verdicts. Run an agent review periodically and commit `agent-findings.json` so decisions carry forward; verdicts go stale automatically when their cited evidence changes.
