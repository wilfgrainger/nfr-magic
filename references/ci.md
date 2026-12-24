# CI and integrations

`nfr-magic ci` runs scan, render and gate in one step. It exits 1 when anything at or above `--fail-on` is open, and 2 when the tool itself could not run (bad config, unreadable import, edited findings file), so a tool error is never mistaken for a pass. It makes no network calls and never calls a model.

## GitHub Action

```yaml
name: nfr-magic
on: [pull_request, workflow_dispatch]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
  pull-requests: write     # for the sticky PR comment
jobs:
  nfr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<sha> # v4
        with: {persist-credentials: false, fetch-depth: 0}   # fetch-depth for new-only gating
      - uses: OWNER/nfr-magic@<sha>  # v0.4.0
        with:
          standards: uk-fs
          fail-on: high
          import: "reports/*.json reports/*.sarif"   # optional scanner output
```

The action installs its own checkout (or a PyPI version if you set `version`), runs `ci`. On pull requests it gates only on findings that are new since the base branch (`new-only`, default on) and posts one sticky comment with new and fixed findings (`comment`). It writes the summary to the job summary, uploads SARIF (category `nfr-magic-<inputs>`), keeps `.nfr-magic/` as an artifact and then applies the gate. It needs no secrets. Pin every action to a full commit SHA; NM-SUP-005 flags tag-pinned third-party actions.

Without the action: `uvx --from git+https://github.com/wilfgrainger/nfr-magic@f09e8c0982d5f6c4055484bddceeae39928fd8cb nfr-magic ci . --standards uk-fs --fail-on high --base origin/main`, or vendor the skill and call `python3 tools/nfr-magic/scripts/nfr_magic.py ci ...`.

## GitLab CI

`include:` [`ci-templates/gitlab-ci.yml`](../ci-templates/gitlab-ci.yml). Set `NFR_STANDARDS`, `NFR_FAIL_ON` and `NFR_INPUTS` as variables.

## pre-commit

```yaml
repos:
  - repo: https://github.com/OWNER/nfr-magic
    rev: <sha>  # v0.4.0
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

`nfr-magic mcp` speaks MCP over stdio (standard library only). It only reads and writes under the folder it is started in. Register it with `{"command": "uvx", "args": ["--from", "git+https://github.com/wilfgrainger/nfr-magic@f09e8c0982d5f6c4055484bddceeae39928fd8cb", "nfr-magic", "mcp"]}`. `nfr_record_verdict` and `nfr_record_verdicts` validate evidence server-side and return the reason when they reject. Resource templates expose the queue, findings and report (`nfr-magic://queue?out=PATH`), and the `nfr_review` prompt runs a whole review.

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

The deterministic gate covers detector findings, imports and previously recorded verdicts. `ci` never applies a verdict file it finds in the output folder, because a pull request can put one there. To carry agent decisions forward, keep `agent-findings.json` somewhere the pull request cannot change (for example, fetched from the base branch) and pass it with `--reviews`. Verdicts go stale when their cited evidence changes; a stale pass is dropped, a stale fail keeps blocking until it is re-reviewed. With `--base`, `.nfr-magic.json` is read from the base branch, and imported scanner findings always count as new (pass the default branch's `findings.json` as `--baseline` to compare them).
