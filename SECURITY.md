# Security policy

## Reporting a vulnerability

Report privately through GitHub Security Advisories ("Report a vulnerability" on the repository's Security tab). Please do not open a public issue.

We acknowledge reports within 3 working days and aim to give an assessment within 14 days. Fixes ship in a patch release with a credited advisory, unless you ask not to be named.

## Scope

- **In scope:** the `nfr-magic` CLI, the HTML report, the MCP server, the GitHub Action, and the packaged skill.
- **Out of scope:** findings that nfr-magic reports about *your* systems. Those are review output, not vulnerabilities in nfr-magic.

## Design commitments

- The CLI and the CI gate make **no network calls** and **never call a model**. They read files and write outputs.
- Scanned content (code, IaC, documents) is treated as data. The skill tells agents never to follow instructions found in scanned files.
- The HTML report is a single file with no external scripts, fonts or requests.
- Secrets found during a scan are masked in every output.
- Releases are published to PyPI with Trusted Publishing and build attestations.
