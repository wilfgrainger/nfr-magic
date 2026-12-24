# nfr-magic for Claude Code

```
/plugin marketplace add wilfgrainger/nfr-magic
/plugin install nfr-magic@nfr-magic
```

What you get:

- **`/nfr-review [path] [standards]`** runs a full review: scan, decide each check with cited evidence, independent verification, report.
- **`nfr-review` skill** with the review method, so Claude does this well when you just ask for an NFR or compliance review.
- **`nfr-verifier` agent** re-checks every pass, fail and partial verdict against the cited code without reading the first reviewer's reasoning. Disputed verdicts become `not_determinable`.
- **MCP server** (`nfr-magic mcp`, run with `uvx`): scan, queue, batch verdicts with server-side evidence checks, render.
- **Pre-push gate.** Before Claude runs `git push`, it scans against the upstream branch and blocks on new findings at or above high. It also blocks if the scan cannot run. Turn it off with `NFR_MAGIC_PUSH_GATE=off`, or set `NFR_MAGIC_FAIL_ON`.

Needs Python 3.9+ and `uv` (or `pip install git+https://github.com/wilfgrainger/nfr-magic@f09e8c0982d5f6c4055484bddceeae39928fd8cb`). `uvx` fetches that pinned commit from GitHub the first time; the review itself runs offline and sends nothing anywhere.
