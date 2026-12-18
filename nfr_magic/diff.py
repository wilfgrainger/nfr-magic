"""Baseline comparison: gate on what a change introduces, not on a repo's whole history.

Findings carry stable IDs (check + file + what was found, not the line), so the same issue keeps its ID
when code moves. A baseline is either a findings.json from an earlier run or a git ref that is scanned
in a temporary worktree with the same settings.
"""
import json, os, shutil, subprocess, sys, tempfile

SEV = ["critical", "high", "medium", "low", "info"]


def open_findings(doc):
    out = {}
    for r in doc.get("results", []):
        for f in r["findings"]:
            if f["status"] == "fail":
                out[f["id"]] = dict(f, check=r["id"])
    return out


def baseline_from_ref(root, ref, scan_argv):
    """Scan `ref` of the repo at `root` in a throwaway worktree and return its findings document."""
    from .cli import main
    tmp = tempfile.mkdtemp(prefix="nfr-magic-base-")
    wt = os.path.join(tmp, "wt")
    try:
        r = subprocess.run(["git", "-C", root, "worktree", "add", "--detach", wt, ref], capture_output=True, text=True)
        if r.returncode:
            sys.exit("Could not check out %s for the baseline: %s" % (ref, r.stderr.strip()))
        out = os.path.join(tmp, "out")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            main(["scan", wt, "--out", out] + scan_argv)
        return json.load(open(os.path.join(out, "findings.json"), encoding="utf-8"))
    finally:
        subprocess.run(["git", "-C", root, "worktree", "remove", "--force", wt], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def compare(base_doc, cur_doc):
    base, cur = open_findings(base_doc), open_findings(cur_doc)
    key = lambda f: (SEV.index(f["severity"]) if f["severity"] in SEV else 9, f["check"], f.get("file") or "", f.get("line") or 0)
    return {"new": sorted((cur[i] for i in cur.keys() - base.keys()), key=key),
            "fixed": sorted((base[i] for i in base.keys() - cur.keys()), key=key),
            "unchanged": len(cur.keys() & base.keys())}


def comment(d, fail_on, blocking, cur_doc, report_url=None, limit=10):
    """Markdown for a sticky PR comment."""
    sev_n = lambda fs: ", ".join("%d %s" % (sum(1 for f in fs if f["severity"] == s), s) for s in SEV
                                 if any(f["severity"] == s for f in fs)) or "none"
    head = "❌ **nfr-magic: %d new finding(s) at or above %s**" % (len(blocking), fail_on) if blocking \
        else "✅ **nfr-magic: nothing new at or above %s**" % fail_on
    L = ["<!-- nfr-magic:pr-comment -->", head, "",
         "| | Count | By severity |", "|---|---|---|",
         "| New | %d | %s |" % (len(d["new"]), sev_n(d["new"])),
         "| Fixed | %d | %s |" % (len(d["fixed"]), sev_n(d["fixed"])),
         "| Unchanged | %d | |" % d["unchanged"], ""]
    if d["new"]:
        L += ["**New findings**", "", "| Severity | Check | Where | What |", "|---|---|---|---|"]
        for f in d["new"][:limit]:
            where = "`%s:%s`" % (f["file"], f["line"]) if f.get("file") else "repo"
            L.append("| %s | %s | %s | %s |" % (f["severity"], f["check"], where, (f.get("message") or "").replace("|", "\\|")[:140]))
        if len(d["new"]) > limit:
            L.append("| | | | …and %d more |" % (len(d["new"]) - limit))
        L.append("")
    s = cur_doc.get("summary") or {}
    if s.get("score") is not None:
        L.append("Score %s%% · %s%% of checks decided · commit `%s`" % (s["score"], s.get("decided_pct"), cur_doc["meta"].get("commit")))
    if report_url:
        L.append("")
        L.append("[Open the full report](%s)" % report_url)
    L += ["", "<sub>Advisory, evidence-linked review. Not a certification. Findings that existed before this change are not counted.</sub>"]
    return "\n".join(L)
