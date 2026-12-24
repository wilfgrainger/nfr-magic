"""Baseline comparison: gate on what a change introduces, not on a repo's whole history.

Findings carry stable IDs (check + file + what was found, not the line), so the same issue keeps its ID
when code moves. A baseline is either a findings.json from an earlier run or a git ref that is scanned
in a temporary worktree with the same settings.
"""
import json, os, re, shutil, subprocess, sys, tempfile

SEV = ["critical", "high", "medium", "low", "info"]


def open_findings(doc):
    """ID -> every open finding with that ID. IDs leave out the line, so a repeat of the same violation in one
    file shares an ID: counting them is what lets a second occurrence show up as new."""
    out = {}
    for r in doc.get("results", []):
        for f in r["findings"]:
            if f["status"] == "fail":
                out.setdefault(f["id"], []).append(dict(f, check=r["id"]))
    for f in doc.get("external", []):  # scanner findings that map to no check still gate
        out.setdefault(f["id"], []).append(dict(f, check="EXTERNAL"))
    return out


def baseline_from_ref(root, ref, scan_argv):
    """Scan `ref` of the repo at `root` in a throwaway worktree and return its findings document."""
    from .cli import main
    tmp = tempfile.mkdtemp(prefix="nfr-magic-base-")
    wt = os.path.join(tmp, "wt")
    try:
        r = subprocess.run(["git", "-C", root, "worktree", "add", "--detach", wt, ref], capture_output=True, text=True)
        if r.returncode:
            print("Could not check out %s for the baseline: %s" % (ref, r.stderr.strip()), file=sys.stderr)
            sys.exit(2)
        # scan the same sub-folder of the repo as the head scan did
        sub = subprocess.run(["git", "-C", root, "rev-parse", "--show-prefix"], capture_output=True, text=True).stdout.strip()
        out = os.path.join(tmp, "out")
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            main(["scan", os.path.join(wt, sub), "--out", out] + scan_argv)
        return json.load(open(os.path.join(out, "findings.json"), encoding="utf-8"))
    finally:
        subprocess.run(["git", "-C", root, "worktree", "remove", "--force", wt], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)


def compare(base_doc, cur_doc):
    base, cur = open_findings(base_doc), open_findings(cur_doc)
    key = lambda f: (SEV.index(f["severity"]) if f["severity"] in SEV else 9, f["check"], f.get("file") or "", f.get("line") or 0)
    only_in = lambda a, b: sorted((f for i in a for f in a[i][len(b.get(i, [])):]), key=key)
    return {"new": only_in(cur, base), "fixed": only_in(base, cur),
            "unchanged": sum(min(len(v), len(base.get(i, []))) for i, v in cur.items())}


def _md(s, n=140):
    """One inert table cell: no line breaks, markup, mentions or comment markers from scanned content."""
    s = re.sub(r"\s+", " ", str(s or ""))[:n]
    return re.sub(r"[|`<>@\[\]!*_#\\]", lambda m: "&#%d;" % ord(m.group()), s)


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
            where = "%s:%s" % (_md(f["file"]), _md(f.get("line"))) if f.get("file") else "repo"
            L.append("| %s | %s | %s | %s |" % (_md(f["severity"]), _md(f["check"]), where, _md(f.get("message"))))
        if len(d["new"]) > limit:
            L.append("| | | | …and %d more |" % (len(d["new"]) - limit))
        L.append("")
    sup = [f for r in cur_doc.get("results", []) for f in r["findings"] if f["status"] == "suppressed"]
    if sup:
        inline = sum(1 for f in sup if (f.get("suppression") or {}).get("by") == "inline marker")
        L += ["Suppressed and not counted: %d (%d by inline comment, %d by config). Check that each one is intended." %
              (len(sup), inline, len(sup) - inline), ""]
    s = cur_doc.get("summary") or {}
    if s.get("score") is not None:
        L.append("Score %s%% · %s%% of checks decided · commit `%s`" % (s["score"], s.get("decided_pct"), _md(cur_doc["meta"].get("commit"))))
    if report_url:
        L.append("")
        L.append("[Open the full report](%s)" % report_url)
    L += ["", "<sub>Advisory, evidence-linked review. Not a certification. Findings that existed before this change are not counted.</sub>"]
    return "\n".join(L)
