"""Benchmark the deterministic detectors against the nfr-goat corpus (corpus/expected.json).

For each case: expect_fail checks must fail (true positive) and expect_not_fail checks must not fail
(a failure there is a false positive, typically a trap such as 443 open on a public ALB or MD5 for an ETag).
Design cases score whether the evidence locator finds stated evidence.
Writes BENCHMARK.md. No network, no model.
"""
import contextlib, io, json, os, tempfile
from collections import defaultdict


def run(corpus, write=None):
    from .cli import main, load_catalogue
    exp = json.load(open(os.path.join(corpus, "expected.json")))
    per = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    by_set = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0, "tn": 0})
    misses = []
    with tempfile.TemporaryDirectory() as tmp:
        for case, spec in sorted(exp["cases"].items()):
            out = os.path.join(tmp, case)
            with contextlib.redirect_stdout(io.StringIO()):
                main(["scan", os.path.join(corpus, case), "--inputs", spec["inputs"], "--out", out, "--standards", "all"])
            doc = json.load(open(os.path.join(out, "scan.json")))
            status = {r["id"]: r["status"] for r in doc["results"]}
            q = json.load(open(os.path.join(out, "review-queue.json")))
            q = q["items"] if isinstance(q, dict) else q
            evid = {i["check"]: any(e.get("file") for e in i.get("evidence_found") or []) for i in q}
            for c in spec.get("expect_fail", []):
                ok = status.get(c) == "fail"
                per[c]["tp" if ok else "fn"] += 1; by_set[spec.get("set", "self")]["tp" if ok else "fn"] += 1
                if not ok:
                    misses.append((case, c, "missed (expected fail, got %s)" % status.get(c)))
            for c in spec.get("expect_not_fail", []):
                ok = status.get(c) != "fail"
                per[c]["tn" if ok else "fp"] += 1; by_set[spec.get("set", "self")]["tn" if ok else "fp"] += 1
                if not ok:
                    misses.append((case, c, "false positive"))
            for c in spec.get("expect_review", []):  # no pass without sight: what could not be read must come back for review
                ok = status.get(c) == "needs_review"
                per[c]["tp" if ok else "fn"] += 1; by_set[spec.get("set", "self")]["tp" if ok else "fn"] += 1
                if not ok:
                    misses.append((case, c, "expected needs_review, got %s" % status.get(c)))
            for c in spec.get("expect_evidence", []):
                ok = evid.get(c, False)
                per[c]["tp" if ok else "fn"] += 1; by_set[spec.get("set", "self")]["tp" if ok else "fn"] += 1
                if not ok:
                    misses.append((case, c, "evidence not located"))
            for c in spec.get("expect_no_evidence", []):
                ok = not evid.get(c, False)
                per[c]["tn" if ok else "fp"] += 1; by_set[spec.get("set", "self")]["tn" if ok else "fp"] += 1
                if not ok:
                    misses.append((case, c, "evidence claimed where none exists"))
    tot = {k: sum(v[k] for v in per.values()) for k in ("tp", "fn", "fp", "tn")}
    prec = tot["tp"] / max(1, tot["tp"] + tot["fp"])
    rec = tot["tp"] / max(1, tot["tp"] + tot["fn"])
    unscored = [c for c in load_catalogue()[1] if set(c["detectors"]) - {"doc_keywords"} and c["id"] not in per]
    named = ", ".join("%s (%s)" % (c["id"], c["severity"]) for c in unscored if c["severity"] in ("critical", "high"))
    lines = ["# Benchmark", "",
             "**%d cases, all maintainer-written. %d checks that have detectors are not scored at all%s.** "
             "The percentages below say the detectors match these cases; they are not a measure of real-world accuracy."
             % (len(exp["cases"]), len(unscored), ", including " + named if named else ""), "",
             "Deterministic layer only, against the nfr-goat corpus in `corpus/` (flawed and compliant fixtures with traps). "
             "Agent judgement is not scored here. Reproduce with `nfr-magic bench`.", "",
             "> Caveat: the corpus was written by the maintainers alongside the detectors, so these numbers show the "
             "detectors behave as specified, not real-world accuracy. Independent fixtures and real-repo results are welcome (see CONTRIBUTING.md).", "",
             "| Metric | Value |", "|---|---|",
             "| Precision | %.0f%% |" % (prec * 100), "| Recall | %.0f%% |" % (rec * 100),
             "| True positives | %d |" % tot["tp"], "| False negatives | %d |" % tot["fn"],
             "| False positives | %d |" % tot["fp"], "| True negatives | %d |" % tot["tn"], "",
             "## By corpus set", "", "| Set | Precision | Recall | TP | FN | FP | TN |", "|---|---|---|---|---|---|---|"] + [
                 "| %s | %.0f%% | %.0f%% | %d | %d | %d | %d |" % (k, 100 * v["tp"] / max(1, v["tp"] + v["fp"]), 100 * v["tp"] / max(1, v["tp"] + v["fn"]),
                                                               v["tp"], v["fn"], v["fp"], v["tn"]) for k, v in sorted(by_set.items())] + ["",
             "## Per check", "", "| Check | TP | FN | FP | TN |", "|---|---|---|---|---|"]
    for c in sorted(per):
        v = per[c]
        lines.append("| %s | %d | %d | %d | %d |" % (c, v["tp"], v["fn"], v["fp"], v["tn"]))
    lines += ["", "## Misses", ""] + (["- %s · %s: %s" % m for m in misses] or ["None."])
    text = "\n".join(lines) + "\n"
    if write:
        open(write, "w").write(text)
    return prec, rec, tot, misses, text
