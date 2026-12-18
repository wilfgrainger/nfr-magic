"""NFR Magic: non-functional requirements and compliance mapping for code, IaC and design docs.

Usage (all commands accept --help):
  nfr_magic.py scan [PATH] [--standards uk-fs] [--inputs code,iac,docs] [--out .nfr-magic] [--sarif-in f.sarif ...]
  nfr_magic.py report [--out .nfr-magic]            re-render after the agent writes agent-findings.json
  nfr_magic.py gate [--out .nfr-magic] [--fail-on high] [--strict]
  nfr_magic.py ci [PATH] [same flags as scan and gate]   scan, render, gate in one step
  nfr_magic.py standards                           list standard packs and presets
  nfr_magic.py checks [--standards ...]            list checks and their mappings
  nfr_magic.py explain CHECK_ID [--standards ...]  one check in full
  nfr_magic.py asvs --sections V8.2,V6.5 [--level 2]   ASVS 5.0 requirement text for agent verification
  nfr_magic.py validate                            catalogue integrity check
Standard library only. Python 3.9+.
"""
import argparse, csv, datetime, fnmatch, hashlib, json, os, re, subprocess, sys

from . import __version__ as VERSION
from . import detectors as D
from . import render
from . import archmap
from .lock import out_lock
from . import verdicts as V
from . import importers

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}
STATUS_ORDER = ["fail", "needs_review", "not_found", "not_determinable", "partial", "pass", "suppressed", "na"]


def load_catalogue():
    std = json.load(open(os.path.join(DATA, "standards.json")))
    chk = json.load(open(os.path.join(DATA, "checks.json")))
    cwe = json.load(open(os.path.join(DATA, "cwe-top10-2025.json")))
    return std, chk["checks"], cwe


def resolve_standards(spec, std):
    out = []
    for tok in [t.strip() for t in (spec or "uk-fs").split(",") if t.strip()]:
        if tok in std["presets"]:
            out += std["presets"][tok]
        elif tok in std["standards"]:
            out.append(tok)
        else:
            sys.exit("Unknown standard or preset '%s'. Run: nfr_magic.py standards" % tok)
    seen = []
    for s in out:
        if s not in seen:
            seen.append(s)
    return seen


def load_config(root, path=None):
    p = path or os.path.join(root, ".nfr-magic.json")
    if os.path.exists(p):
        try:
            return json.load(open(p))
        except ValueError as e:
            sys.exit("Invalid config %s: %s" % (p, e))
    return {}


def fid(check, h):
    """Stable across line moves: check + file + what was found, not the line number."""
    raw = "%s|%s|%s|%s" % (check, h.get("file"), h.get("message") or h.get("rationale"), h.get("evidence") or h.get("quote"))
    return "%s#%s" % (check, hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:8])


def check_selected(c, stds):
    return any(s in c["mappings"] and c["mappings"][s] for s in stds)


# ------------------------------------------------------------------ scan
def run_scan(args):
    std, checks, cwe = load_catalogue()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        sys.exit("No such directory: %s" % args.path)
    cfg = load_config(root, args.config)
    stds = resolve_standards(args.standards or cfg.get("standards"), std)
    inputs = [x.strip() for x in (args.inputs or cfg.get("inputs") or "code,iac,docs").split(",")]
    ignore = list(cfg.get("ignore", [])) + list(args.ignore or [])
    try:
        ctx = D.Context(root, [x for x in inputs if x != "design"] or ["docs"], ignore, tf_plan=getattr(args, "tf_plan", None))
    except D.PlanError as e:
        sys.exit(str(e))
    design = "design" in inputs or ("docs" in inputs and not ctx.code and not ctx.has_iac() and bool(ctx.docs))
    if design:
        inputs = sorted(set(inputs) - {"design"} | {"docs"})
        print("Design review mode: no code or IaC in scope, so design-level checks go to the agent review queue.", file=sys.stderr)
    results = []
    for c in checks:
        if not check_selected(c, stds):
            continue
        if design and not c.get("design"):
            continue
        in_scope = bool(set(c["applies"]) & set(inputs))
        design_only = design and c.get("design") and not in_scope
        if not in_scope and not design_only:
            continue
        res = {"id": c["id"], "status": None, "severity": c["severity"], "findings": [], "hints": [], "source": "auto"}
        if design_only or (design and c.get("design") and "docs" not in c["applies"]):
            ev = D.doc_keywords(ctx, c["keywords"]) if c["keywords"] else []
            res["hints"] = [{"file": f, "line": ln, "text": line} for f, ln, line in ev]
            # conditional topics (AI, card data, user interfaces) only apply if the design mentions them
            res["status"] = "na" if (c["category"] in ("AI", "PAY", "ACC") and not ev) else "needs_review"
            res["design_review"] = True
            results.append(res)
            continue
        hits = []
        for d in c["detectors"]:
            if d == "doc_keywords":
                if "docs" not in inputs:
                    continue
                ev = D.doc_keywords(ctx, c["keywords"])
                if ev:
                    hits += [D.Hit("partial", f, ln, line, "Documented: agent to confirm adequacy", "low") for f, ln, line in ev]
                elif ctx.docs:
                    hits.append(D.Hit("not_found", message="No evidence in %d design documents" % len(ctx.docs), confidence="medium"))
                else:
                    hits.append(D.Hit("not_found", message="No design documents in scope", confidence="low"))
                continue
            fn = D.DETECTORS.get(d)
            if not fn:
                continue
            try:
                hits += fn(ctx)
            except Exception as e:  # a broken heuristic must not stop the review
                hits.append(D.Hit("needs_review", message="Detector %s error: %s" % (d, e), confidence="low"))
        if c["keywords"] and "doc_keywords" not in c["detectors"] and "docs" in inputs:
            res["hints"] = [{"file": f, "line": ln, "text": line} for f, ln, line in D.doc_keywords(ctx, c["keywords"])]
        if any(h["status"] == "na" and h.get("gate") for h in hits):
            hits = [h for h in hits if h.get("gate")]
        for h in hits:
            st = h["status"]
            if st in ("fail", "needs_review"):
                res["findings"].append({"id": fid(c["id"], h), "status": st, "severity": h.get("severity") or c["severity"],
                                        "file": h.get("file"), "line": h.get("line"), "evidence": h.get("evidence"),
                                        "message": h.get("message"), "confidence": h.get("confidence"), "source": "detector"})
            elif st in ("pass", "partial", "not_found") and (h.get("file") or h.get("message")):
                res.setdefault("evidence", []).append({"status": st, "file": h.get("file"), "line": h.get("line"),
                                                       "text": h.get("evidence") or h.get("message")})
        res["status"] = aggregate(c, hits)
        if design and c["category"] in ("AI", "PAY", "ACC") and res["status"] in ("not_found", "needs_review") and not res.get("evidence"):
            res["status"], res["findings"] = "na", []
        results.append(res)
    external = importers.import_files((args.sarif_in or []) + (getattr(args, "import_", None) or []), checks, cwe, results)
    meta = {"tool": "nfr-magic", "version": VERSION, "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "root": root, "repo": os.path.basename(root), "commit": git_commit(root), "standards": stds, "inputs": inputs,
            "files_scanned": len(ctx.files), "iac_resources": len(ctx.resources), "docs": len(ctx.docs), "code_files": len(ctx.code),
            "mode": "design" if design else "repo", "doc_files": ctx.docs[:200],
            "parse_errors": [{"file": f, "error": e} for f, e in ctx.parse_errors],
            "tf_plan": bool(getattr(args, "tf_plan", None)), "tf_modules_unexpanded": len(ctx.tf_modules),
            "out_of_scope": ctx.out_of_scope, "skipped": [{"file": f, "reason": w} for f, w in ctx.skipped]}
    if ctx.skipped:
        print("warn: %d file(s) not read: %s" % (len(ctx.skipped), ", ".join("%s (%s)" % x for x in ctx.skipped[:5])), file=sys.stderr)
    for f, e in ctx.parse_errors:
        print("warn: could not parse %s (%s); its resources were skipped" % (f, e), file=sys.stderr)
    doc = {"meta": meta, "results": results, "external": external, "config": cfg}
    os.makedirs(args.out, exist_ok=True)
    derived = archmap.derive(ctx)
    json.dump(derived, open(os.path.join(args.out, "architecture.derived.json"), "w"), indent=1)
    if args.architecture:
        doc["config"] = dict(cfg, architecture=os.path.abspath(args.architecture))
    json.dump(doc, open(os.path.join(args.out, "scan.json"), "w"), indent=1)
    queue = build_queue(doc, checks)
    json.dump(queue, open(os.path.join(args.out, "review-queue.json"), "w"), indent=1)
    af = os.path.join(args.out, "agent-findings.json")
    if getattr(args, "reviews", None):
        import shutil
        shutil.copyfile(args.reviews, af)
    if not os.path.exists(af):
        json.dump({"_instructions": "Add one object per reviewed check: {check, status (pass|fail|partial|na), "
                                    "severity?, evidence, file?, line?, rationale, false_positives?: [finding ids]}. "
                                    "Then run: nfr_magic.py report", "reviews": []}, open(af, "w"), indent=1)
    return finish(args, cfg)


def aggregate(c, hits):
    if any(h["status"] == "na" and h.get("gate") for h in hits):
        return "na"
    sts = [h["status"] for h in hits]
    if sts and all(x == "na" for x in sts):
        return "na"
    if "fail" in sts:
        return "fail"
    if "needs_review" in sts:
        return "needs_review"
    if c["method"] == "agent":
        return "needs_review"
    if "not_found" in sts:
        return "not_found"
    if "partial" in sts:
        return "partial"
    if "pass" in sts:
        return "pass" if c["method"] == "auto" else "partial"
    return "na"


def git_commit(root):
    try:
        return subprocess.run(["git", "-C", root, "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              timeout=5).stdout.strip() or None
    except Exception:
        return None


def build_queue(doc, checks):
    cat = {c["id"]: c for c in checks}
    q = []
    for r in doc["results"]:
        c = cat[r["id"]]
        if r["status"] == "na":
            continue
        if r["status"] in ("needs_review", "not_found", "partial") or c["method"] != "auto":
            q.append({"check": r["id"], "title": c["title"], "auto_status": r["status"], "severity": c["severity"],
                      "design_review": bool(r.get("design_review")),
                      "requirement": c["requirement"], "how_to_verify": c["verify"],
                      "evidence_found": r.get("evidence", []) + r.get("hints", []),
                      "open_findings": [f for f in r["findings"] if f["status"] == "needs_review"],
                      "asvs_sections": c["mappings"].get("owasp-asvs", [])})
    order = {s: i for i, s in enumerate(SEV_ORDER)}
    q.sort(key=lambda x: (order[x["severity"]], x["check"]))
    return {"count": len(q), "instructions": "Review each item against the code and documents. Record a verdict in "
                                             "agent-findings.json, then run: nfr_magic.py report", "items": q}


# ------------------------------------------------------------------ merge and render
def load_architecture(out, cfg):
    dp = os.path.join(out, "architecture.derived.json")
    derived = json.load(open(dp)) if os.path.exists(dp) else {"nodes": [], "edges": [], "ranges": [], "code_dirs": {}}
    authored = None
    for p in (cfg.get("architecture"), os.path.join(out, "architecture.json")):
        if p and os.path.exists(p):
            try:
                authored = json.load(open(p))
            except ValueError as e:
                sys.exit("%s is not valid JSON: %s" % (p, e))
            break
    return archmap.merge_authored(derived, authored)


def merge(out, cfg, force=False):
    std, checks, cwe = load_catalogue()
    doc = json.load(open(os.path.join(out, "scan.json")))
    cfg = {**(doc.get("config") or {}), **(cfg or {})}
    cat = {c["id"]: c for c in checks}
    root = doc["meta"]["root"]
    af = os.path.join(out, "agent-findings.json")
    raw = {"reviews": []}
    if os.path.exists(af):
        try:
            raw = json.load(open(af))
        except ValueError as e:
            sys.exit("agent-findings.json is not valid JSON: %s" % e)
    reviews = raw.get("reviews", []) if isinstance(raw, dict) else raw  # validate() rejects anything that is not a list
    by_id = {r["id"]: r for r in doc["results"]}
    arch = load_architecture(out, cfg)
    node_ids = {n["id"] for n in arch["nodes"]}
    finding_ids = {f["id"] for r in doc["results"] for f in r["findings"]}
    accepted, errors = V.validate(reviews, set(by_id), root, finding_ids, node_ids)
    docs = doc["meta"].get("doc_files", [])
    stale, fresh = [], []
    state = V.load_state(out)
    for rv in accepted:
        fp = V.fingerprint(rv, root, docs, VERSION)
        pinned = rv.get("fingerprint") or state.get(V.verdict_key(rv))
        if pinned and pinned != fp:
            stale.append({"check": rv["check"], "message": "evidence changed since this verdict; re-review"})
            continue
        state.setdefault(V.verdict_key(rv), fp)
        fresh.append(rv)
    if not errors or force:
        V.save_state(out, state)  # agent-findings.json is never rewritten
    assumed, warns = V.assumptions(cfg)
    for w in warns:
        print("warn: " + w, file=sys.stderr)
    decided = {rv["check"] for rv in fresh}
    fresh += [a for a in assumed if a["check"] in by_id and a["check"] not in decided]
    if errors:
        for e in errors:
            print("REJECTED %s: %s" % (e["where"], e["message"]), file=sys.stderr)
        if not force:
            sys.exit("%d verdict(s) rejected. Fix agent-findings.json and re-run, or pass --force to render without them." % len(errors))
    for rv in fresh:
        r = by_id[rv["check"]]
        st = rv["status"]
        fps = set(rv.get("false_positives") or [])
        for f in r["findings"]:
            if f["id"] in fps:
                f["status"] = "false_positive"
                f["rationale"] = rv.get("rationale")
            elif f["status"] == "needs_review":
                f["status"] = "fail" if st == "fail" else "resolved"
        live_fails = [f for f in r["findings"] if f["status"] == "fail" and f["source"] != "agent"]
        same = any(f.get("file") == rv.get("file") and f.get("line") == rv.get("line") and f["status"] == "fail"
                   for f in r["findings"] if rv.get("file"))
        src = rv.get("source", "agent")
        if st == "fail" and not same:
            r["findings"].append({"id": fid(r["id"], rv), "status": "fail", "severity": rv.get("severity") or cat[r["id"]]["severity"],
                                  "file": rv.get("file"), "line": rv.get("line"), "evidence": rv.get("quote") or rv.get("evidence"),
                                  "message": rv.get("rationale") or rv.get("evidence"), "confidence": rv.get("confidence"),
                                  "source": src, "node": rv.get("node"), "external_ref": rv.get("external_ref")})
        if rv.get("node"):
            r["node"] = rv["node"]
        r["status"] = "fail" if (live_fails or st == "fail") else st
        r["source"] = src if src == "assumption" else ("auto+agent" if r["source"] == "auto" else r["source"])
        r["review"] = {k: rv.get(k) for k in ("status", "evidence", "rationale", "file", "line", "quote", "confidence",
                                               "external_ref", "by", "expires")}
        r["review"]["source"] = src
    apply_suppressions(doc, cfg)
    for r in doc["results"]:
        if r["status"] == "fail" and not any(f["status"] == "fail" for f in r["findings"]):
            r["status"] = "suppressed" if any(f["status"] == "suppressed" for f in r["findings"]) else "pass"
        open_f = [f for f in r["findings"] if f["status"] == "fail"]
        r["effective_severity"] = min((f["severity"] for f in open_f), key=lambda s: SEV_RANK[s]) if open_f else r["severity"]
    doc["review_state"] = {"accepted": len(fresh), "rejected": errors, "stale": stale,
                           "assumptions": [a["check"] for a in assumed]}
    doc["summary"] = summarise(doc, std, cat)
    doc["architecture"] = archmap.attach(arch, doc, cat)
    prov = load_provenance()
    sel = set(doc["meta"]["standards"])
    doc["catalogue"] = {"checks": {k: cat[k] for k in by_id}, "standards": {s: std["standards"][s] for s in doc["meta"]["standards"]},
                        "categories": std["categories"],
                        "provenance": [m for m in prov if m["standard"] in sel and m["check"] in by_id]}
    body = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    doc["meta"]["sha256"] = hashlib.sha256(body.encode()).hexdigest()
    doc["meta"]["run_id"] = doc["meta"]["sha256"][:12]
    json.dump(doc, open(os.path.join(out, "findings.json"), "w"), indent=1)
    return doc


def load_provenance():
    p = os.path.join(DATA, "provenance.json")
    return json.load(open(p)).get("mappings", []) if os.path.exists(p) else []


def apply_suppressions(doc, cfg):
    today = datetime.date.today().isoformat()
    # inline markers: "nfr-magic: ignore <reason>" on the cited line or the two lines after it (IaC blocks put comments inside)
    root = doc["meta"].get("root") or "."
    cache = {}
    for r in doc["results"]:
        for f in r["findings"]:
            if f["status"] != "fail" or not f.get("file") or not f.get("line"):
                continue
            path = os.path.join(root, f["file"])
            if path not in cache:
                try:
                    cache[path] = open(path, encoding="utf-8", errors="ignore").read().splitlines()
                except OSError:
                    cache[path] = []
            lines = cache[path]
            for ln in range(f["line"] - 1, min(len(lines), f["line"] + 2)):
                m = re.search(r"nfr-magic:\s*ignore\b[\s:-]*(.*)", lines[ln])
                if m and "ignore-file" not in lines[ln]:
                    reason = re.sub(r"^#\s*", "", lines[ln].split("nfr-magic:")[0].strip()).strip(" .") or m.group(1).strip() or "inline marker"
                    f["status"] = "suppressed"
                    f["suppression"] = {"reason": reason, "by": "inline marker", "file": f["file"], "line": ln + 1}
                    break
    for s in cfg.get("suppress", []):
        if not s.get("reason"):
            print("warn: suppression without reason ignored: %s" % s, file=sys.stderr)
            continue
        if s.get("expires") and s["expires"] < today:
            print("warn: suppression expired %s: %s" % (s["expires"], s), file=sys.stderr)
            continue
        for r in doc["results"]:
            if s.get("check") and s["check"] != r["id"]:
                continue
            for f in r["findings"]:
                if f["status"] != "fail":
                    continue
                if s.get("finding") and s["finding"] != f["id"]:
                    continue
                if s.get("path") and not (f.get("file") and fnmatch.fnmatch(f["file"], s["path"])):
                    continue
                f["status"] = "suppressed"
                f["suppression"] = {"reason": s["reason"], "expires": s.get("expires"), "by": s.get("by")}


def summarise(doc, std, cat):
    counts = {s: 0 for s in STATUS_ORDER}
    for r in doc["results"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    sev = {s: 0 for s in SEV_ORDER}
    for r in doc["results"]:
        for f in r["findings"]:
            if f["status"] == "fail":
                sev[f["severity"]] += 1
    for f in doc.get("external", []):
        sev[f["severity"]] += 1
    assessed = counts["pass"] + counts["partial"] + counts["fail"]
    undecided = counts["needs_review"] + counts["not_found"] + counts["not_determinable"]
    applicable = assessed + undecided
    # undecided checks count as 0: a repo cannot score well by leaving checks unreviewed
    score = round(100 * (counts["pass"] + 0.5 * counts["partial"]) / applicable) if applicable else None
    decided_pct = round(100 * assessed / applicable) if applicable else None
    coverage = {}
    for s in doc["meta"]["standards"]:
        ctrl = {}
        for r in doc["results"]:
            for cid in cat[r["id"]]["mappings"].get(s, []):
                ctrl.setdefault(cid, []).append(r["status"])
        worst = {cid: min(v, key=lambda x: STATUS_ORDER.index(x)) for cid, v in ctrl.items()}
        tally = {}
        for w in worst.values():
            tally[w] = tally.get(w, 0) + 1
        ok = tally.get("pass", 0)
        relevant = len([w for w in worst.values() if w not in ("na",)])
        coverage[s] = {"controls": len(worst), "status": tally, "worst": worst,
                       "pct_pass": round(100 * ok / relevant) if relevant else None}
    prov = load_provenance()
    sel = set(doc["meta"]["standards"])
    used = [m for m in prov if m["standard"] in sel and m["check"] in {r["id"] for r in doc["results"]}]
    reviewed = sum(1 for m in used if m.get("status") == "reviewed")
    return {"checks": counts, "findings_by_severity": sev, "assessed": assessed, "applicable": applicable,
            "undecided": undecided, "decided_pct": decided_pct, "score": score, "coverage": coverage,
            "mappings": {"total": len(used), "reviewed": reviewed}}


def finish(args, cfg):
    doc = merge(args.out, cfg, force=getattr(args, "force", False))
    render.write_all(doc, args.out)
    s = doc["summary"]
    print("NFR Magic %s  standards=%s" % (VERSION, ",".join(doc["meta"]["standards"])))
    print("checks: %s" % ", ".join("%s %d" % (k, v) for k, v in s["checks"].items() if v))
    print("open findings: %s" % ", ".join("%s %d" % (k, v) for k, v in s["findings_by_severity"].items() if v))
    print("score: %s%%  (pass=1, partial=0.5, undecided=0 over %d applicable checks; %s%% decided)"
          % (s["score"], s["applicable"], s["decided_pct"]))
    if s["mappings"]["total"]:
        print("mappings: %d of %d human-reviewed" % (s["mappings"]["reviewed"], s["mappings"]["total"]))
    print("outputs: %s/{report.md,report.html,matrix.csv,matrix.md,coverage.csv,results.sarif,findings.json,review-queue.json}" % args.out)
    return 0


def run_report(args):
    if args.reviews:
        import shutil
        shutil.copyfile(args.reviews, os.path.join(args.out, "agent-findings.json"))
    cfg = load_config(os.getcwd(), args.config) if args.config else {}
    if args.architecture:
        cfg = dict(cfg, architecture=os.path.abspath(args.architecture))
    return finish(args, cfg)


def _baseline(args, doc):
    from . import diff as DF
    if getattr(args, "baseline", None):
        return json.load(open(args.baseline, encoding="utf-8"))
    if getattr(args, "base", None):
        m = doc["meta"]
        argv = ["--standards", ",".join(m["standards"]), "--inputs", ",".join(m["inputs"])]
        if getattr(args, "tf_plan", None):
            argv += ["--tf-plan", args.tf_plan]
        return DF.baseline_from_ref(m["root"], args.base, argv)
    return None


def run_diff(args):
    """Compare this run with a baseline; write diff.json and a PR comment; fail on new findings only."""
    from . import diff as DF
    p = os.path.join(args.out, "findings.json")
    if not os.path.exists(p):
        sys.exit("No findings.json in %s. Run scan first." % args.out)
    doc = json.load(open(p, encoding="utf-8"))
    base = _baseline(args, doc)
    if base is None:
        sys.exit("Give --baseline FILE (an earlier findings.json) or --base REF (a git ref to scan).")
    d = DF.compare(base, doc)
    th = SEV_RANK[args.fail_on]
    blocking = [f for f in d["new"] if SEV_RANK.get(f["severity"], 9) <= th]
    json.dump({"new": d["new"], "fixed": d["fixed"], "unchanged": d["unchanged"], "fail_on": args.fail_on,
               "blocking": len(blocking)}, open(os.path.join(args.out, "diff.json"), "w", encoding="utf-8"), indent=1)
    cpath = args.comment or os.path.join(args.out, "pr-comment.md")
    open(cpath, "w", encoding="utf-8").write(DF.comment(d, args.fail_on, blocking, doc, args.report_url))
    print("diff: %d new, %d fixed, %d unchanged · %d new at or above %s" % (len(d["new"]), len(d["fixed"]), d["unchanged"],
                                                                          len(blocking), args.fail_on))
    for f in blocking[:20]:
        print("  NEW [%s] %s %s  %s" % (f["severity"], f["check"], "%s:%s" % (f["file"], f["line"]) if f.get("file") else "-",
                                       f.get("message") or ""))
    print("comment: %s" % cpath)
    return 1 if blocking else 0


def run_gate(args):
    p = os.path.join(args.out, "findings.json")
    if not os.path.exists(p):
        sys.exit("No findings.json in %s. Run scan first." % args.out)
    doc = json.load(open(p))
    if getattr(args, "baseline", None) or getattr(args, "base", None):
        return run_diff(args)
    th = SEV_RANK[args.fail_on]
    blocking = []
    for r in doc["results"]:
        for f in r["findings"]:
            if f["status"] == "fail" and SEV_RANK.get(f["severity"], 9) <= th:
                blocking.append((r["id"], f))
        if args.strict and r["status"] in ("needs_review", "not_found", "not_determinable") and SEV_RANK[r["severity"]] <= th:
            blocking.append((r["id"], {"severity": r["severity"], "message": "unresolved: " + r["status"], "file": None, "line": None}))
    for f in doc.get("external", []):
        if SEV_RANK[f["severity"]] <= th:
            blocking.append(("EXTERNAL", f))
    if getattr(args, "json", False):
        print(json.dumps({"passed": not blocking, "fail_on": args.fail_on, "blocking": [
            {"check": c, "severity": f["severity"], "file": f.get("file"), "line": f.get("line"), "message": f.get("message")}
            for c, f in blocking]}, indent=1))
        return 1 if blocking else 0
    if blocking:
        print("GATE FAILED: %d blocking item(s) at or above %s" % (len(blocking), args.fail_on))
        for cid, f in blocking[:50]:
            loc = "%s:%s" % (f.get("file"), f.get("line")) if f.get("file") else "-"
            print("  [%s] %s %s  %s" % (f["severity"], cid, loc, f.get("message") or ""))
        return 1
    print("GATE PASSED: nothing open at or above %s%s" % (args.fail_on, " (strict)" if args.strict else ""))
    return 0


def run_ci(args):
    rc = run_scan(args)
    return rc or run_gate(args)


def run_standards(args):
    std, checks, _ = load_catalogue()
    print("Standard packs:")
    for k, v in std["standards"].items():
        n = sum(1 for c in checks if c["mappings"].get(k))
        print("  %-18s %s %s  (%d checks)\n  %-18s licence: %s" % (k, v["name"], v["version"], n, "", v["licence"]))
    print("\nPresets:")
    for k, v in std["presets"].items():
        print("  %-16s %s" % (k, ",".join(v)))
    return 0


def run_checks(args):
    std, checks, _ = load_catalogue()
    stds = resolve_standards(args.standards or "all", std)
    for c in checks:
        if not check_selected(c, stds):
            continue
        maps = "; ".join("%s %s" % (s, ",".join(c["mappings"][s])) for s in stds if c["mappings"].get(s))
        print("%-13s %-8s %-10s %s\n              %s" % (c["id"], c["severity"], c["method"], c["title"], maps))
    return 0


def run_explain(args):
    std, checks, _ = load_catalogue()
    c = next((c for c in checks if c["id"].lower() == args.check.lower()), None)
    if not c:
        sys.exit("Unknown check %s" % args.check)
    stds = resolve_standards(args.standards or "all", std)
    print("%s  %s  [%s, %s]\n" % (c["id"], c["title"], c["severity"], c["method"]))
    print("Requirement: %s\n\nHow to verify: %s\n\nFix: %s\n" % (c["requirement"], c["verify"], c["fix"]))
    print("Maps to:")
    for s in stds:
        if c["mappings"].get(s):
            labels = std["standards"][s].get("labels", {})
            print("  %-18s %s" % (s, ", ".join("%s%s" % (i, " (%s)" % labels[i] if i in labels else "") for i in c["mappings"][s])))
    if c["cwes"]:
        print("CWE: %s" % ", ".join("CWE-%d" % w for w in c["cwes"]))
    return 0


def run_asvs(args):
    want = [s.strip() for s in args.sections.split(",") if s.strip()]
    level = int(args.level)
    n = 0
    with open(os.path.join(DATA, "asvs", "asvs-5.0.0.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if any(r["req_id"] == w or r["section_id"] == w or r["chapter_id"] == w for w in want):
                if int(r["L"] or 1) <= level:
                    print("%s (L%s) %s" % (r["req_id"], r["L"], r["req_description"]))
                    n += 1
    print("\n%d requirements. Source: OWASP ASVS 5.0.0, CC BY-SA 4.0." % n)
    return 0


def run_catalogue(args):
    """Print the check catalogue as Markdown, for environments that cannot run the scanner."""
    std, checks, _ = load_catalogue()
    stds = resolve_standards(args.standards or "all", std)
    cats = std["categories"]
    out = ["# NFR Magic check catalogue", "",
           "Generated from data/checks.json (NFR Magic %s). Use this when the scanner cannot run: assess each check "
           "against the material, cite evidence, and map gaps to the control IDs listed." % VERSION, ""]
    for k, v in cats.items():
        cs = [c for c in checks if c["category"] == k and check_selected(c, stds)]
        if not cs:
            continue
        out += ["## %s" % v["name"], ""]
        for c in cs:
            out.append("### %s %s (%s%s)" % (c["id"], c["title"], c["severity"], ", design-level" if c.get("design") else ""))
            out.append("")
            out.append(c["requirement"] + " **Verify:** " + c["verify"] + " **Fix:** " + c["fix"])
            out.append("")
            out.append("Maps to: " + "; ".join("%s %s" % (s, ", ".join(c["mappings"][s])) for s in stds if c["mappings"].get(s)))
            out.append("")
    text = "\n".join(out)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text)
        print("wrote %s" % args.output)
    else:
        print(text)
    return 0


def run_verify(args):
    """Check agent-findings.json without rendering."""
    std, checks, _ = load_catalogue()
    sp = os.path.join(args.out, "scan.json")
    if not os.path.exists(sp):
        sys.exit("No scan.json in %s. Run scan first." % args.out)
    doc = json.load(open(sp))
    cfg = doc.get("config") or {}
    by_id = {r["id"]: r for r in doc["results"]}
    af = os.path.join(args.out, "agent-findings.json")
    reviews = json.load(open(af)).get("reviews", []) if os.path.exists(af) else []
    arch = load_architecture(args.out, cfg)
    ok, errors = V.validate(reviews, set(by_id), doc["meta"]["root"], {f["id"] for r in doc["results"] for f in r["findings"]},
                            {n["id"] for n in arch["nodes"]})
    for e in errors:
        print("REJECTED %s: %s" % (e["where"], e["message"]))
    print("%d verdict(s) accepted, %d rejected." % (len(ok), len(errors)))
    return 1 if errors else 0


def _remaining(out):
    """Undecided items. A check counts as decided only if its verdict is accepted and its evidence is unchanged;
    rejected and stale verdicts go back to the front of the queue with the reason."""
    q = json.load(open(os.path.join(out, "review-queue.json")))
    af = os.path.join(out, "agent-findings.json")
    reviews = json.load(open(af)).get("reviews", []) if os.path.exists(af) else []
    doc = json.load(open(os.path.join(out, "scan.json")))
    root, docs = doc["meta"]["root"], doc["meta"].get("doc_files", [])
    arch = load_architecture(out, doc.get("config") or {})
    ok, errors = V.validate(reviews, {r["id"] for r in doc["results"]}, root,
                            {f["id"] for r in doc["results"] for f in r["findings"]}, {n["id"] for n in arch["nodes"]})
    done, why = set(), {}
    state = V.load_state(out)
    for rv in ok:
        pinned = rv.get("fingerprint") or state.get(V.verdict_key(rv))
        if pinned and pinned != V.fingerprint(rv, root, docs, VERSION):
            why[rv["check"]] = "stale: evidence changed since this verdict"
        else:
            done.add(rv["check"])
    for e in errors:
        if e.get("check") not in done:
            why[e.get("check")] = "rejected: " + e["message"]
    left = [dict(i, requeued=why[i["check"]]) if i["check"] in why else i for i in q["items"] if i["check"] not in done]
    left.sort(key=lambda i: 0 if i.get("requeued") else 1)
    return left, len(q["items"])


def run_status(args):
    """Where the review stands and the exact next step."""
    out = args.out
    if not os.path.exists(os.path.join(out, "scan.json")):
        _emit(args, {"scanned": False, "next": "nfr-magic scan <path> --standards uk-fs --out %s" % out},
              lambda d: "No scan yet.\nNext: " + d["next"])
        return 0
    left, total = _remaining(out)
    if getattr(args, "json", False):
        print(json.dumps({"scanned": True, "total": total, "decided": total - len(left), "left": len(left),
                          "next": left[0] if left else None, "then": [x["check"] for x in left[1:8]]}, indent=1))
        return 0
    has_arch = os.path.exists(os.path.join(out, "architecture.json"))
    mode = json.load(open(os.path.join(out, "scan.json")))["meta"].get("mode")
    print("Review queue: %d of %d decided, %d left." % (total - len(left), total, len(left)))
    if mode == "design" and not has_arch:
        print("Next: write %s/architecture.json from the design document (references/architecture.md), "
              "show it to the user to confirm, then decide the queue." % out)
        return 0
    if left:
        i = left[0]
        print("Next item: %s %s [%s]" % (i["check"], i["title"], i["severity"]))
        if i.get("requeued"):
            print("  Re-queued (%s)" % i["requeued"])
        print("  Requirement: %s" % i["requirement"])
        print("  Verify: %s" % i["how_to_verify"])
        if i.get("evidence_found"):
            e = i["evidence_found"][0]
            print("  Lead: %s%s %s" % (e.get("file") or "", ":%s" % e["line"] if e.get("line") else "", (e.get("text") or "")[:120]))
        if i.get("asvs_sections"):
            print("  ASVS text: nfr-magic asvs --sections %s" % ",".join(i["asvs_sections"]))
        print("Record: add {check, status (pass|fail|partial|na|not_determinable), confidence, evidence, file, line, quote, node, rationale} "
              "to %s/agent-findings.json, then: nfr-magic verify --out %s" % (out, out))
        if len(left) > 1:
            print("Then: %s" % ", ".join("%s" % x["check"] for x in left[1:8]) + (" …" if len(left) > 8 else ""))
    else:
        print("Queue complete. Next: nfr-magic report --out %s, then nfr-magic summary --out %s" % (out, out))
    return 0


def run_summary(args):
    """The short reply an agent should give the user."""
    p = os.path.join(args.out, "findings.json")
    if not os.path.exists(p):
        sys.exit("No findings.json. Run report first.")
    doc = json.load(open(p))
    s = doc["summary"]
    fs = s["findings_by_severity"]
    blocking = sum(1 for r in doc["results"] for f in r["findings"] if f["status"] == "fail" and f["severity"] in ("critical", "high"))
    if getattr(args, "json", False):
        print(json.dumps({"score": s["score"], "decided_pct": s.get("decided_pct"), "open": fs, "blocking_at_high": blocking,
                          "top_risks": [{"node": t["node"]["label"], "title": t["title"], "worst": t["worst"], "open": t["count"]}
                                        for t in render.top_risks(doc, 3)],
                          "stale": doc.get("review_state", {}).get("stale", []),
                          "report": os.path.join(args.out, "report.html")}, indent=1))
        return 0
    print("Score %s%% (%s%% of checks decided) · gate at high: %s · open: %s" % (s["score"], s.get("decided_pct"), "FAIL (%d blocking)" % blocking if blocking else "PASS",
          ", ".join("%d %s" % (fs[k], k) for k in SEV_ORDER if fs.get(k)) or "none"))
    print("Top risks:")
    for t in render.top_risks(doc, 3):
        print("  - %s: %s (%s, %d open)" % (t["node"]["label"], t["title"], t["worst"], t["count"]))
    ab = [r["id"] for r in doc["results"] if r["status"] in ("not_determinable",)]
    nr = [r["id"] for r in doc["results"] if r["status"] in ("needs_review", "not_found")]
    if ab:
        print("Abstained (evidence needed): %s" % ", ".join(ab))
    if nr:
        print("Not yet decided: %d checks" % len(nr))
    st = doc.get("review_state", {})
    if st.get("stale"):
        print("Stale verdicts re-queued: %s" % ", ".join(x["check"] for x in st["stale"]))
    print("Open: %s" % os.path.join(args.out, "report.html"))
    return 0


def run_arch(args):
    """Print the architecture model for the user to confirm before scoring."""
    sp = os.path.join(args.out, "scan.json")
    cfg = json.load(open(sp)).get("config", {}) if os.path.exists(sp) else {}
    arch = load_architecture(args.out, cfg)
    print("%s: %d components, %d flows" % (arch.get("title") or "Architecture", len(arch["nodes"]), len(arch["edges"])))
    for lid, label in archmap.LANES:
        ns = [n for n in arch["nodes"] if n.get("tier") == lid]
        if ns:
            print("\n%s" % label)
            for n in ns:
                print("  - %s (%s)%s" % (n.get("label"), n.get("type") or n.get("kind"), "  [inferred]" if "inferred" in (n.get("description") or "") else ""))
    if arch["edges"]:
        print("\nFlows")
        names = {n["id"]: n.get("label") for n in arch["nodes"]}
        for e in arch["edges"]:
            if e.get("kind") != "ref" or args.all:
                print("  - %s -> %s%s" % (names.get(e["from"]), names.get(e["to"]), "  (%s)" % e["label"] if e.get("label") else ""))
    print("\nConfirm with the user that this matches the system before deciding the review queue.")
    return 0


def run_export(args):
    from . import exporters
    p = os.path.join(args.out, "findings.json")
    if not os.path.exists(p):
        sys.exit("No findings.json. Run report first.")
    doc = json.load(open(p))
    path = exporters.export(doc, args.format, args.out, account=args.account, region=args.region)
    print("wrote %s" % path)
    return 0


def run_validate(args):
    std, checks, cwe = load_catalogue()
    errs = []
    for c in checks:
        for s, ids in c["mappings"].items():
            if s not in std["standards"]:
                errs.append("%s: unknown standard %s" % (c["id"], s))
                continue
            for i in ids:
                if i not in std["standards"][s]["ids"]:
                    errs.append("%s: %s has no id %s" % (c["id"], s, i))
        for d in c["detectors"]:
            if d != "doc_keywords" and d not in D.DETECTORS:
                errs.append("%s: unknown detector %s" % (c["id"], d))
    prov = {(m["check"], m["standard"], m["control"]) for m in load_provenance()}
    for c in checks:
        for st_, ids in c["mappings"].items():
            for i in ids:
                if (c["id"], st_, i) not in prov:
                    errs.append("%s: no provenance record for %s %s" % (c["id"], st_, i))
    print("\n".join(errs) if errs else "catalogue ok: %d checks, %d standards, %d detectors" % (len(checks), len(std["standards"]), len(D.DETECTORS)))
    return 1 if errs else 0


WORKFLOW = """name: nfr-magic
on: [pull_request, workflow_dispatch]
permissions:
  contents: read
  security-events: write   # SARIF upload
  pull-requests: write     # sticky PR comment
jobs:
  nfr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: {persist-credentials: false, fetch-depth: 0}
      - uses: wilfgrainger/nfr-magic@main  # replace main with a release commit SHA
        with:
          standards: %(standards)s
          fail-on: %(fail_on)s
"""

GITLAB = """include:
  - remote: https://raw.githubusercontent.com/wilfgrainger/nfr-magic/main/ci-templates/gitlab-ci.yml
variables:
  NFR_STANDARDS: %(standards)s
  NFR_FAIL_ON: %(fail_on)s
"""


def run_init(args):
    """Write .nfr-magic.json and, optionally, a CI workflow. Never overwrites without --force."""
    root = os.path.abspath(args.path)
    std, _, _ = load_catalogue()
    resolve_standards(args.standards, std)  # fail early on a typo
    cfg = {"standards": args.standards, "inputs": args.inputs, "ignore": args.ignore or ["**/node_modules/**", "**/dist/**"],
           "suppress": [], "assume": []}
    written = []

    def put(rel, text):
        p = os.path.join(root, rel)
        if os.path.exists(p) and not args.force:
            print("skip %s (exists; --force to overwrite)" % rel, file=sys.stderr)
            return
        os.makedirs(os.path.dirname(p) or root, exist_ok=True)
        open(p, "w", encoding="utf-8").write(text)
        written.append(rel)
    put(".nfr-magic.json", json.dumps(cfg, indent=2) + "\n")
    vals = {"standards": args.standards, "fail_on": args.fail_on}
    if args.ci == "github":
        put(".github/workflows/nfr-magic.yml", WORKFLOW % vals)
    elif args.ci == "gitlab":
        put(".gitlab/nfr-magic.yml", GITLAB % vals)
    gi = os.path.join(root, ".gitignore")
    if os.path.exists(gi) and ".nfr-magic/" not in open(gi, encoding="utf-8").read():
        open(gi, "a", encoding="utf-8").write("\n.nfr-magic/\n")
        written.append(".gitignore (added .nfr-magic/)")
    _emit(args, {"written": written}, lambda d: "\n".join("wrote %s" % w for w in d["written"]) +
          "\nNext: nfr-magic ci . --base origin/main")
    return 0


def run_doctor(args):
    """Check what this machine can use."""
    import shutil
    checks = [("python", sys.version.split()[0], sys.version_info >= (3, 9)),
              ("nfr-magic", VERSION, True)]
    try:
        import yaml  # noqa: F401
        checks.append(("PyYAML (CloudFormation YAML)", getattr(yaml, "__version__", "yes"), True))
    except Exception:
        checks.append(("PyYAML (CloudFormation YAML)", "missing: regex fallback, fewer properties read", False))
    for tool, why in (("git", "commit in reports, --base"), ("terraform", "--tf-plan"), ("helm", "render charts for the Kubernetes pack")):
        p = shutil.which(tool)
        checks.append(("%s (%s)" % (tool, why), p or "not found", bool(p)))
    rc = run_validate(argparse.Namespace()) if not getattr(args, "json", False) else 0
    _emit(args, {"checks": [{"name": n, "value": v, "ok": ok} for n, v, ok in checks]},
          lambda d: "\n".join("%s %-42s %s" % ("ok  " if c["ok"] else "warn", c["name"], c["value"]) for c in d["checks"]))
    return rc


def _emit(args, data, text):
    """Print JSON for agents (--json) or text for people."""
    if getattr(args, "json", False):
        print(json.dumps(data, indent=1, default=str))
    else:
        print(text(data))


def cmd_bench(a):
    from . import bench
    if not os.path.exists(os.path.join(a.corpus, "expected.json")):
        sys.exit("No corpus at %s (it ships in the source repo, not the wheel)." % a.corpus)
    prec, rec, tot, misses, text = bench.run(a.corpus, a.write)
    print("precision %.0f%%  recall %.0f%%  (tp %d fn %d fp %d tn %d)" % (prec*100, rec*100, tot["tp"], tot["fn"], tot["fp"], tot["tn"]))
    for m in misses:
        print("  - %s · %s: %s" % m)
    return 1 if prec < a.min_precision or rec < a.min_recall else 0


WRITERS = ("scan", "ci", "diff", "report", "merge", "export")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nfr-magic", description="NFR and compliance mapping for code, IaC and design docs")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, path=True):
        if path:
            p.add_argument("path", nargs="?", default=".")
        p.add_argument("--standards", help="comma list of packs or presets (default uk-fs)")
        p.add_argument("--inputs", help="comma list of code,iac,docs,design (default code,iac,docs; design reviews a document set at design level)")
        p.add_argument("--out", default=".nfr-magic", help="output directory")
        p.add_argument("--config", help="config file (default PATH/.nfr-magic.json)")
        p.add_argument("--sarif-in", nargs="*", help="SARIF files from other scanners to map (globs allowed)")
        p.add_argument("--import", dest="import_", nargs="*", help="scanner output to map: SARIF, Checkov, Trivy, Prowler OCSF, Semgrep, gitleaks, OSV-Scanner JSON")
        p.add_argument("--ignore", nargs="*", help="path globs to skip")
        p.add_argument("--tf-plan", help="`terraform show -json plan.out` output: resolved values, modules expanded")
        p.add_argument("--architecture", help="authored architecture JSON to merge into the map (default OUT/architecture.json)")
        p.add_argument("--reviews", help="agent-findings.json to apply (default OUT/agent-findings.json)")
        p.add_argument("--force", action="store_true", help="render even if some verdicts are rejected (they are left out)")

    p = sub.add_parser("scan"); common(p); p.set_defaults(fn=run_scan)
    def baseline_args(p):
        p.add_argument("--baseline", help="earlier findings.json: gate only on findings that are new since it")
        p.add_argument("--base", help="git ref to scan as the baseline (e.g. origin/main): gate only on new findings")
        p.add_argument("--comment", help="where to write the PR comment Markdown (default OUT/pr-comment.md)")
        p.add_argument("--report-url", help="link to the full report, for the PR comment")

    p = sub.add_parser("ci"); common(p)
    p.add_argument("--fail-on", default="high", choices=SEV_ORDER[:4]); p.add_argument("--strict", action="store_true")
    baseline_args(p)
    p.set_defaults(fn=run_ci)
    p = sub.add_parser("diff", help="compare with a baseline and write a PR comment; fail on new findings only")
    p.add_argument("--out", default=".nfr-magic"); p.add_argument("--fail-on", default="high", choices=SEV_ORDER[:4])
    p.add_argument("--tf-plan"); baseline_args(p); p.set_defaults(fn=run_diff)
    p = sub.add_parser("report"); p.add_argument("--out", default=".nfr-magic"); p.add_argument("--config")
    p.add_argument("--architecture"); p.add_argument("--reviews"); p.add_argument("--force", action="store_true")
    p.set_defaults(fn=run_report)
    p = sub.add_parser("gate"); p.add_argument("--out", default=".nfr-magic"); p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", default="high", choices=SEV_ORDER[:4]); p.add_argument("--strict", action="store_true")
    baseline_args(p)
    p.set_defaults(fn=run_gate)
    p = sub.add_parser("init", help="write .nfr-magic.json and a CI workflow")
    p.add_argument("path", nargs="?", default="."); p.add_argument("--standards", default="uk-fs")
    p.add_argument("--inputs", default="code,iac,docs"); p.add_argument("--fail-on", default="high", choices=SEV_ORDER[:4])
    p.add_argument("--ci", choices=["github", "gitlab", "none"], default="github"); p.add_argument("--ignore", nargs="*")
    p.add_argument("--force", action="store_true"); p.add_argument("--json", action="store_true"); p.set_defaults(fn=run_init)
    p = sub.add_parser("doctor", help="check Python, optional tools and the catalogue")
    p.add_argument("--json", action="store_true"); p.set_defaults(fn=run_doctor)
    p = sub.add_parser("standards"); p.set_defaults(fn=run_standards)
    p = sub.add_parser("checks"); p.add_argument("--standards"); p.set_defaults(fn=run_checks)
    p = sub.add_parser("explain"); p.add_argument("check"); p.add_argument("--standards"); p.set_defaults(fn=run_explain)
    p = sub.add_parser("asvs"); p.add_argument("--sections", required=True); p.add_argument("--level", default="2", choices=["1", "2", "3"])
    p.set_defaults(fn=run_asvs)
    p = sub.add_parser("verify", help="check agent-findings.json evidence without rendering"); p.add_argument("--out", default=".nfr-magic")
    p.set_defaults(fn=run_verify)
    p = sub.add_parser("status", help="progress and the exact next step"); p.add_argument("--out", default=".nfr-magic")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=run_status)
    p = sub.add_parser("summary", help="the short reply to give the user"); p.add_argument("--out", default=".nfr-magic")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=run_summary)
    p = sub.add_parser("arch", help="print the architecture model for confirmation"); p.add_argument("--out", default=".nfr-magic")
    p.add_argument("--all", action="store_true", help="include static dependencies"); p.set_defaults(fn=run_arch)
    p = sub.add_parser("export", help="export findings for other tools"); p.add_argument("--out", default=".nfr-magic")
    p.add_argument("--format", required=True, choices=["asff", "oscal", "csv"]); p.add_argument("--account", default="000000000000")
    p.add_argument("--region", default="eu-west-2"); p.set_defaults(fn=run_export)
    p = sub.add_parser("bench", help="score detectors against the nfr-goat corpus")
    p.add_argument("--corpus", default=os.path.join(os.path.dirname(HERE), "corpus")); p.add_argument("--write")
    p.add_argument("--min-precision", type=float, default=0); p.add_argument("--min-recall", type=float, default=0)
    p.set_defaults(fn=cmd_bench)
    p = sub.add_parser("mcp", help="run the MCP server over stdio")
    p.set_defaults(fn=lambda a: __import__("nfr_magic.mcp", fromlist=["serve"]).serve())
    p = sub.add_parser("catalogue"); p.add_argument("--standards"); p.add_argument("--output")
    p.set_defaults(fn=run_catalogue)
    p = sub.add_parser("validate"); p.set_defaults(fn=run_validate)
    args = ap.parse_args(argv)
    try:
        if args.cmd in WRITERS and getattr(args, "out", None):
            with out_lock(args.out):
                return args.fn(args)
        return args.fn(args)
    except BrokenPipeError:  # output piped into head and similar
        try:
            sys.stdout = open(os.devnull, "w")
        except OSError:
            pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
