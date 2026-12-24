"""Verdict checking, fingerprints and assumptions.

The agent's judgement is only accepted when its evidence checks out in code:
- every verdict names a known, selected check, a valid status and a confidence;
- pass, fail and partial cite evidence: a file (and optional line and quote) in the reviewed folder, or an external_ref;
- cited files must exist, cited lines must be in range, and a quote must appear in the file near the cited line;
- na and not_determinable explain why in `rationale`;
- false-positive IDs and component `node` IDs must exist.
Invalid verdicts are rejected with a message that says how to fix them.
"""
import datetime, hashlib, json, os, re

STATUSES = ("pass", "fail", "partial", "na", "not_determinable")
CONFIDENCE = ("high", "medium", "low")
SEVERITIES = ("critical", "high", "medium", "low", "info")
MIN_QUOTE = 12  # word characters; a quote short enough to match anywhere proves nothing


def _norm(s):
    return re.sub(r"\s+", " ", (s or "")).strip().lower()


def file_hash(root, rel):
    p = os.path.join(root, rel)
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()[:16]
    except OSError:
        return "missing"


def fingerprint(rv, root, docs, catalogue_version):
    """Changes when the evidence a verdict relied on changes, so stale verdicts are re-queued."""
    parts = [rv.get("check", ""), catalogue_version, rv.get("status", "")]
    if rv.get("file"):
        parts.append(file_hash(root, rv["file"]))
    elif rv.get("external_ref"):
        parts.append("ext:" + _norm(rv["external_ref"]))
    else:
        parts.append("docs:" + ",".join(file_hash(root, d) for d in sorted(docs)))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


STATE = "verdict-state.json"


def verdict_key(rv):
    """Identifies one verdict by its content, so an edited verdict starts fresh."""
    body = json.dumps({k: v for k, v in rv.items() if k != "fingerprint"}, sort_keys=True)
    return "%s#%s" % (rv.get("check"), hashlib.sha256(body.encode()).hexdigest()[:12])


def load_state(out):
    p = os.path.join(out, STATE)
    try:
        return json.load(open(p, encoding="utf-8")).get("fingerprints", {})
    except (OSError, ValueError):
        return {}


def save_state(out, fps):
    p = os.path.join(out, STATE)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"note": "Evidence fingerprints of accepted verdicts. Delete to re-pin.", "fingerprints": fps}, f, indent=1)
    os.replace(tmp, p)


TEXT_FIELDS = ("check", "status", "confidence", "file", "quote", "evidence", "rationale", "node", "external_ref", "severity")
MAX_CITED_BYTES = 5_000_000


def _shape(rv):
    """A type error in one verdict, as a message, so a malformed verdict is rejected instead of crashing the merge."""
    if not isinstance(rv, dict):
        return "each verdict must be a JSON object, got %s." % type(rv).__name__
    for k in TEXT_FIELDS:
        if rv.get(k) is not None and not isinstance(rv[k], str):
            return "%s must be a string, got %s." % (k, type(rv[k]).__name__)
    if "\0" in (rv.get("file") or ""):
        return "file contains a NUL character."
    ln = rv.get("line")
    if ln is not None and (isinstance(ln, bool) or not (isinstance(ln, int) or (isinstance(ln, str) and ln.strip().isdigit()))):
        return "line must be a whole number, got %r." % (ln,)
    fps = rv.get("false_positives")
    if fps is not None and not (isinstance(fps, list) and all(isinstance(x, str) for x in fps)):
        return "false_positives must be a list of finding ID strings."
    return None


def validate(reviews, selected, root, finding_ids, node_ids):
    """Return (accepted, errors). Each error is a dict with index, check and message."""
    ok, errors = [], []
    seen = set()
    if not isinstance(reviews, list):
        return [], [{"index": None, "check": None, "where": "reviews",
                     "message": "reviews must be a JSON list of verdict objects, got %s." % type(reviews).__name__}]
    for i, rv in enumerate(reviews):
        bad = _shape(rv)
        if bad:
            cid = rv.get("check") if isinstance(rv, dict) and isinstance(rv.get("check"), str) else None
            errors.append({"index": i, "check": cid, "message": bad, "where": "reviews[%d]" % i})
            continue
        where = "reviews[%d] (%s)" % (i, rv.get("check", "?"))
        errs = []
        cid = rv.get("check")
        st = rv.get("status")
        if cid not in selected:
            errs.append("unknown or unselected check %r. Use a check ID from review-queue.json." % cid)
        if st not in STATUSES:
            errs.append("status %r is not one of %s." % (st, ", ".join(STATUSES)))
        if rv.get("confidence") not in CONFIDENCE:
            errs.append("confidence is required: high, medium or low.")
        if st in ("pass", "fail", "partial"):
            if not (rv.get("file") or rv.get("external_ref")):
                errs.append("a %s verdict must cite evidence: set file (and line) in the reviewed folder, or external_ref "
                            "for evidence held elsewhere (e.g. 'IdP policy MFA-Admins, screenshot 2026-12-01')." % st)
            if not (rv.get("evidence") or rv.get("quote")):
                errs.append("evidence is required: say what the cited material shows.")
            if rv.get("file") and (rv.get("line") is None or len(re.sub(r"\W", "", rv.get("quote") or "")) < MIN_QUOTE):
                errs.append("a %s verdict that cites a file needs line and quote: copy at least %d characters of the "
                            "exact text at that line, so the evidence can be checked." % (st, MIN_QUOTE))
        if rv.get("severity") is not None and str(rv["severity"]).lower() not in SEVERITIES:
            errs.append("severity %r is not one of %s." % (rv["severity"], ", ".join(SEVERITIES)))
        elif rv.get("severity") is not None:
            rv["severity"] = str(rv["severity"]).lower()
        own = finding_ids.get(cid, ()) if isinstance(finding_ids, dict) else finding_ids
        if rv.get("false_positives") and (not rv.get("file") or rv.get("line") is None
                                           or len(re.sub(r"\W", "", rv.get("quote") or "")) < MIN_QUOTE):
            errs.append("dismissing a finding as a false positive needs evidence: cite file, line and quote "
                        "(at least %d characters) that show why it is not a real finding." % MIN_QUOTE)
        if st in ("na", "not_determinable") and not rv.get("rationale"):
            errs.append("rationale is required for %s: say why it does not apply, or what evidence is missing." % st)
        if rv.get("file"):
            real_root = os.path.realpath(root)
            p = os.path.realpath(os.path.join(root, rv["file"]))
            if os.path.commonpath([real_root, p]) != real_root:
                errs.append("file %r is outside the reviewed folder." % rv["file"])
            elif not os.path.isfile(p):
                errs.append("cited file %r does not exist in the reviewed folder. Cite a real path relative to the root." % rv["file"])
            elif os.path.getsize(p) > MAX_CITED_BYTES:
                errs.append("cited file %r is too large to check (over %d MB)." % (rv["file"], MAX_CITED_BYTES // 1_000_000))
            else:
                from .detectors import decode
                lines = decode(open(p, "rb").read()).splitlines()
                ln = rv.get("line")
                if ln is not None:
                    try:
                        ln = int(ln)
                    except (TypeError, ValueError):
                        errs.append("line %r is not a number." % rv.get("line"))
                        ln = None
                    if ln is not None and not (1 <= ln <= max(1, len(lines))):
                        errs.append("line %d is outside %s (%d lines)." % (ln, rv["file"], len(lines)))
                    elif ln is not None:
                        rv["line"] = ln  # a digit string is accepted; store the number so later arithmetic works
                if rv.get("quote"):
                    q = _norm(rv["quote"])
                    if ln and 1 <= ln <= len(lines):
                        window = _norm(" ".join(lines[max(0, ln - 4):ln + 3]))
                        if q not in window and q not in _norm(" ".join(lines)):
                            errs.append("quote not found in %s. Copy the exact text (whitespace may differ)." % rv["file"])
                        elif q not in window:
                            errs.append("quote exists in %s but not within 3 lines of line %d. Fix the line number." % (rv["file"], ln))
                    elif q not in _norm(" ".join(lines)):
                        errs.append("quote not found in %s. Copy the exact text (whitespace may differ)." % rv["file"])
        for fp in rv.get("false_positives") or []:
            if fp not in own:
                errs.append("false_positives entry %r is not a finding ID for this check." % fp)
        if rv.get("node") and rv["node"] not in node_ids:
            errs.append("node %r is not on the map. Use an ID from architecture.derived.json or your architecture.json." % rv["node"])
        if cid in seen and not errs:
            errs.append("duplicate verdict for %s. Keep one verdict per check (cite several items in evidence)." % cid)
        if errs:
            errors.append({"index": i, "check": cid, "message": "; ".join(errs), "where": where})
        else:
            seen.add(cid)
            ok.append(rv)
    return ok, errors


def assumptions(cfg):
    """Compensating controls declared in config, e.g. a WAF managed in a platform repo. Returned as reviews."""
    today = datetime.date.today().isoformat()
    out, warns = [], []
    for a in cfg.get("assume", []) or []:
        if not a.get("check") or not (a.get("evidence") or a.get("external_ref")) or not a.get("by") \
                or a.get("status", "pass") not in ("pass", "partial") \
                or not all(isinstance(a.get(k, ""), str) for k in ("check", "evidence", "external_ref", "by", "confidence")):
            warns.append("assumption ignored (needs check, evidence or external_ref, by, and status pass or partial): %s" % a)
            continue
        if a.get("expires") is not None:
            try:
                expired = datetime.date.fromisoformat(a["expires"]).isoformat() < today
            except (TypeError, ValueError):
                warns.append("assumption ignored (expires must be a real date, YYYY-MM-DD): %s" % a)
                continue
            if expired:
                warns.append("assumption expired %s for %s" % (a["expires"], a["check"]))
                continue
        out.append({"check": a["check"], "status": a.get("status", "pass"), "confidence": a.get("confidence", "medium"),
                    "external_ref": a.get("external_ref") or a.get("evidence"), "evidence": a.get("evidence") or a.get("external_ref"),
                    "rationale": "Assumed by %s%s: %s" % (a["by"], " until " + a["expires"] if a.get("expires") else "",
                                                          a.get("evidence") or a.get("external_ref")),
                    "source": "assumption", "by": a["by"], "expires": a.get("expires")})
    return out, warns
