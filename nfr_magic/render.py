"""Output writers: report.md, matrix.csv/.md, coverage.csv, results.sarif, report.html."""
import base64, csv, hashlib, html, json, os, re
from urllib.parse import quote

SEV = ["critical", "high", "medium", "low", "info"]
STATUS_LABEL = {"fail": "Fail", "needs_review": "Needs review", "not_found": "No evidence", "not_determinable": "Abstained", "partial": "Partial",
                "pass": "Pass", "suppressed": "Suppressed", "na": "Not applicable"}
STATUS_ICON = {"fail": "✗", "needs_review": "?", "not_found": "∅", "not_determinable": "⊘", "partial": "◐", "pass": "✓", "suppressed": "~", "na": "–"}



FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


class csv_writer:
    """csv.writer that defuses spreadsheet formulas: cells hold text from scanned files, and auditors open them in Excel."""
    def __init__(self, fh):
        self.w = csv.writer(fh)

    def writerow(self, row):
        self.w.writerow(["'" + x if isinstance(x, str) and x.startswith(FORMULA_START) else x for x in row])

    def writerows(self, rows):
        for r in rows:
            self.writerow(r)

def cite(std_meta, s, cid):
    """Version-prefixed control citation, e.g. owasp-asvs@5.0.0:V8.2."""
    return "%s@%s:%s" % (s, std_meta[s].get("short_version", std_meta[s]["version"]), cid)


def write_all(doc, out):
    write_card(doc, out)
    write_md(doc, out)
    write_matrix(doc, out)
    write_coverage(doc, out)
    write_sarif(doc, out)
    write_html(doc, out)


def _cat(doc):
    return doc["catalogue"]["checks"], doc["catalogue"]["standards"], doc["catalogue"]["categories"]


def _maps(c, stds, std_meta, labels=True):
    parts = []
    for s in stds:
        ids = c["mappings"].get(s)
        if not ids:
            continue
        lab = std_meta[s].get("labels", {}) if labels else {}
        parts.append("**%s %s** %s" % (s, std_meta[s].get("short_version", ""), ", ".join(i + (" " + lab[i] if i in lab else "") for i in ids)))
    return parts


def _md(s):
    """Text from scanned files (names, messages, evidence) must not be able to add Markdown structure or HTML comments."""
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", str(s or "")).replace("`", "'").replace("<", "&lt;")


def _loc(f):
    if not f.get("file"):
        return "repo-wide"
    return "`%s%s`" % (_md(f["file"]), ":%s" % _md(f["line"]) if f.get("line") else "")


def write_md(doc, out):
    checks, std_meta, cats = _cat(doc)
    m, s = doc["meta"], doc["summary"]
    stds = m["standards"]
    L = []
    L.append("# NFR Magic review: %s" % _md(m["repo"]))
    L.append("")
    L.append("%s · commit %s · NFR Magic %s · inputs: %s" % (m["generated"], m.get("commit") or "n/a", m["version"], ", ".join(m["inputs"])))
    L.append("")
    L.append("Standards: " + ", ".join("%s %s" % (std_meta[x]["name"], std_meta[x]["version"]) for x in stds))
    L.append("")
    L.append("## Summary")
    L.append("")
    c = s["checks"]
    L.append("| Score | Fail | Needs review | No evidence | Abstained | Partial | Pass | N/A |")
    L.append("|---|---|---|---|---|---|---|---|")
    L.append("| **%s%%** | %d | %d | %d | %d | %d | %d | %d |" % (s["score"] if s["score"] is not None else "–", c.get("fail", 0),
             c.get("needs_review", 0), c.get("not_found", 0), c.get("not_determinable", 0), c.get("partial", 0), c.get("pass", 0), c.get("na", 0)))
    L.append("")
    fs = s["findings_by_severity"]
    L.append("Open findings: " + ", ".join("%d %s" % (fs[x], x) for x in SEV if fs.get(x)) if any(fs.values()) else "Open findings: none")
    L.append("")
    L.append("Score counts pass as 1, partial as 0.5 and undecided as 0 over all applicable checks (%s of %s decided). "
             "Checks that need review or lack evidence are listed for the agent or a human to decide." % (s.get("assessed"), s.get("applicable")))
    mp = s.get("mappings") or {}
    if mp.get("total"):
        L.append("")
        L.append("Control mappings: %d of %d reviewed by a person; the rest are maintainer proposals (see provenance)." % (mp.get("reviewed", 0), mp["total"]))
    L.append("")
    fails = [r for r in doc["results"] if r["status"] == "fail"]
    fails.sort(key=lambda r: (SEV.index(r["effective_severity"]), r["id"]))
    L.append("## Failing checks (%d)" % len(fails))
    L.append("")
    for r in fails:
        ch = checks[r["id"]]
        L.append("### %s %s · %s" % (r["id"], ch["title"], r["effective_severity"]))
        L.append("")
        L.append(ch["requirement"])
        L.append("")
        open_f = [f for f in r["findings"] if f["status"] == "fail"]
        for f in open_f[:8]:
            L.append("- %s %s%s" % (_loc(f), _md(f.get("message")), " (`%s`)" % _md(f["evidence"]) if f.get("evidence") and f.get("file") else ""))
        if len(open_f) > 8:
            L.append("- …and %d more (see findings.json)" % (len(open_f) - 8))
        L.append("")
        L.append("**Fix:** " + ch["fix"])
        L.append("")
        L.append("**Maps to:** " + "; ".join(_maps(ch, stds, std_meta)))
        L.append("")
    rev = [r for r in doc["results"] if r["status"] in ("needs_review", "not_found", "not_determinable")]
    rev.sort(key=lambda r: (SEV.index(r["severity"]), r["id"]))
    L.append("## Needs review or no evidence (%d)" % len(rev))
    L.append("")
    L.append("| Check | Severity | Status | Why |")
    L.append("|---|---|---|---|")
    for r in rev:
        ch = checks[r["id"]]
        why = next((f.get("message") for f in r["findings"] if f["status"] == "needs_review"), None) \
            or next((e.get("text") for e in r.get("evidence", [])), None) or ("Judgement check: " + ch["verify"])
        L.append("| %s %s | %s | %s | %s |" % (r["id"], ch["title"], r["severity"], STATUS_LABEL[r["status"]], _md(why).replace("|", "\\|")))
    L.append("")
    L.append("## Results by category")
    L.append("")
    for k, v in cats.items():
        rs = [r for r in doc["results"] if checks[r["id"]]["category"] == k]
        if not rs:
            continue
        L.append("**%s**" % v["name"])
        L.append("")
        for r in rs:
            L.append("- %s %s %s · %s" % (STATUS_ICON[r["status"]], r["id"], checks[r["id"]]["title"], STATUS_LABEL[r["status"]]))
        L.append("")
    L.append("## Standards coverage")
    L.append("")
    L.append("Each control takes the worst status of the checks mapped to it.")
    L.append("")
    L.append("| Standard | Controls mapped | Pass | Partial | Fail | Review/no evidence | Pass % |")
    L.append("|---|---|---|---|---|---|---|")
    for x in stds:
        cv = s["coverage"].get(x, {})
        st = cv.get("status", {})
        L.append("| %s %s | %d | %d | %d | %d | %d | %s |" % (std_meta[x]["name"], std_meta[x]["version"], cv.get("controls", 0),
                 st.get("pass", 0), st.get("partial", 0), st.get("fail", 0), st.get("needs_review", 0) + st.get("not_found", 0) + st.get("not_determinable", 0),
                 "%s%%" % cv["pct_pass"] if cv.get("pct_pass") is not None else "–"))
    L.append("")
    if doc.get("external"):
        L.append("## Imported scanner findings not mapped to a check (%d)" % len(doc["external"]))
        L.append("")
        for f in doc["external"][:50]:
            L.append("- [%s] %s %s %s" % (_md(f["severity"]), _loc(f), _md(f.get("message")), _md(" ".join(f.get("top10", [])))))
        L.append("")
    L.append("## Method and limits")
    L.append("")
    L.append("Deterministic detectors check code, IaC and documents for specific evidence and cite file and line. Judgement checks (design, privacy, resilience and regulatory process) go to the agent review queue and are only marked pass or fail with cited evidence. Mappings are to control identifiers; consult each standard for its full text. This report supports, and does not replace, a formal assessment, audit or legal advice.")
    L.append("")
    open(os.path.join(out, "report.md"), "w", encoding="utf-8").write("\n".join(L))


def write_matrix(doc, out):
    checks, std_meta, cats = _cat(doc)
    stds = doc["meta"]["standards"]
    rows = []
    for r in doc["results"]:
        c = checks[r["id"]]
        open_f = [f for f in r["findings"] if f["status"] == "fail"]
        ev = [("%s:%s" % (f["file"], f.get("line") or "")) if f.get("file") else (f.get("message") or "") for f in open_f[:3]] \
            or [("%s:%s" % (e["file"], e.get("line") or "")) if e.get("file") else (e.get("text") or "") for e in r.get("evidence", [])[:3]]
        prov = [m for m in doc["catalogue"].get("provenance", []) if m["check"] == r["id"]]
        reviewed = sum(1 for m in prov if m.get("status") == "reviewed")
        conf = (r.get("review") or {}).get("confidence") or ("deterministic" if r.get("source") == "auto" else "")
        rows.append([r["id"], c["title"], cats[c["category"]]["name"], c["severity"], STATUS_LABEL[r["status"]], len(open_f),
                     " | ".join(ev), r.get("source", "auto"), conf, "%d/%d reviewed" % (reviewed, len(prov))]
                    + ["; ".join(c["mappings"].get(s, [])) for s in stds])
    head = ["check_id", "title", "category", "severity", "status", "open_findings", "evidence", "assessed_by", "confidence",
            "mapping_provenance"] + ["%s@%s" % (s, std_meta[s].get("short_version", "")) for s in stds]
    with open(os.path.join(out, "matrix.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv_writer(f)
        w.writerow(head)
        w.writerows(rows)
    L = ["# Traceability matrix: NFR checks to controls", "",
         "Generated %s for %s. One row per check; columns are the selected standards." % (doc["meta"]["generated"], _md(doc["meta"]["repo"])), "",
         "| " + " | ".join(["Check", "Status", "Severity"] + ["%s@%s" % (x, std_meta[x].get("short_version", "")) for x in stds]) + " |",
         "|" + "---|" * (3 + len(stds))]
    for row in rows:
        L.append("| %s %s | %s | %s | %s |" % (row[0], row[1], row[4], row[3], " | ".join(x or "" for x in row[10:])))
    open(os.path.join(out, "matrix.md"), "w", encoding="utf-8").write("\n".join(L))


def write_coverage(doc, out):
    checks, std_meta, _ = _cat(doc)
    status = {r["id"]: r["status"] for r in doc["results"]}
    with open(os.path.join(out, "coverage.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv_writer(f)
        w.writerow(["standard", "version", "control_id", "citation", "label", "worst_status", "checks", "mapping_status"])
        prov = {}
        for m in doc["catalogue"].get("provenance", []):
            prov.setdefault((m["standard"], m["control"]), []).append(m.get("status", "proposed"))
        for s in doc["meta"]["standards"]:
            cv = doc["summary"]["coverage"].get(s, {})
            labels = std_meta[s].get("labels", {})
            for cid, worst in sorted(cv.get("worst", {}).items()):
                mapped = ["%s=%s" % (k, status[k]) for k, c in checks.items() if cid in c["mappings"].get(s, []) and k in status]
                ps = prov.get((s, cid), [])
                w.writerow([s, std_meta[s]["version"], cid, cite(std_meta, s, cid), labels.get(cid, ""), STATUS_LABEL[worst], " ".join(mapped),
                            "reviewed" if ps and all(x == "reviewed" for x in ps) else "proposed"])


def write_sarif(doc, out):
    checks, std_meta, _ = _cat(doc)
    stds = doc["meta"]["standards"]
    secsev = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules, results = [], []
    root_files = set(os.listdir(doc["meta"]["root"])) if os.path.isdir(doc["meta"]["root"]) else set()
    for r in doc["results"]:
        c = checks[r["id"]]
        tags = ["security", "nfr-magic", c["category"]] + [cite(std_meta, s, i) for s in stds for i in c["mappings"].get(s, [])]
        rules.append({"id": c["id"], "name": c["title"], "shortDescription": {"text": c["title"]},
                      "fullDescription": {"text": c["requirement"]}, "help": {"text": c["fix"], "markdown": "**Fix:** " + c["fix"]},
                      "properties": {"tags": tags, "security-severity": secsev[c["severity"]], "precision": "medium"},
                      "defaultConfiguration": {"level": level[c["severity"]]}})
        for f in r["findings"]:
            if f["status"] != "fail":
                continue
            res = {"ruleId": c["id"], "level": level[f["severity"]],
                   "message": {"text": "%s%s" % (f.get("message") or c["title"], " (%s)" % f["evidence"] if f.get("evidence") else "")},
                   "partialFingerprints": {"nfrMagicFindingId/v1": f["id"]},
                   "properties": {"security-severity": secsev[f["severity"]], "confidence": f.get("confidence"), "source": f.get("source")}}
            uri = f.get("file") or ("README.md" if "README.md" in root_files else None)
            if uri:
                loc = {"physicalLocation": {"artifactLocation": {"uri": quote(uri, safe="/")}}}  # a URI reference, per SARIF
                if f.get("line"):
                    loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
                res["locations"] = [loc]
            results.append(res)
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "NFR Magic", "version": doc["meta"]["version"],
                                           "informationUri": "https://github.com/wilfgrainger/nfr-magic", "rules": rules}},
                       "results": results}]}
    json.dump(sarif, open(os.path.join(out, "results.sarif"), "w"), indent=1)


def write_html(doc, out):
    tpl = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "report.html"), encoding="utf-8").read()
    # no markup characters at all in the data block: "<!--" plus "<script" alone can swallow the scripts after it
    data = json.dumps(doc, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    mapjs = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates", "map.js"), encoding="utf-8").read()
    page = tpl.replace("__NFRMAGIC_MAP_JS__", mapjs.replace("</script", "<\\/script"))
    # hashes are taken before the data goes in, so only the two shipped scripts can run: no injected tag or on* handler
    hashes = " ".join("'sha256-%s'" % base64.b64encode(hashlib.sha256(x.encode("utf-8")).digest()).decode()
                      for x in re.findall(r"<script>(.*?)</script>", page, re.S))
    page = page.replace("__NFRMAGIC_CSP__", "default-src 'none'; script-src %s; style-src 'unsafe-inline'; img-src data:; "
                                           "base-uri 'none'; form-action 'none'" % hashes)
    page = page.replace("__NFRMAGIC_DATA__", data).replace("__TITLE__", html.escape("NFR Magic · " + doc["meta"]["repo"]))
    open(os.path.join(out, "report.html"), "w", encoding="utf-8").write(page)


SW = {"critical": 100, "high": 30, "medium": 8, "low": 2, "info": 1}


def top_risks(doc, n=3):
    """Components ranked by open-finding weight, for summaries and the share card."""
    checks = doc["catalogue"]["checks"]
    index = {}
    for r in doc["results"]:
        for f in r["findings"]:
            index[f["id"]] = (r["id"], f)
    out = []
    for node in (doc.get("architecture") or {}).get("nodes", []):
        fs = [index[x["id"]] for x in node.get("findings", []) if x["id"] in index and index[x["id"]][1]["status"] == "fail"]
        if not fs:
            continue
        fs.sort(key=lambda t: SEV.index(t[1]["severity"]))
        out.append({"node": node, "score": sum(SW[f["severity"]] for _, f in fs), "worst": fs[0][1]["severity"],
                    "title": checks[fs[0][0]]["title"], "count": len(fs)})
    out.sort(key=lambda x: (SEV.index(x["worst"]), -x["score"]))
    return out[:n]


def write_card(doc, out):
    """Static 1200x630 share card (SVG) for READMEs, slides and posts."""
    e = html.escape
    s = doc["summary"]
    fs = s["findings_by_severity"]
    sc = s["score"] if s["score"] is not None else 0
    col = {"critical": "#ff6b7a", "high": "#ff9f43", "medium": "#f2d04b", "low": "#5bc0ff"}
    ring = "#3ddc97" if sc >= 80 else "#f2d04b" if sc >= 50 else "#ff6b7a"
    import math
    circ = 2 * math.pi * 64
    title = (doc.get("architecture") or {}).get("title") or doc["meta"]["repo"]
    parts = ['<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="system-ui,-apple-system,Segoe UI,Roboto,sans-serif">',
             '<rect width="1200" height="630" fill="#07090d"/>',
             '<text x="56" y="70" fill="#9aa7b4" font-size="15" font-weight="800" letter-spacing="1.5">NFR MAGIC · NON-FUNCTIONAL &amp; COMPLIANCE REVIEW</text>',
             '<text x="56" y="128" fill="#e6edf3" font-size="48" font-weight="800">%s</text>' % e(title[:30]),
             '<circle cx="130" cy="252" r="64" fill="none" stroke="#2a3544" stroke-width="16"/>',
             '<circle cx="130" cy="252" r="64" fill="none" stroke="%s" stroke-width="16" stroke-linecap="round" stroke-dasharray="%.1f %.1f" transform="rotate(-90 130 252)"/>' % (ring, circ * sc / 100, circ),
             '<text x="130" y="265" text-anchor="middle" fill="#e6edf3" font-size="36" font-weight="800">%s%%</text>' % (s["score"] if s["score"] is not None else "–")]
    for i, k in enumerate(["critical", "high", "medium", "low"]):
        x = 240 + i * 100
        parts.append('<text x="%d" y="252" fill="%s" font-size="36" font-weight="800">%d</text>' % (x, col[k], fs.get(k, 0)))
        parts.append('<text x="%d" y="276" fill="#9aa7b4" font-size="14" font-weight="600">%s</text>' % (x, k))
    parts.append('<text x="56" y="372" fill="#9aa7b4" font-size="13" font-weight="800" letter-spacing="1.3">TOP RISKS</text>')
    for i, t in enumerate(top_risks(doc)):
        y = 408 + i * 56
        parts.append('<circle cx="64" cy="%d" r="6" fill="%s"/>' % (y - 6, col.get(t["worst"], "#9aa7b4")))
        parts.append('<text x="82" y="%d" fill="#e6edf3" font-size="20" font-weight="700">%s</text>' % (y, e(str(t["node"]["label"])[:28])))
        parts.append('<text x="82" y="%d" fill="#9aa7b4" font-size="15">%s · %d open</text>' % (y + 21, e(t["title"][:44]), t["count"]))
    std = " · ".join(doc["meta"]["standards"])
    parts.append('<text x="56" y="596" fill="#7b8794" font-size="14">%s</text>' % e(std[:140]))
    # right panel: findings by category
    cats = doc["catalogue"]["categories"]
    checks = doc["catalogue"]["checks"]
    tally = {}
    for r in doc["results"]:
        k = checks[r["id"]]["category"]
        t = tally.setdefault(k, {"fail": 0, "review": 0, "ok": 0, "na": 0})
        st = r["status"]
        t["fail" if st == "fail" else "review" if st in ("needs_review", "not_found", "partial", "not_determinable") else "na" if st == "na" else "ok"] += 1
    parts.append('<rect x="640" y="56" width="504" height="500" rx="18" fill="#0d1117"/>')
    parts.append('<text x="668" y="92" fill="#9aa7b4" font-size="13" font-weight="800" letter-spacing="1.3">CHECKS BY CATEGORY</text>')
    lx = 668
    for lab, c in (("fail", "#ff6b7a"), ("review", "#6ea8ff"), ("pass", "#3ddc97"), ("n/a", "#2a3544")):
        parts.append('<rect x="%d" y="530" width="10" height="10" rx="2" fill="%s"/><text x="%d" y="539" fill="#9aa7b4" font-size="12">%s</text>' % (lx, c, lx + 15, lab))
        lx += 78
    rows = [k for k in cats if k in tally][:11]
    for i, k in enumerate(rows):
        y = 120 + i * 38
        t = tally[k]
        tot = max(1, sum(t.values()))
        nm = cats[k]["name"]
        nm = nm if len(nm) <= 30 else nm[:29] + "…"
        parts.append('<text x="668" y="%d" fill="#e6edf3" font-size="13.5">%s</text>' % (y + 12, e(nm)))
        x0, wbar = 908, 208
        for key, c in (("fail", "#ff6b7a"), ("review", "#6ea8ff"), ("ok", "#3ddc97"), ("na", "#2a3544")):
            w = wbar * t[key] / tot
            if w:
                parts.append('<rect x="%.1f" y="%d" width="%.1f" height="12" fill="%s"/>' % (x0, y + 2, w, c))
            x0 += w
    parts.append("</svg>")
    open(os.path.join(out, "share-card.svg"), "w", encoding="utf-8").write("\n".join(parts))
