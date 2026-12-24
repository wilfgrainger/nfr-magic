"""Import findings from other scanners and map them to nfr-magic checks.

Integrate, don't compete: Checkov, Trivy, Prowler, Semgrep, gitleaks and OSV-Scanner already detect well.
nfr-magic maps their findings onto its checks, and therefore onto every selected standard, the architecture map
and the traceability matrix. Supported inputs (format auto-detected):
  SARIF 2.1.0 (any tool) · Checkov JSON · Trivy JSON · Prowler OCSF JSON · Semgrep JSON · gitleaks JSON · OSV-Scanner JSON
Mapping order: CWE in the finding, then rule ID and text keywords, else listed as unmapped with its OWASP Top 10 category.
"""
import glob, hashlib, json, os, re, sys

KEYWORDS = [  # (regex on rule id + title + message, check) — first match wins
    (r"sql.?injection|sqli\b|cwe-89\b", "NM-SEC-020"),
    (r"command injection|os command|shell=true|code injection|eval\(", "NM-SEC-020"),
    (r"deserializ|deserialis|pickle|yaml\.load", "NM-SEC-021"),
    (r"\bxss\b|cross.?site.?scripting|output encoding", "NM-SEC-022"),
    (r"\bcors\b|access-control-allow-origin|security header|hsts|content.security.policy", "NM-SEC-023"),
    (r"debug", "NM-SEC-024"),
    (r"secret|credential|password|hard.?coded|private.?key|api.?key|access.?token|aws.?access.?key", "NM-SEC-010"),
    (r"ssrf|access.?control|authori[sz]ation|idor|privilege escalation", "NM-SEC-004"),
    (r"\bmfa\b|multi.?factor|2fa", "NM-SEC-002"),
    (r"password.?policy|password (length|complexity|reuse|expir)|session", "NM-SEC-005"),
    (r"replicat", "NM-RES-004"),
    (r"iam.?user|access.?keys? (rotat|for)|user access key|long.?lived", "NM-SEC-003"),
    (r"wildcard|\*:\*|administratoraccess|full.?admin|least.?privilege|iam.*(policy|role).*(\*|admin)|overly permissive", "NM-SEC-001"),
    (r"key.?rotation|rotation.*(kms|cmk|key)", "NM-SEC-015"),
    (r"secrets.?manager.*rotat|rotat.*secret", "NM-SEC-011"),
    (r"ingress|security.?group|0\.0\.0\.0/0|::/0|unrestricted|open to (the )?(world|internet)|port 22|port 3389|\bssh\b|\brdp\b|nacl", "NM-SEC-030"),
    (r"public(ly)?.?(access|read|accessible|exposed)|public.?(bucket|snapshot|ami|acl)|block.?public", "NM-SEC-031"),
    (r"in.?transit|transit.?encryption|\btls\b|\bssl\b|https|insecure protocol|viewer.?protocol|plaintext", "NM-SEC-013"),
    (r"encrypt|unencrypted|\bsse\b|\bkms\b|at.?rest", "NM-SEC-012"),
    (r"\bwaf\b|web.?acl|rate.?limit|throttl|shield", "NM-SEC-026"),
    (r"cloudtrail|audit.?log|log.?file.?validation|flow.?log|access.?log|logging (is )?(not )?enabled|enable logging", "NM-OBS-001"),
    (r"log.*retention|retention.*log", "NM-OBS-005"),
    (r"alarm|metric.?filter|monitor|alert", "NM-OBS-003"),
    (r"multi.?az|availability.?zone|failover|single.?az", "NM-RES-003"),
    (r"backup|point.?in.?time|\bpitr\b|versioning|snapshot", "NM-RES-004"),
    (r"deletion.?protection|termination.?protection", "NM-RES-007"),
    (r"timeout", "NM-RES-006"),
    (r"(run(s|ning)? as )?root user|non.?root|user instruction|privileged container|latest tag|image tag|healthcheck", "NM-SEC-033"),
    (r"end.?of.?life|\beol\b|deprecated runtime|unsupported (version|runtime)", "NM-MAINT-004"),
    (r"cve-\d|ghsa-|vulnerab|outdated|known.?vuln|dependency|pysec-|go-\d{4}-", "NM-SUP-002"),
    (r"unpinned|pin(ned)? (to )?(a )?(commit|sha)|github.?action|workflow", "NM-SUP-005"),
    (r"\btags?\b", "NM-COST-001"),
]
SEV_MAP = {"critical": "critical", "high": "high", "error": "high", "medium": "medium", "moderate": "medium",
           "warning": "medium", "low": "low", "note": "low", "info": "low", "informational": "low", "unknown": "medium"}


def _sev(v):
    return SEV_MAP.get(str(v or "").lower(), "medium")


def _map(blob, cwes, cwe_to_check, available):
    for c in cwes:
        t = cwe_to_check.get(c)
        if t in available:
            return t, "cwe"
    low = blob.lower()
    for rx, chk in KEYWORDS:
        if chk in available and re.search(rx, low):
            return chk, "keyword"
    return None, None


SEVS = ["critical", "high", "medium", "low", "info"]


def _item(tool, rule, title, msg, sev, path, line, cwes, cwe_top10):
    tool, rule, title, msg = (str(x) if x is not None else "" for x in (tool, rule, title, msg))
    path = path if isinstance(path, str) else None
    line = int(line) if str(line).isdigit() else None
    loc = json.dumps([tool, rule, path, line, msg[:80] if msg else ""], sort_keys=True)
    return {"id": "X-%s#%s" % (re.sub(r"[^a-z0-9]+", "", tool.lower())[:12], hashlib.sha1(loc.encode(), usedforsecurity=False).hexdigest()[:8]),
            "status": "fail", "severity": sev, "file": path, "line": line, "evidence": rule,
            "message": "[%s] %s%s" % (tool, title or rule, (": " + msg[:200]) if msg and msg != title else ""),
            "confidence": "high", "source": "import:" + tool, "cwes": ["CWE-" + c for c in cwes],
            "top10": sorted(set(t for c in cwes for t in cwe_top10.get(c, [])))}


def _cwes(obj):
    return sorted(set(re.findall(r"CWE-(\d+)", json.dumps(obj), re.I)))


def parse(path, cwe_top10):
    """Yield (item, mapping_text) for every failing finding in a supported file."""
    data = json.load(open(path))
    base = os.path.basename(path)
    # SARIF
    if isinstance(data, dict) and "runs" in data:
        for run in data.get("runs", []):
            drv = run.get("tool", {}).get("driver", {})
            tool = drv.get("name", base)
            rules = {r.get("id"): r for r in drv.get("rules", []) or []}
            for r in run.get("results", []) or []:
                rule = rules.get(r.get("ruleId"), {})
                loc = (r.get("locations") or [{}])[0].get("physicalLocation", {})
                sev = None
                try:
                    ss = float((rule.get("properties") or {}).get("security-severity") or (r.get("properties") or {}).get("security-severity"))
                    sev = "critical" if ss >= 9 else "high" if ss >= 7 else "medium" if ss >= 4 else "low"
                except (TypeError, ValueError):
                    sev = _sev(r.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning")
                title = (rule.get("shortDescription") or {}).get("text") or rule.get("name") or r.get("ruleId")
                msg = (r.get("message") or {}).get("text", "")
                cw = _cwes([rule.get("properties", {}), rule.get("help"), r.get("properties", {}), msg, title])
                yield _item(tool, r.get("ruleId"), title, msg, sev, loc.get("artifactLocation", {}).get("uri"),
                            loc.get("region", {}).get("startLine"), cw, cwe_top10), " ".join(str(x) for x in (r.get("ruleId"), title, msg))
        return
    # Checkov
    blocks = data if isinstance(data, list) else [data]
    if blocks and isinstance(blocks[0], dict) and "results" in blocks[0] and isinstance(blocks[0]["results"], dict) \
            and "failed_checks" in blocks[0]["results"]:
        for b in blocks:
            for f in b["results"].get("failed_checks", []):
                rng = f.get("file_line_range") or [None]
                path_ = (f.get("repo_file_path") or f.get("file_path") or "").lstrip("/")
                yield _item("Checkov", f.get("check_id"), f.get("check_name"), f.get("resource", ""), _sev(f.get("severity") or "medium"),
                            path_, rng[0], _cwes(f), cwe_top10), "%s %s" % (f.get("check_id"), f.get("check_name"))
        return
    # Trivy
    if isinstance(data, dict) and "Results" in data:
        for res in data.get("Results") or []:
            tgt = res.get("Target")
            for m in res.get("Misconfigurations") or []:
                if m.get("Status", "FAIL") != "FAIL":
                    continue
                yield _item("Trivy", m.get("AVDID") or m.get("ID"), m.get("Title"), m.get("Message", ""), _sev(m.get("Severity")),
                            tgt, (m.get("CauseMetadata") or {}).get("StartLine"), _cwes(m), cwe_top10), \
                    "%s %s %s" % (m.get("ID"), m.get("Title"), m.get("Message"))
            for v in res.get("Vulnerabilities") or []:
                yield _item("Trivy", v.get("VulnerabilityID"), "%s in %s" % (v.get("VulnerabilityID"), v.get("PkgName")), v.get("Title", ""),
                            _sev(v.get("Severity")), tgt, None, _cwes(v.get("CweIDs") or []), cwe_top10), "vulnerability " + str(v.get("VulnerabilityID"))
            for s in res.get("Secrets") or []:
                yield _item("Trivy", s.get("RuleID"), s.get("Title"), "", _sev(s.get("Severity")), tgt, s.get("StartLine"), [], cwe_top10), "secret"
        return
    # Semgrep
    if isinstance(data, dict) and "results" in data and data.get("results") and "check_id" in data["results"][0]:
        for f in data["results"]:
            ex = f.get("extra", {})
            yield _item("Semgrep", f.get("check_id"), ex.get("message", "")[:120], "", _sev(ex.get("severity")), f.get("path"),
                        (f.get("start") or {}).get("line"), _cwes(ex.get("metadata", {})), cwe_top10), "%s %s" % (f.get("check_id"), ex.get("message"))
        return
    # OSV-Scanner
    if isinstance(data, dict) and "results" in data and data.get("results") and "packages" in data["results"][0]:
        for res in data["results"]:
            p = (res.get("source") or {}).get("path")
            for pkg in res.get("packages", []):
                for v in pkg.get("vulnerabilities", []):
                    yield _item("OSV-Scanner", v.get("id"), "%s in %s" % (v.get("id"), (pkg.get("package") or {}).get("name")),
                                v.get("summary", ""), "high", p, None, _cwes(v), cwe_top10), "vulnerability " + str(v.get("id"))
        return
    # gitleaks
    if isinstance(data, list) and data and isinstance(data[0], dict) and "RuleID" in data[0]:
        for f in data:
            yield _item("gitleaks", f.get("RuleID"), f.get("Description"), "", "critical", f.get("File"), f.get("StartLine"), [], cwe_top10), "secret"
        return
    # Prowler OCSF (list of findings)
    if isinstance(data, list) and data and isinstance(data[0], dict) and ("status_code" in data[0] or "finding_info" in data[0]):
        for f in data:
            if str(f.get("status_code", "")).upper() != "FAIL":
                continue
            fi = f.get("finding_info") or {}
            code = (f.get("metadata") or {}).get("event_code") or fi.get("uid")
            res = (f.get("resources") or [{}])[0]
            yield _item("Prowler", code, fi.get("title"), f.get("status_detail", ""), _sev(f.get("severity")),
                        res.get("uid") or res.get("name"), None, _cwes(f), cwe_top10), "%s %s %s" % (code, fi.get("title"), f.get("status_detail"))
        return
    raise ValueError("unrecognised format (expected SARIF, Checkov, Trivy, Prowler OCSF, Semgrep, gitleaks or OSV-Scanner JSON)")


def import_files(patterns, checks, cwe_top10, results):
    """Attach imported findings to selected checks. Returns the list that could not be mapped."""
    by_id = {r["id"]: r for r in results}
    cwe_to_check = {}
    for c in checks:
        for w in c["cwes"]:
            cwe_to_check.setdefault(str(w), c["id"])
    unmapped = []
    for pat in patterns or []:
        for p in sorted(glob.glob(pat)) or [pat]:
            try:
                rows = list(parse(p, cwe_top10))
            except Exception as e:  # fail closed: a scanner result that cannot be read must not look like a clean one
                print("cannot import %s: %s: %s" % (p, type(e).__name__, e), file=sys.stderr)
                sys.exit(2)
            for item, text in rows:
                target, how = _map("%s %s" % (text, item["evidence"]), [c[4:] for c in item["cwes"]], cwe_to_check, set(by_id))
                if not target:
                    unmapped.append(item)
                    continue
                item["mapped_by"] = how
                r = by_id[target]
                # same check, file and line is one issue seen twice; without a line (package CVEs) nothing is merged
                dup = next((f for f in r["findings"] if item["line"] and f.get("file") == item["file"] and f.get("line") == item["line"]), None)
                if dup:
                    dup["source"] = dup.get("source", "detector") + "+" + item["source"]
                    dup["status"] = "fail"
                    dup["severity"] = min(dup["severity"], item["severity"], key=SEVS.index)
                else:
                    r["findings"].append(item)
                r["status"] = "fail"
    return unmapped
