"""Exports for other tools: AWS Security Hub (ASFF), OSCAL assessment results, flat CSV.

ASFF follows the BatchImportFindings format: one finding per open nfr-magic finding, matched on Id, with
Severity and Confidence under FindingProviderFields. Import with:
  aws securityhub batch-import-findings --findings file://securityhub-asff.json   (max 100 per call)
OSCAL output is a minimal assessment-results document (OSCAL 1.1.2). Validate it with oscal-cli before relying on it.
"""
import json, os, uuid

from .render import csv_writer

SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFORMATIONAL"}
CONF = {"high": 90, "medium": 60, "low": 30, "agent": 60}


def _open(doc):
    for r in doc["results"]:
        for f in r["findings"]:
            if f["status"] == "fail":
                yield r, f


def _cites(doc, cid):
    c = doc["catalogue"]["checks"][cid]
    std = doc["catalogue"]["standards"]
    out = []
    for s in doc["meta"]["standards"]:
        for i in c["mappings"].get(s, []):
            out.append("%s %s %s" % (std[s]["name"].split(" (")[0][:40], std[s].get("short_version", ""), i))
    return out


def asff(doc, account, region):
    ts = doc["meta"]["generated"].replace("+00:00", "Z")
    prod = "arn:aws:securityhub:%s:%s:product/%s/default" % (region, account, account)
    items = []
    for r, f in _open(doc):
        c = doc["catalogue"]["checks"][r["id"]]
        res_id = f.get("file") or f.get("node") or doc["meta"]["repo"]
        items.append({
            "SchemaVersion": "2018-10-08",
            "Id": "nfr-magic/%s/%s" % (doc["meta"]["repo"], f["id"]),
            "ProductArn": prod,
            "GeneratorId": "nfr-magic/%s" % r["id"],
            "AwsAccountId": account,
            "Types": ["Software and Configuration Checks/Industry and Regulatory Standards"],
            "CreatedAt": ts, "UpdatedAt": ts,
            "Severity": {"Label": SEV_LABEL[f["severity"]]},
            "FindingProviderFields": {"Severity": {"Label": SEV_LABEL[f["severity"]]},
                                      "Confidence": CONF.get(str(f.get("confidence")), 60),
                                      "Types": ["Software and Configuration Checks/Industry and Regulatory Standards"]},
            "Title": ("%s: %s" % (r["id"], c["title"]))[:256],
            "Description": ("%s %s" % (f.get("message") or "", c["requirement"]))[:1024],
            "Remediation": {"Recommendation": {"Text": c["fix"][:512]}},
            "SourceUrl": None,
            "Resources": [{"Type": "Other", "Id": str(res_id)[:512], "Partition": "aws", "Region": region,
                           "Details": {"Other": {"file": str(f.get("file") or ""), "line": str(f.get("line") or ""),
                                                 "evidence": str(f.get("evidence") or "")[:256], "source": str(f.get("source"))}}}],
            "Compliance": {"Status": "FAILED", "RelatedRequirements": _cites(doc, r["id"])[:32]},
            "RecordState": "ACTIVE", "Workflow": {"Status": "NEW"},
            "ProductFields": {"nfr-magic/run": doc["meta"].get("run_id", ""), "nfr-magic/commit": doc["meta"].get("commit") or ""},
        })
        items[-1].pop("SourceUrl")
    return items


def oscal(doc):
    ns = uuid.UUID("6f0e3c1e-7d1b-4f43-9a0c-2b7a7c6d5e10")
    u = lambda *k: str(uuid.uuid5(ns, "|".join(str(x) for x in k)))
    run = doc["meta"].get("run_id", "run")
    obs, finds = [], []
    for r in doc["results"]:
        if r["status"] in ("na", "suppressed"):
            continue
        c = doc["catalogue"]["checks"][r["id"]]
        o_uuid = u(run, "obs", r["id"])
        ev = [{"href": "#" + (f.get("file") or ""), "description": "%s:%s %s" % (f.get("file") or "", f.get("line") or "", f.get("message") or "")}
              for f in r["findings"] if f["status"] == "fail" and f.get("file")][:20]
        obs.append({"uuid": o_uuid, "title": "%s %s" % (r["id"], c["title"]), "description": c["requirement"],
                    "methods": ["TEST" if r.get("source") == "auto" else "EXAMINE"], "collected": doc["meta"]["generated"],
                    **({"relevant-evidence": ev} if ev else {})})
        state = "satisfied" if r["status"] == "pass" else "not-satisfied"
        for s in doc["meta"]["standards"]:
            for cid in c["mappings"].get(s, []):
                finds.append({"uuid": u(run, "find", r["id"], s, cid), "title": "%s %s" % (s, cid),
                              "description": "%s: %s" % (r["id"], r["status"]),
                              "target": {"type": "objective-id", "target-id": "%s:%s" % (s, cid),
                                         "status": {"state": state}},
                              "related-observations": [{"observation-uuid": o_uuid}]})
    return {"assessment-results": {
        "uuid": u(run, "ar"),
        "metadata": {"title": "nfr-magic assessment: %s" % doc["meta"]["repo"], "last-modified": doc["meta"]["generated"],
                     "version": doc["meta"]["version"], "oscal-version": "1.1.2"},
        "import-ap": {"href": "#nfr-magic-assessment-plan"},
        "results": [{"uuid": u(run, "res"), "title": "nfr-magic run %s" % run,
                     "description": "Automated, evidence-linked advisory review. Not a certification or attestation.",
                     "start": doc["meta"]["generated"], "observations": obs, "findings": finds}]}}


def export(doc, fmt, out, account="000000000000", region="eu-west-2"):
    if fmt == "asff":
        p = os.path.join(out, "securityhub-asff.json")
        json.dump(asff(doc, account, region), open(p, "w"), indent=1)
    elif fmt == "oscal":
        p = os.path.join(out, "oscal-assessment-results.json")
        json.dump(oscal(doc), open(p, "w"), indent=1)
    else:
        p = os.path.join(out, "findings.csv")
        with open(p, "w", newline="", encoding="utf-8") as fh:
            w = csv_writer(fh)
            w.writerow(["finding_id", "check", "severity", "status", "file", "line", "node", "message", "source", "confidence", "controls"])
            for r in doc["results"]:
                for f in r["findings"]:
                    w.writerow([f["id"], r["id"], f["severity"], f["status"], f.get("file") or "", f.get("line") or "",
                                f.get("node") or "", f.get("message") or "", f.get("source") or "", f.get("confidence") or "",
                                "; ".join(_cites(doc, r["id"]))])
    return p
