"""Run: python -m unittest discover -s tests"""
import contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from nfr_magic.cli import main  # noqa: E402
from nfr_magic import importers, verdicts  # noqa: E402


def run(*argv):
    buf = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        try:
            code = main(list(argv)) or 0
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
            print(e.code)
    return code, buf.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        shutil.copytree(os.path.join(ROOT, "examples", "sample"), self.repo)
        self.out = os.path.join(self.tmp, "out")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class Catalogue(unittest.TestCase):
    def test_validate(self):
        code, text = run("validate")
        self.assertEqual(code, 0, text)

    def test_bench_corpus(self):
        code, text = run("bench", "--corpus", os.path.join(ROOT, "corpus"), "--min-precision", "0.95", "--min-recall", "0.95")
        self.assertEqual(code, 0, text)


class Scan(Base):
    def test_scan_and_gate(self):
        code, _ = run("scan", self.repo, "--out", self.out)
        self.assertEqual(code, 0)
        doc = json.load(open(os.path.join(self.out, "scan.json")))
        fails = {r["id"] for r in doc["results"] if r["status"] == "fail"}
        self.assertIn("NM-SEC-031", fails)
        code, _ = run("report", "--out", self.out)
        self.assertEqual(code, 0)
        for f in ("report.html", "report.md", "matrix.csv", "results.sarif", "share-card.svg"):
            self.assertTrue(os.path.exists(os.path.join(self.out, f)), f)
        code, _ = run("gate", "--out", self.out, "--fail-on", "high")
        self.assertEqual(code, 1)

    def test_secrets_masked(self):
        run("scan", self.repo, "--out", self.out)
        run("report", "--out", self.out)
        for name in os.listdir(self.out):
            p = os.path.join(self.out, name)
            if os.path.isfile(p):
                self.assertNotIn("AKIA" + "IOSFODNN7EXAMPLE", open(p, errors="ignore").read(), name)

    def test_stable_ids(self):
        run("scan", self.repo, "--out", self.out)
        a = json.load(open(os.path.join(self.out, "scan.json")))
        run("scan", self.repo, "--out", self.out + "2")
        b = json.load(open(os.path.join(self.out + "2", "scan.json")))
        ids = lambda d: sorted(f["id"] for r in d["results"] for f in r["findings"])
        self.assertEqual(ids(a), ids(b))

    def test_exports(self):
        run("scan", self.repo, "--out", self.out)
        run("report", "--out", self.out)
        for fmt, name in (("asff", "securityhub-asff.json"), ("oscal", "oscal-assessment-results.json"), ("csv", "findings.csv")):
            code, text = run("export", "--out", self.out, "--format", fmt, "--account", "123456789012")
            self.assertEqual(code, 0, text)
            self.assertTrue(os.path.exists(os.path.join(self.out, name)))
        asff = json.load(open(os.path.join(self.out, "securityhub-asff.json")))
        first = asff[0] if isinstance(asff, list) else asff["Findings"][0]
        self.assertEqual(first["SchemaVersion"], "2018-10-08")


class Verdicts(Base):
    def _write(self, reviews):
        json.dump({"reviews": reviews}, open(os.path.join(self.out, "agent-findings.json"), "w"))

    def test_rejects_unsupported_pass(self):
        run("scan", self.repo, "--out", self.out)
        self._write([{"check": "NM-RES-002", "status": "pass", "confidence": "high"}])
        code, text = run("verify", "--out", self.out)
        self.assertNotEqual(code, 0)
        self.assertIn("REJECTED", text)

    def test_rejects_fabricated_quote(self):
        run("scan", self.repo, "--out", self.out)
        self._write([{"check": "NM-RES-002", "status": "pass", "confidence": "high", "file": "docs/design.md",
                      "line": 7, "quote": "RTO 9 hours", "evidence": "x"}])
        code, text = run("verify", "--out", self.out)
        self.assertIn("quote not found", text)

    def test_accepts_abstain(self):
        run("scan", self.repo, "--out", self.out)
        self._write([{"check": "NM-RES-002", "status": "not_determinable", "confidence": "low", "rationale": "Not in scope docs"}])
        code, text = run("verify", "--out", self.out)
        self.assertEqual(code, 0, text)

    def test_rejects_file_without_line_and_quote(self):
        run("scan", self.repo, "--out", self.out)
        self._write([{"check": "NM-RES-002", "status": "pass", "confidence": "high", "file": "README.md", "evidence": "looks fine"}])
        code, text = run("verify", "--out", self.out)
        self.assertNotEqual(code, 0)
        self.assertIn("needs line and quote", text)

    def test_rejects_path_outside_root_with_shared_prefix(self):
        run("scan", self.repo, "--out", self.out)
        sib = self.repo + "-evil"
        os.makedirs(sib)
        open(os.path.join(sib, "f.md"), "w").write("a quote that exists only outside the root\n")
        self._write([{"check": "NM-RES-002", "status": "pass", "confidence": "high", "file": "../repo-evil/f.md", "line": 1,
                      "quote": "a quote that exists only outside the root", "evidence": "x"}])
        code, text = run("verify", "--out", self.out)
        self.assertIn("outside the reviewed folder", text)

    def test_rejects_unknown_severity(self):
        run("scan", self.repo, "--out", self.out)
        self._write([{"check": "NM-RES-002", "status": "not_determinable", "confidence": "low", "rationale": "r", "severity": "severe"}])
        code, text = run("verify", "--out", self.out)
        self.assertIn("severity", text)

    def test_stale_verdict_is_requeued(self):
        run("scan", self.repo, "--out", self.out)
        line = open(os.path.join(self.repo, "docs", "design.md")).read().splitlines()[0]
        self._write([{"check": "NM-RES-002", "status": "fail", "confidence": "high", "file": "docs/design.md", "line": 1,
                      "quote": line, "evidence": "x"}])
        run("report", "--out", self.out)
        code, text = run("status", "--out", self.out)
        self.assertNotIn("NM-RES-002", text.split("Then:")[0])
        with open(os.path.join(self.repo, "docs", "design.md"), "a") as f:
            f.write("\nchanged\n")
        code, text = run("status", "--out", self.out)
        self.assertIn("Next item: NM-RES-002", text)
        self.assertIn("stale", text)


class CloudFormationYaml(Base):
    def test_unquoted_template_version_date(self):
        open(os.path.join(self.repo, "stack.yaml"), "w").write(
            "AWSTemplateFormatVersion: 2010-09-09\nResources:\n  Db:\n    Type: AWS::RDS::DBInstance\n"
            "    Properties:\n      PubliclyAccessible: true\n")
        code, text = run("scan", self.repo, "--out", self.out)
        self.assertEqual(code, 0, text)


class Importers(unittest.TestCase):
    def test_checkov_and_gitleaks(self):
        tmp = tempfile.mkdtemp()
        try:
            p1 = os.path.join(tmp, "c.json")
            json.dump({"results": {"failed_checks": [{"check_id": "CKV_AWS_17", "check_name": "Ensure RDS is not publicly accessible",
                                                       "file_path": "/main.tf", "file_line_range": [1, 3]}]}}, open(p1, "w"))
            p2 = os.path.join(tmp, "g.json")
            json.dump([{"RuleID": "aws-access-token", "Description": "AWS key", "File": "a.py", "StartLine": 2}], open(p2, "w"))
            got = [i["message"] for p in (p1, p2) for i, _ in importers.parse(p, {})]
            self.assertEqual(len(got), 2)
        finally:
            shutil.rmtree(tmp)


class NoNetwork(unittest.TestCase):
    def test_no_network_imports(self):
        pkg = os.path.join(ROOT, "nfr_magic")
        for f in os.listdir(pkg):
            if f.endswith(".py"):
                src = open(os.path.join(pkg, f)).read()
                for bad in ("import urllib.request", "import http.client", "import socket", "import requests"):
                    self.assertNotIn(bad, src, f)


class MCP(Base):
    def test_handshake_and_tools(self):
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
        p = subprocess.run([sys.executable, "-m", "nfr_magic", "mcp"], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                           capture_output=True, text=True, cwd=ROOT, timeout=60)
        out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
        self.assertEqual(out[0]["result"]["serverInfo"]["name"], "nfr-magic")
        self.assertIn("nfr_record_verdict", [t["name"] for t in out[1]["result"]["tools"]])


if __name__ == "__main__":
    unittest.main()
