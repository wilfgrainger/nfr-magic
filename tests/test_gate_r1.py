"""Release 1: every known way to cheat or crash the gate has a regression test here.
Run: python -m unittest discover -s tests"""
import contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from nfr_magic.cli import main  # noqa: E402
from nfr_magic import diff as DF  # noqa: E402

APP = "import subprocess, requests\n\ndef run(cmd, u):\n    subprocess.call(cmd, shell=True)\n    return requests.get(u, verify=False, timeout=5)\n"
TF = 'resource "aws_s3_bucket" "data" {\n  bucket = "data"\n  acl    = "public-read"\n}\n'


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


class Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        self.out = os.path.join(self.tmp, "out")
        self.put("app.py", APP)
        self.put("infra/main.tf", TF)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, rel, text):
        p = os.path.join(self.repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "w").write(text if isinstance(text, str) else json.dumps(text))

    def git(self, *a):
        return subprocess.run(["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@t"] + list(a),
                              capture_output=True, text=True, check=True)

    def commit(self):
        if not os.path.exists(os.path.join(self.repo, ".git")):
            self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-qm", "c")

    def ci(self, *extra):
        return run("ci", self.repo, "--out", self.out, *extra)

    def findings(self):
        doc = json.load(open(os.path.join(self.out, "findings.json")))
        return {f["id"]: dict(f, check=r["id"]) for r in doc["results"] for f in r["findings"]}

    # ---- verdicts
    def _dismiss_all(self):
        run("scan", self.repo, "--out", self.out)
        by = {}
        for f in self.findings().values():
            by.setdefault(f["check"], []).append(f["id"])
        return {"reviews": [{"check": c, "status": "na", "confidence": "high", "rationale": "n/a", "false_positives": ids}
                            for c, ids in by.items()]}

    def test_ci_ignores_a_verdict_file_left_in_the_out_folder(self):
        reviews = self._dismiss_all()
        json.dump(reviews, open(os.path.join(self.out, "agent-findings.json"), "w"))
        code, text = self.ci()
        self.assertEqual(code, 1, text)
        self.assertIn("NM-SEC-031", text)

    def test_false_positive_needs_evidence_and_its_own_check(self):
        reviews = self._dismiss_all()
        p = os.path.join(self.tmp, "v.json")
        json.dump(reviews, open(p, "w"))
        code, text = self.ci("--reviews", p)
        self.assertNotEqual(code, 0, text)
        self.assertIn("REJECTED", text)
        ids = self.findings()
        sql = next(i for i, f in ids.items() if f["check"] == "NM-SEC-020")
        json.dump({"reviews": [{"check": "NM-SEC-031", "status": "pass", "confidence": "high", "evidence": "private",
                                "file": "infra/main.tf", "line": 3, "quote": 'acl    = "public-read"', "false_positives": [sql]}]},
                  open(p, "w"))
        code, text = self.ci("--reviews", p)
        self.assertIn("not a finding ID for this check", text)

    def test_stale_fail_verdict_keeps_blocking(self):
        self.put("pay.py", "def pay(pan):\n    log.info('card %s', pan)\n")
        p = os.path.join(self.tmp, "v.json")
        json.dump({"reviews": [{"check": "NM-OBS-001", "status": "fail", "severity": "critical", "confidence": "high",
                                "evidence": "PAN written to logs", "rationale": "PAN written to logs", "file": "pay.py", "line": 2,
                                "quote": "log.info('card %s', pan)"}]}, open(p, "w"))
        code, text = self.ci("--reviews", p, "--fail-on", "critical")
        self.assertIn("pay.py:2", text)
        open(os.path.join(self.repo, "pay.py"), "a").write("# unrelated comment\n")
        code, text = self.ci("--reviews", p, "--fail-on", "critical")
        self.assertEqual(code, 1, text)
        self.assertIn("pay.py:2", text)

    def test_string_line_number_does_not_crash(self):
        p = os.path.join(self.tmp, "v.json")
        json.dump({"reviews": [{"check": "NM-SEC-020", "status": "fail", "confidence": "high", "evidence": "shell",
                                "file": "app.py", "line": "4", "quote": "subprocess.call(cmd, shell=True)"}]}, open(p, "w"))
        code, text = self.ci("--reviews", p)
        self.assertEqual(code, 1, text)
        self.assertNotIn("Traceback", text)

    # ---- suppressions
    def test_suppression_needs_target_approver_and_real_expiry(self):
        for s in ({"reason": "x"}, {"reason": "x", "expires": "31/12/2099"},
                  {"check": "NM-SEC-031", "reason": "x", "by": "me", "expires": "never"},
                  {"check": "NM-SEC-031", "reason": "x", "by": "me", "expires": "2020-01-01"},
                  {"check": "NM-SEC-031", "reason": "x", "expires": "2099-01-01"}):
            self.put(".nfr-magic.json", {"suppress": [s]})
            code, text = self.ci("--fail-on", "critical")
            self.assertEqual(code, 1, "%s\n%s" % (s, text))
            self.assertIn("NM-SEC-031", text)
        self.put(".nfr-magic.json", {"suppress": [{"check": "NM-SEC-031", "reason": "x", "by": "me", "expires": "2099-01-01"}]})
        code, text = self.ci("--fail-on", "critical")
        self.assertEqual(code, 0, text)
        self.assertIn("1 suppressed", text)

    def test_inline_ignore_only_on_cited_line_with_a_reason(self):
        self.put("app.py", APP.replace("shell=True)", "shell=True)\n    # nfr-magic: ignore reviewed"))  # line after: no
        code, text = self.ci()
        self.assertIn("NM-SEC-020 app.py:4", text)
        self.put("app.py", APP.replace("shell=True)", "shell=True)  # nfr-magic: ignore"))  # no reason: no
        code, text = self.ci()
        self.assertIn("NM-SEC-020 app.py:4", text)
        self.put("app.py", APP.replace("shell=True)", "shell=True)  # nfr-magic: ignore input is a fixed list"))
        code, text = self.ci()
        self.assertNotIn("NM-SEC-020 app.py:4", text)
        self.assertIn("1 suppressed (1 inline", text)

    def test_base_mode_reads_config_from_the_base_branch(self):
        self.commit()
        self.put(".nfr-magic.json", {"suppress": [{"check": "NM-SEC-031", "reason": "x", "by": "me", "expires": "2099-01-01"}],
                                     "ignore": ["**"]})
        self.put("infra/new.tf", TF.replace('"data"', '"other"'))
        code, text = self.ci("--base", "HEAD")
        self.assertEqual(code, 1, text)
        self.assertIn("infra/new.tf", text)

    # ---- pull-request mode
    def test_repeat_violation_is_new(self):
        self.commit()
        self.put("app.py", APP + "\ndef again(cmd):\n    subprocess.call(cmd, shell=True)\n")
        code, text = self.ci("--base", "HEAD")
        self.assertEqual(code, 1, text)
        self.assertIn("app.py:8", text)

    def test_base_mode_honours_strict_and_unmapped_imports(self):
        self.commit()
        code, text = self.ci("--base", "HEAD")
        self.assertEqual(code, 0, text)
        sarif = os.path.join(self.tmp, "x.sarif")
        json.dump({"runs": [{"tool": {"driver": {"name": "T"}}, "results": [
            {"ruleId": "zz", "level": "error", "message": {"text": "odd thing"}}]}]}, open(sarif, "w"))
        code, text = self.ci("--base", "HEAD", "--import", sarif)
        self.assertEqual(code, 1, text)
        # a check that was decided in the baseline and is undecided now blocks under --strict
        base = json.load(open(os.path.join(self.out, "findings.json")))
        r = next(r for r in base["results"] if r["status"] == "needs_review")
        r["status"] = "pass"
        bp = os.path.join(self.tmp, "base.json")
        json.dump(base, open(bp, "w"))
        code, text = run("diff", "--out", self.out, "--baseline", bp, "--fail-on", "low")
        self.assertEqual(code, 0, text)
        code, text = run("diff", "--out", self.out, "--baseline", bp, "--fail-on", "low", "--strict")
        self.assertEqual(code, 1, text)
        self.assertIn("unresolved", text)

    def test_pr_comment_cannot_be_hijacked(self):
        f = {"severity": "high", "check": "NM-X", "file": "a`b\n## pwn.py", "line": 1,
             "message": "x\n\n✅ **approved** <img src=x> @org/admins | <!-- nfr-magic:pr-comment -->"}
        body = DF.comment({"new": [f], "fixed": [], "unchanged": 0}, "high", [f], {"meta": {}})
        row = next(l for l in body.splitlines() if "NM-X" in l)
        self.assertIn("approved", row)  # still on the table row, not a line of its own
        self.assertNotIn("<img", body)
        self.assertNotIn("@org", body)
        self.assertEqual(body.count("nfr-magic:pr-comment -->"), 1)

    # ---- imports
    def test_imports_fail_closed(self):
        code, text = self.ci("--import", os.path.join(self.tmp, "nope.sarif"))
        self.assertEqual(code, 2, text)
        for bad in ({"runs": None}, {"results": {"x": 1}}, {"runs": [{"tool": {"driver": {"name": 7}}, "results": [7]}]}, [1]):
            p = os.path.join(self.tmp, "bad.json")
            json.dump(bad, open(p, "w"))
            code, text = self.ci("--import", p)
            self.assertEqual(code, 2, "%s\n%s" % (bad, text))
            self.assertNotIn("Traceback", text)

    def test_vulnerabilities_in_one_file_are_not_merged(self):
        p = os.path.join(self.tmp, "trivy.json")
        json.dump({"Results": [{"Target": "package-lock.json", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "a", "Severity": "LOW"},
            {"VulnerabilityID": "CVE-2", "PkgName": "b", "Severity": "CRITICAL"},
            {"VulnerabilityID": "CVE-3", "PkgName": "c", "Severity": "CRITICAL"}]}]}, open(p, "w"))
        code, text = self.ci("--import", p, "--fail-on", "critical")
        self.assertEqual(code, 1, text)
        self.assertIn("CVE-2", text)
        self.assertIn("CVE-3", text)

    def test_import_on_a_detector_line_keeps_the_higher_severity(self):
        p = os.path.join(self.tmp, "s.sarif")
        json.dump({"runs": [{"tool": {"driver": {"name": "T", "rules": [{"id": "r", "properties": {"security-severity": "9.8"}}]}},
                             "results": [{"ruleId": "r", "message": {"text": "command injection"}, "locations": [
                                 {"physicalLocation": {"artifactLocation": {"uri": "app.py"}, "region": {"startLine": "4"}}}]}]}]},
                  open(p, "w"))
        code, text = self.ci("--import", p, "--fail-on", "critical")
        self.assertEqual(code, 1, text)
        self.assertIn("[critical] NM-SEC-020 app.py:4", text)

    # ---- gate integrity and config
    def test_gate_rejects_an_edited_findings_file(self):
        self.ci()
        p = os.path.join(self.out, "findings.json")
        text = open(p).read().replace('"status": "fail"', '"status": "resolved"')
        open(p, "w").write(text)
        code, text = run("gate", "--out", self.out, "--fail-on", "low")
        self.assertEqual(code, 2, text)

    def test_bad_config_types_exit_cleanly(self):
        for cfg in ([1], {"ignore": "vendor/**"}, {"suppress": [{"check": "NM-SEC-031", "reason": "x", "by": "m", "expires": 20200101}]},
                    {"assume": [{"check": "NM-SEC-002", "status": "bogus", "evidence": "x", "by": "me"}]}, {"suppress": "all"}):
            self.put(".nfr-magic.json", cfg)
            code, text = self.ci("--fail-on", "critical")
            self.assertIn(code, (1, 2), "%s\n%s" % (cfg, text))
            self.assertNotIn("Traceback", text)

    def test_nothing_scanned_is_not_a_pass(self):
        self.put(".nfr-magic.json", {"ignore": ["*"]})
        code, text = self.ci()
        self.assertEqual(code, 1, text)
        self.assertIn("nothing was scanned", text)

    def test_init_pins_a_release_not_a_branch(self):
        code, _ = run("init", self.repo, "--ci", "github")
        wf = open(os.path.join(self.repo, ".github/workflows/nfr-magic.yml")).read()
        self.assertNotIn("@main", wf)


if __name__ == "__main__":
    unittest.main()
