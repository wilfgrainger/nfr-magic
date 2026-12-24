"""Run: python -m unittest discover -s tests"""
import contextlib, io, json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from nfr_magic.cli import main  # noqa: E402
from nfr_magic import importers  # noqa: E402


def runj(*argv):
    """Run with --json and parse stdout only (stderr carries warnings)."""
    buf = io.StringIO()
    code = 0
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = main(list(argv) + ["--json"]) or 0
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
    return code, json.loads(buf.getvalue())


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
            "    Properties:\n      PubliclyAccessible: true\n  Role:\n    Type: AWS::IAM::Role\n    Properties:\n"
            "      AssumeRolePolicyDocument:\n        Version: 2012-10-17\n        Statement: []\n")
        code, text = run("scan", self.repo, "--out", self.out)
        self.assertEqual(code, 0, text)


class RealWorldRegressions(Base):
    """False positives and misses found by running on django, juice-shop, terragoat and awslabs templates."""
    def _scan(self, files, *extra):
        repo = os.path.join(self.tmp, "rw")
        os.makedirs(repo, exist_ok=True)
        for name, body in files.items():
            os.makedirs(os.path.dirname(os.path.join(repo, name)) or repo, exist_ok=True)
            open(os.path.join(repo, name), "w").write(body)
        code, text = run("scan", repo, "--out", self.out, *extra)
        self.assertEqual(code, 0, text)
        doc = json.load(open(os.path.join(self.out, "findings.json")))
        return {(r["id"], f["status"]) for r in doc["results"] for f in r["findings"]}, doc

    def test_field_name_is_not_a_credential(self):
        got, _ = self._scan({"forms.py": 'def v(password1_field_name="password1", token_name="access_token_name"):\n    pass\n'})
        self.assertNotIn(("NM-SEC-010", "fail"), got)

    def test_real_literal_with_test_substring_is_flagged(self):
        got, _ = self._scan({"app.py": 'DB_PASSWORD = "Latest2024!x"\n'})
        self.assertIn(("NM-SEC-010", "fail"), got)

    def test_deny_guardrail_is_not_a_wildcard_grant(self):
        got, _ = self._scan({"main.tf": 'resource "aws_iam_policy" "deny" {\n  policy = jsonencode({ Statement = [{ Effect = "Deny", '
                                         'Action = "*", Resource = "*" }] })\n}\n'}, "--inputs", "iac")
        self.assertNotIn(("NM-SEC-001", "fail"), got)

    def test_model_eval_is_not_eval(self):
        got, _ = self._scan({"infer.py": "model.eval()\nx = literal_eval(s)\n"})
        self.assertNotIn(("NM-SEC-020", "fail"), got)

    def test_variable_driven_value_needs_review_not_fail(self):
        got, _ = self._scan({"main.tf": 'resource "aws_db_instance" "db" {\n  storage_encrypted = var.enc\n  multi_az = true\n}\n'}, "--inputs", "iac")
        self.assertNotIn(("NM-SEC-012", "fail"), got)
        self.assertIn(("NM-SEC-012", "needs_review"), got)

    def test_unexpanded_module_is_reported(self):
        got, _ = self._scan({"main.tf": 'module "rds" {\n  source = "terraform-aws-modules/rds/aws"\n}\n'}, "--inputs", "iac")
        self.assertIn(("NM-OPS-004", "needs_review"), got)

    def test_plan_json_expands_modules(self):
        got, _ = self._scan({"main.tf": 'module "rds" {\n  source = "x"\n}\n'}, "--inputs", "iac",
                            "--tf-plan", os.path.join(ROOT, "tests", "fixtures", "plan.json"))
        for cid in ("NM-SEC-001", "NM-SEC-012", "NM-SEC-031", "NM-RES-003"):
            self.assertIn((cid, "fail"), got, cid)

    def test_test_file_secret_is_review_not_fail(self):
        got, _ = self._scan({"tests/test_x.py": 'API_KEY = "aZ9xQ2mP7kL4vB8n"\n'})
        self.assertNotIn(("NM-SEC-010", "fail"), got)
        self.assertIn(("NM-SEC-010", "needs_review"), got)

    def test_waf_link_needs_a_real_reference(self):
        got, _ = self._scan({"main.tf": 'resource "aws_lb" "main" {\n  internal = false\n}\n'
                                         'resource "aws_wafv2_web_acl_association" "a" {\n  resource_arn = aws_lb.mainline.arn\n'
                                         '  web_acl_arn = "x" # main\n}\n'}, "--inputs", "iac")
        self.assertIn(("NM-SEC-026", "fail"), got)


class Diff(Base):
    def test_gate_only_on_new_findings_against_git_base(self):
        g = lambda *a: subprocess.run(["git", "-C", self.repo] + list(a), capture_output=True, text=True, check=True)
        g("init", "-q"); g("add", "-A")
        g("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
        code, _ = run("ci", self.repo, "--out", self.out, "--base", "HEAD")
        self.assertEqual(code, 0)  # legacy findings do not block
        with open(os.path.join(self.repo, "app", "new.py"), "w") as f:
            f.write('import pickle\ndef load(b):\n    return pickle.loads(b)\n')
        code, text = run("ci", self.repo, "--out", self.out, "--base", "HEAD")
        self.assertEqual(code, 1, text)
        self.assertIn("NEW [high] NM-SEC-021", text)
        md = open(os.path.join(self.out, "pr-comment.md")).read()
        self.assertIn("nfr-magic:pr-comment", md)
        self.assertIn("app/new.py", md)

    def test_baseline_file(self):
        run("scan", self.repo, "--out", self.out)
        base = os.path.join(self.tmp, "base.json")
        shutil.copy(os.path.join(self.out, "findings.json"), base)
        code, text = run("diff", "--out", self.out, "--baseline", base)
        self.assertEqual(code, 0, text)
        self.assertIn("0 new", text)


class CliDx(Base):
    def test_init_writes_config_and_workflow_once(self):
        code, d = runj("init", self.repo)
        self.assertEqual(code, 0)
        self.assertIn(".github/workflows/nfr-magic.yml", d["written"])
        cfg = json.load(open(os.path.join(self.repo, ".nfr-magic.json")))
        self.assertEqual(cfg["standards"], "uk-fs")
        self.assertEqual(runj("init", self.repo)[1]["written"], [])

    def test_json_status_summary_gate(self):
        run("scan", self.repo, "--out", self.out)
        st = runj("status", "--out", self.out)[1]
        self.assertEqual(st["decided"], 0)
        self.assertTrue(st["next"]["check"])
        code, g = runj("gate", "--out", self.out)
        self.assertEqual(code, 1)
        self.assertFalse(g["passed"])
        sm = runj("summary", "--out", self.out)[1]
        self.assertIn("decided_pct", sm)


class Plugin(unittest.TestCase):
    def test_manifests_parse_and_point_at_real_files(self):
        pdir = os.path.join(ROOT, "claude-plugin")
        man = json.load(open(os.path.join(pdir, ".claude-plugin", "plugin.json")))
        from nfr_magic import __version__
        self.assertEqual(man["version"], __version__)
        mk = json.load(open(os.path.join(ROOT, ".claude-plugin", "marketplace.json")))
        self.assertEqual(mk["plugins"][0]["source"], "./claude-plugin")
        json.load(open(os.path.join(pdir, ".mcp.json")))
        hooks = json.load(open(os.path.join(pdir, "hooks", "hooks.json")))
        self.assertIn("PreToolUse", hooks["hooks"])
        for f in ("commands/nfr-review.md", "agents/nfr-verifier.md", "skills/nfr-review/SKILL.md", "hooks/pre-push-gate.sh"):
            self.assertTrue(os.path.exists(os.path.join(pdir, f)), f)
        self.assertTrue(os.access(os.path.join(pdir, "hooks", "pre-push-gate.sh"), os.X_OK))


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

    def test_negotiates_version_resources_prompts_and_batch(self):
        run("scan", self.repo, "--out", self.out)
        line = open(os.path.join(self.repo, "docs", "design.md")).read().splitlines()[0]
        good = {"check": "NM-RES-002", "status": "fail", "confidence": "high", "file": "docs/design.md", "line": 1, "quote": line, "evidence": "x"}
        bad = {"check": "NM-RES-001", "status": "pass", "confidence": "high", "file": "docs/design.md", "evidence": "x"}
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}},
                {"jsonrpc": "2.0", "id": 2, "method": "prompts/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nfr_record_verdicts",
                                                                              "arguments": {"out": self.out, "verdicts": [good, bad]}}},
                {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "nfr-magic://queue?out=" + self.out}}]
        p = subprocess.run([sys.executable, "-m", "nfr_magic", "mcp", "--root", self.tmp], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                           capture_output=True, text=True, cwd=ROOT, timeout=60)
        out = {m["id"]: m for m in (json.loads(l) for l in p.stdout.splitlines() if l.strip())}
        self.assertNotEqual(out[1]["result"]["protocolVersion"], "1999-01-01")
        self.assertEqual(out[2]["result"]["prompts"][0]["name"], "nfr_review")
        txt = out[3]["result"]["content"][0]["text"]
        self.assertIn("Recorded NM-RES-002", txt)
        self.assertIn("REJECTED", txt)
        kept = json.load(open(os.path.join(self.out, "agent-findings.json")))["reviews"]
        self.assertEqual([r["check"] for r in kept], ["NM-RES-002"])
        self.assertIn("items", out[4]["result"]["contents"][0]["text"])

    def test_report_does_not_rewrite_agent_findings(self):
        run("scan", self.repo, "--out", self.out)
        line = open(os.path.join(self.repo, "docs", "design.md")).read().splitlines()[0]
        af = os.path.join(self.out, "agent-findings.json")
        json.dump({"reviews": [{"check": "NM-RES-002", "status": "fail", "confidence": "high", "file": "docs/design.md",
                                "line": 1, "quote": line, "evidence": "x"}]}, open(af, "w"))
        before = open(af).read()
        run("report", "--out", self.out)
        self.assertEqual(before, open(af).read())
        self.assertTrue(os.path.exists(os.path.join(self.out, "verdict-state.json")))


class StressRegressions(Base):
    """Found by hostile inputs, six more real repos (rds module, k8s examples, NodeGoat, fastapi, cdk examples, checkov) and fuzzing."""
    _scan = RealWorldRegressions._scan

    def test_reference_names_and_hashes_are_not_credentials(self):
        got, _ = self._scan({"app.py": 'secret_name = "rds-db-credentials/prod-secret"\nSECRET_ARN = "arn:aws:secretsmanager:x"\n'
                                       'u = {"hashed_password": "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"}\n'})
        self.assertNotIn(("NM-SEC-010", "fail"), got)

    def test_credential_in_docs_needs_review(self):
        got, _ = self._scan({"docs/setup.md": "    PASSWORD = 'Pr0d-Passw0rd!x'\n", "app.py": "x = 1\n"})
        self.assertNotIn(("NM-SEC-010", "fail"), got)
        self.assertIn(("NM-SEC-010", "needs_review"), got)

    def test_log_message_text_and_references_are_not_fields(self):
        got, _ = self._scan({"a.js": "console.log(`Retrieving secret from ${secretArn}`);\nconsole.log('Host:', secret.host);\n"})
        self.assertNotIn(("NM-OBS-002", "fail"), got)
        got, _ = self._scan({"b.js": "console.log('user', user.password);\n"})
        self.assertIn(("NM-OBS-002", "fail"), got)

    def test_js_yaml_load_and_eval_method_definitions(self):
        got, _ = self._scan({"y.ts": "return yaml.load(doc);\n", "t.py": "class N:\n    def eval(self, context):\n        return 1\n"})
        self.assertNotIn(("NM-SEC-021", "fail"), got)
        self.assertNotIn(("NM-SEC-020", "fail"), got)

    def test_lambda_base_image_is_not_root(self):
        got, _ = self._scan({"Dockerfile": "FROM node:20 AS b\nRUN true\nFROM public.ecr.aws/lambda/nodejs:20\nCMD [\"h\"]\n"})
        self.assertNotIn(("NM-SEC-033", "fail"), got)

    def test_skipped_files_are_reported_and_symlinks_do_not_escape(self):
        repo = os.path.join(self.tmp, "rw")
        os.makedirs(repo, exist_ok=True)
        open(os.path.join(repo, "big.py"), "w").write("x = 1\n" * 400000)
        secret = os.path.join(self.tmp, "outside.py")
        open(secret, "w").write('API_KEY = "Zx9Qw8Er7Ty6Ui5Op4As"\n')
        os.symlink(secret, os.path.join(repo, "link.py"))
        got, doc = self._scan({"ok.py": "x = 1\n"})
        self.assertNotIn(("NM-SEC-010", "fail"), got)
        self.assertEqual({s["file"] for s in doc["meta"]["skipped"]}, {"big.py", "link.py"})

    def test_bad_inputs_exit_cleanly(self):
        code, text = run("scan", os.path.join(self.tmp, "missing"), "--out", self.out)
        self.assertNotEqual(code, 0)
        self.assertIn("No such directory", text)
        plan = os.path.join(self.tmp, "plan.json")
        open(plan, "w").write("not json")
        code, text = run("scan", self.repo, "--tf-plan", plan, "--out", self.out)
        self.assertNotEqual(code, 0)
        self.assertIn("cannot read Terraform plan", text)
        self.assertNotIn("Traceback", text)

    def test_malformed_verdicts_are_rejected_not_crashes(self):
        from nfr_magic import verdicts as V
        base = {"check": "NM-SEC-020", "status": "fail", "confidence": "high", "evidence": "x"}
        junk = [None, "x", [1], 5, 1.5, True, {}, ["a"], "a\x00b", float("inf")]
        for k in ("check", "status", "file", "line", "quote", "node", "severity", "false_positives"):
            for v in junk:
                ok, errs = V.validate([dict(base, **{k: v})], {"NM-SEC-020"}, self.repo, set(), set())
        for top in ({"a": 1}, "s", None, 5, ["x", None]):
            ok, errs = V.validate(top, {"NM-SEC-020"}, self.repo, set(), set())
            self.assertFalse(ok)
            self.assertTrue(errs)

    def test_static_site_on_cloudflare(self):
        """From scanning a Cloudflare Pages PWA with a Worker backend."""
        got, doc = self._scan({"_headers": "/*\n  Content-Security-Policy: default-src 'none'\n", "index.html": "<p>x</p>\n",
                               "live/wrangler.jsonc": '{"name": "w", "main": "src/index.js"}\n',
                               "watch.js": "function f(){try{old.close();}catch(e){}}\n",
                               "tests/a.spec.mjs": "await expect(page.getByRole('button')).toHaveAccessibleName('Go');\n"})
        self.assertNotIn(("NM-SEC-025", "fail"), got)
        self.assertIn(("NM-SEC-025", "needs_review"), got)
        status = {r["id"]: r["status"] for r in doc["results"]}
        self.assertNotEqual(status["NM-ACC-001"], "fail")
        self.assertIn(status["NM-SEC-023"], ("pass", "partial"))
        self.assertEqual(doc["meta"]["out_of_scope"].get("cloudflare-workers"), 1)

    def test_outputs_are_safe_for_spreadsheets_and_sarif(self):
        got, doc = self._scan({"=evil.py": 'password = "=HYPERLINK(1)Zx9Qw8Er"\n', "sp ace/x.py": "x = eval(input())\n"})
        run("export", "--out", self.out, "--format", "csv")
        for name in ("findings.csv", "matrix.csv"):
            for line in open(os.path.join(self.out, name), encoding="utf-8"):
                self.assertNotIn(",=", line)
                self.assertFalse(line.startswith("="))
        uris = {l["physicalLocation"]["artifactLocation"]["uri"] for r in json.load(open(os.path.join(self.out, "results.sarif")))["runs"][0]["results"]
                for l in r.get("locations", [])}
        self.assertIn("sp%20ace/x.py", uris)
        self.assertIn("%3Devil.py", uris)

    def test_utf16_and_bom_files_are_read(self):
        repo = os.path.join(self.tmp, "rw")
        os.makedirs(repo, exist_ok=True)
        open(os.path.join(repo, "u16.py"), "w", encoding="utf-16").write("z = eval(input())\n")
        got, doc = self._scan({"bom.py": "\ufeffy = eval(input())\n"})
        ev = {f["file"]: f["evidence"] for r in doc["results"] for f in r["findings"] if r["id"] == "NM-SEC-020"}
        self.assertEqual(ev.get("bom.py"), "y = eval(input())")
        self.assertIn("u16.py", ev)

    def test_parallel_scans_into_one_folder(self):
        procs = [subprocess.Popen([sys.executable, "-m", "nfr_magic", "scan", self.repo, "--out", self.out], cwd=ROOT,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) for _ in range(3)]
        errs = [p.communicate(timeout=120)[1] for p in procs]
        self.assertEqual([p.returncode for p in procs], [0, 0, 0], errs)

    def test_mcp_survives_garbage(self):
        lines = ["[1,2]", "5", "null", "{bad", json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"})]
        p = subprocess.run([sys.executable, "-m", "nfr_magic", "mcp"], input="\n".join(lines) + "\n",
                           capture_output=True, text=True, cwd=ROOT, timeout=60)
        out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
        self.assertEqual(len(out), 5)
        self.assertEqual(out[-1], {"jsonrpc": "2.0", "id": 9, "result": {}})


if __name__ == "__main__":
    unittest.main()
