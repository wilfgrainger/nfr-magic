"""Release 1 detector regressions, one per reproduced defect. Fixtures live in corpus/r1-* so `bench` scores them too.
Run: python -m unittest tests.test_detectors_r1"""
import os, shutil, sys, tempfile, time, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from nfr_magic import detectors as D  # noqa: E402


def ctx(case):
    return D.Context(os.path.join(ROOT, "corpus", case), {"code", "iac", "docs"})


def run(c, det):
    return D.DETECTORS[det](c)


def sts(hits):
    return sorted({h["status"] for h in hits})


def on(hits, needle, status="fail"):
    """Hits of one status whose file, evidence or message mentions needle."""
    return [h for h in hits if h["status"] == status
            and needle in " ".join(str(h.get(k) or "") for k in ("file", "evidence", "message"))]


class Tmp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def repo(self, files):
        for rel, text in files.items():
            p = os.path.join(self.tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(text)
        return D.Context(self.tmp, {"code", "iac", "docs"})


class NoPyYaml(Tmp):
    """CloudFormation YAML on a default install: force the fallback reader whether or not PyYAML is present."""
    def setUp(self):
        super().setUp()
        self._yaml, D._YAML = D._YAML, None

    def tearDown(self):
        D._YAML = self._yaml
        super().tearDown()

    def test_05_cfn_yaml_fallback(self):
        c = ctx("r1-cfn-yaml")
        self.assertEqual(sorted(r["name"] for r in c.resources), ["AdminPolicy", "GoodDb", "PublicDb", "SshGroup"])
        self.assertEqual(c.parse_errors, [])
        self.assertTrue(on(run(c, "public_db"), "PublicDb"))
        self.assertTrue(on(run(c, "iam_wildcard"), "AdminPolicy"))
        ssh = on(run(c, "sg_open_ingress"), "SshGroup")
        self.assertEqual([h["severity"] for h in ssh], ["critical"])
        self.assertEqual(sts(run(c, "deletion_protection")), ["pass"])

    def test_05_cfn_unread_resources_are_not_a_pass(self):
        c = self.repo({"template.yaml": 'AWSTemplateFormatVersion: "2010-09-09"\nResources:\n  Db: {Type: "AWS::RDS::DBInstance", '
                                        'Properties: {PubliclyAccessible: false, StorageEncrypted: true, MultiAZ: true}}\n'})
        self.assertEqual(c.resources, [])
        self.assertTrue(c.parse_errors)
        for det in ("public_db", "encryption_at_rest", "single_az"):
            self.assertEqual(sts(run(c, det)), ["needs_review"], det)


class Detectors(Tmp):
    def test_01_generatename_manifest_parses_fast(self):
        t0 = time.time()
        c = ctx("r1-k8s-generatename")
        self.assertLess(time.time() - t0, 2)
        self.assertEqual([r["k8s_kind"] for r in c.k8s], ["Job"])
        self.assertTrue(on(run(c, "k8s_image_unpinned"), "migrate:latest"))

    def test_02_tf_trailing_comment(self):
        self.assertTrue(on(run(ctx("r1-tf-comment-bad"), "public_db"), "public"))
        good = ctx("r1-tf-comment-good")
        for det in ("public_db", "encryption_at_rest", "single_az", "deletion_protection"):
            self.assertEqual(sts(run(good, det)), ["pass"], det)

    def test_03_tf_modules_are_not_na_or_pass(self):
        c = ctx("r1-tf-module")
        self.assertTrue(on(run(c, "public_db"), "db"))
        self.assertTrue(on(run(c, "encryption_at_rest"), "db"))
        self.assertTrue(on(run(c, "sg_open_ingress"), "sg"))
        for det in ("single_az", "deletion_protection", "public_storage", "iam_wildcard", "tls_in_transit", "backups"):
            self.assertEqual(sts(run(c, det)), ["needs_review"], det)

    def test_04_sg_shapes(self):
        hits = run(ctx("r1-tf-sg"), "sg_open_ingress")
        sev = {n: [h["severity"] for h in on(hits, "aws_security_group " + n)] for n in ("dynamic", "attr_list", "range", "web")}
        self.assertEqual(sev, {"dynamic": ["critical"], "attr_list": ["critical"], "range": ["high"], "web": []})
        self.assertTrue(on(hits, "computed", "needs_review"))

    def test_06_iam_wildcards_and_public_policy(self):
        c = ctx("r1-tf-iam")
        iam = run(c, "iam_wildcard")
        self.assertTrue(on(iam, "admin"))
        self.assertEqual([h["severity"] for h in on(iam, "reader")], ["critical"])
        self.assertEqual([h["severity"] for h in on(run(c, "public_storage"), "open")], ["critical"])

    def test_07_import_paths_are_not_ciphers(self):
        self.assertEqual(sts(run(ctx("r1-code-fp"), "weak_crypto")), ["pass"])
        c = self.repo({"a.py": "from Crypto.Cipher import DES\nc = DES.new(key, DES.MODE_ECB)\n"})
        self.assertTrue(on(run(c, "weak_crypto"), "a.py"))

    def test_08_nested_parentheses_and_stage_aliases(self):
        c = ctx("r1-code-fp")
        self.assertFalse(on(run(c, "http_no_timeout"), "client.py"))
        self.assertEqual(sts(run(c, "unsafe_deserialisation")), ["pass"])
        self.assertEqual(sts(run(c, "image_unpinned")), ["pass"])
        self.assertEqual(sts(run(c, "dockerfile_root")), ["pass"])

    def test_09_luhn_number_needs_a_card_word(self):
        self.assertFalse(on(run(ctx("r1-code-fp"), "pan_pattern"), "company_ids.py"))
        c = self.repo({"pay.py": "card_number = 5555555555554444\n", "pay2.py": "cardNumber = '4111 1111 1111 1111'\n"})
        self.assertEqual(len([h for h in run(c, "pan_pattern") if h["status"] == "fail"]), 2)

    def test_10_keyword_anywhere_is_not_a_control(self):
        c = ctx("r1-weak-pass")
        for det in ("dep_scanning", "sast", "load_tests", "tests_present", "adr_present"):
            self.assertEqual(sts(run(c, det)), ["fail"], det)
        c = self.repo({"package.json": '{"devDependencies": {"snyk": "1.0.0"}}\n'})
        self.assertEqual(sts(run(c, "dep_scanning")), ["partial"])

    def test_11_code_detectors_do_not_pass_blind(self):
        c = ctx("r1-code-fn")
        self.assertTrue(on(run(c, "sql_concat"), "db.py"))
        shell = run(c, "shell_injection")
        self.assertTrue(on(shell, "db.py") and on(shell, "run.js"))
        self.assertEqual(sts(run(c, "http_no_timeout")), ["needs_review"])
        self.assertTrue(on(run(c, "secrets"), ".env"))
        self.assertTrue(on(run(c, "dockerfile_root"), "Dockerfile"))
        eol = run(c, "eol_runtime")
        self.assertTrue(on(eol, ".nvmrc") and on(eol, ".python-version"))
        c = self.repo({"main.go": "package main\n"})
        self.assertEqual(sts(run(c, "sql_concat")), ["needs_review"])
        self.assertEqual(sts(run(c, "secrets")), ["pass"])

    def test_11_eol_table(self):
        c = self.repo({"main.tf": 'resource "aws_lambda_function" "a" {\n  runtime = "nodejs20.x"\n}\n'
                                  'resource "aws_lambda_function" "b" {\n  runtime = "python3.10"\n}\n'
                                  'resource "aws_lambda_function" "c" {\n  runtime = "python3.12"\n}\n',
                       "Dockerfile": "FROM node:22-slim\nUSER node\n"})
        self.assertEqual(sorted(h["line"] for h in run(c, "eol_runtime") if h["status"] == "fail"), [2, 5])

    def test_12_k8s_per_document_and_kustomize_patches(self):
        c = ctx("r1-k8s-helm-word")
        self.assertEqual([h["severity"] for h in on(run(c, "k8s_security_context"), "Privileged")], ["critical"])
        self.assertNotIn("google-app-engine", c.out_of_scope)
        c = ctx("r1-k8s-kustomize")
        self.assertEqual([r["file"] for r in c.k8s], ["base/deployment.yaml"])
        for det in ("k8s_security_context", "k8s_limits", "k8s_image_unpinned"):
            self.assertEqual(sts(run(c, det)), ["pass"], det)
        c = ctx("r1-k8s-helm-template")
        self.assertEqual(c.out_of_scope.get("helm-template"), 1)
        self.assertEqual(sts(run(c, "k8s_security_context")), ["needs_review"])

    def test_13_terraform_parsing_gaps(self):
        self.assertEqual([r["name"] for r in ctx("r1-tf-comment-good").resources], ["good"])
        c = ctx("r1-tf-json")
        self.assertTrue(on(run(c, "public_db"), "main"))
        self.assertEqual([h["severity"] for h in on(run(c, "sg_open_ingress"), "ssh")], ["critical"])
        self.assertTrue(on(run(ctx("r1-cfn-json-tls"), "tls_in_transit"), "Cdn"))
        c = ctx("r1-tf-stores")
        enc = run(c, "encryption_at_rest")
        self.assertEqual(sts(enc), ["needs_review"])
        self.assertTrue(on(enc, "dw", "needs_review") and on(enc, "docs", "needs_review") and on(enc, "app", "needs_review"))
        self.assertTrue(on(run(c, "public_db"), "dw", "needs_review"))

    def test_14_long_single_lines_finish_fast(self):
        c = self.repo({"a.py": "cursor.execute('" + "select x " * 23000 + "\n", "b.py": "password" * 20000 + "\n"})
        t0 = time.time()
        run(c, "sql_concat"), run(c, "secrets")
        self.assertLess(time.time() - t0, 5)
        self.assertIn("a.py", [f for f, _ in c.skipped])

    def test_inline_ignore_marker_still_emits_the_finding(self):
        c = self.repo({"a.py": "import requests\nrequests.get(url)  # nfr-magic: ignore\n"})
        self.assertTrue(on(run(c, "http_no_timeout"), "a.py"))

    def test_ignore_file_marker_is_recorded_once(self):
        c = self.repo({"a.py": "# nfr-magic: ignore-file\nimport requests\nrequests.get(url)\n"})
        self.assertFalse(on(run(c, "http_no_timeout"), "a.py"))
        run(c, "sql_concat")
        self.assertEqual(c.skipped, [("a.py", "nfr-magic: ignore-file marker")])


if __name__ == "__main__":
    unittest.main()
