"""Release 1 regressions for outputs, MCP confinement, the push hook and install pins.
Run: python -m unittest tests.test_outputs_r1"""
import base64, hashlib, json, os, re, shutil, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_nfr_magic import ROOT, Base, run  # noqa: E402
from nfr_magic import __version__, archmap  # noqa: E402

SHA = r"[0-9a-f]{40}"
EVIL = "x<!--<script>.py"
EVIL_MD = "a`\n## Injected heading\n<!-- nfr-magic:pr-comment -->.py"
BAD_CODE = "import os\n\ndef f(x):\n    return eval(x)\n"


def read(*rel):
    return open(os.path.join(ROOT, *rel), encoding="utf-8").read()


class Html(Base):
    def render(self, *names):
        for n in names:
            open(os.path.join(self.repo, "app", n), "w").write(BAD_CODE)
        self.assertEqual(run("scan", self.repo, "--out", self.out)[0], 0)
        self.assertEqual(run("report", "--out", self.out)[0], 0)
        return open(os.path.join(self.out, "report.html"), encoding="utf-8").read()

    def test_embedded_json_has_no_markup(self):
        page = self.render(EVIL)
        data = page.split('<script id="data" type="application/json">', 1)[1].split("</script>", 1)[0]
        self.assertIn(EVIL, json.dumps(json.loads(data), ensure_ascii=False))  # the hostile name is really in the data
        for ch in "<>&":
            self.assertNotIn(ch, data)

    def test_csp_allows_only_the_shipped_scripts(self):
        page = self.render()
        csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page)
        self.assertTrue(csp, "no CSP meta tag")
        self.assertNotIn("'unsafe-inline'", csp.group(1).split("script-src")[1].split(";")[0])
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertEqual(len(scripts), 2)
        for s in scripts:
            self.assertIn("'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode(), csp.group(1))

    def test_templates_escape_line(self):
        for f in ("map.js", "report.html"):
            self.assertNotRegex(read("nfr_magic", "templates", f), r"\+\s*[\w.]+\.line\b")

    def test_authored_line_is_an_integer(self):
        derived = {"nodes": [], "edges": [], "ranges": [], "code_dirs": {}}
        got = archmap.merge_authored(derived, {"nodes": [{"id": "a", "line": "<img src=x onerror=alert(1)>"}, {"id": "b", "line": "12"}]})
        self.assertEqual({n["id"]: n["line"] for n in got["nodes"]}, {"a": None, "b": 12})


class Markdown(Base):
    def test_file_names_cannot_inject_markdown(self):
        try:
            open(os.path.join(self.repo, "app", EVIL_MD), "w").write(BAD_CODE)
        except OSError:
            self.skipTest("file system refuses the name")
        run("scan", self.repo, "--out", self.out)
        run("report", "--out", self.out)
        md = open(os.path.join(self.out, "report.md"), encoding="utf-8").read()
        self.assertIn("Injected heading", md)  # the finding is reported, on one line
        self.assertNotRegex(md, r"(?m)^## Injected")
        self.assertNotIn("<!--", md)
        self.assertEqual([l for l in md.splitlines() if "Injected heading" in l and l.count("`") % 2], [])


class McpConfinement(Base):
    def rpc(self, *msgs, cwd=None):
        msgs = [dict(m, jsonrpc="2.0", id=i + 1) for i, m in enumerate(msgs)]
        p = subprocess.run([sys.executable, "-m", "nfr_magic", "mcp"], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                           capture_output=True, text=True, cwd=cwd or self.tmp, timeout=120, env=dict(os.environ, PYTHONPATH=ROOT))
        return [json.loads(l) for l in p.stdout.splitlines() if l.strip()]

    def tool(self, name, **args):
        r = self.rpc({"method": "tools/call", "params": {"name": name, "arguments": args}})[0]["result"]
        return r["isError"], r["content"][0]["text"]

    def setUp(self):
        super().setUp()
        self.outside = tempfile.mkdtemp()

    def tearDown(self):
        super().tearDown()
        shutil.rmtree(self.outside, ignore_errors=True)

    def test_inside_root_works(self):
        err, text = self.tool("nfr_scan", path="repo")
        self.assertFalse(err, text)
        self.assertTrue(os.path.exists(os.path.join(self.repo, ".nfr-magic", "scan.json")))
        r = self.rpc({"method": "resources/read", "params": {"uri": "nfr-magic://queue?out=repo/.nfr-magic"}})[0]
        self.assertIn("items", r["result"]["contents"][0]["text"])

    def test_scan_path_outside_root(self):
        err, text = self.tool("nfr_scan", path=self.outside, out=self.out)
        self.assertTrue(err)
        self.assertIn("outside", text)
        self.assertFalse(os.path.exists(self.out))

    def test_out_outside_root_even_through_a_symlink(self):
        os.symlink(self.outside, os.path.join(self.tmp, "link"))
        for out in (self.outside, "link", os.path.join("repo", "..", "..", os.path.basename(self.outside))):
            err, text = self.tool("nfr_scan", path=self.repo, out=out)
            self.assertTrue(err, out)
            self.assertIn("outside", text)
        self.assertEqual(os.listdir(self.outside), [])
        for name, args in (("nfr_status", {}), ("nfr_render", {}), ("nfr_list_review_items", {}),
                           ("nfr_record_verdicts", {"verdicts": []})):
            self.assertIn("outside", self.tool(name, out=self.outside, **args)[1], name)

    def test_resource_outside_root(self):
        run("scan", self.repo, "--out", os.path.join(self.outside, "o"))
        r = self.rpc({"method": "resources/read", "params": {"uri": "nfr-magic://queue?out=" + os.path.join(self.outside, "o")}})[0]
        self.assertIn("outside", r["error"]["message"])

    def test_option_like_values_are_rejected(self):
        for name, args in (("nfr_scan", {"path": "--help"}), ("nfr_scan", {"path": "repo", "standards": "--help"}),
                           ("nfr_scan", {"path": "repo", "inputs": "-h"}), ("nfr_explain", {"check": "--help"})):
            err, text = self.tool(name, **args)
            self.assertTrue(err, args)
            self.assertNotIn("usage:", text)


@unittest.skipUnless(shutil.which("bash") and shutil.which("git"), "needs bash and git")
class PushHook(unittest.TestCase):
    HOOK = os.path.join(ROOT, "claude-plugin", "hooks", "pre-push-gate.sh")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.bin)
        os.makedirs(self.repo)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", PATH=self.bin + os.pathsep + os.environ["PATH"])
        for k in ("NFR_MAGIC_PUSH_GATE", "NFR_MAGIC_FAIL_ON"):
            self.env.pop(k, None)
        self.git("init", "-q")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.fake(0)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def git(self, *a):
        subprocess.run(["git"] + list(a), cwd=self.repo, env=self.env, check=True, capture_output=True)

    def fake(self, code, text="  NEW critical NM-SEC-001 app.py:1"):
        p = os.path.join(self.bin, "nfr-magic")
        open(p, "w").write("#!/bin/sh\necho ran >> '%s/calls'\necho '%s'\nexit %d\n" % (self.tmp, text, code))
        os.chmod(p, 0o755)

    def hook(self, cmd, **env):
        p = subprocess.run(["bash", self.HOOK], input=json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}}),
                           capture_output=True, text=True, cwd=self.repo, env=dict(self.env, **env), timeout=60)
        return p.returncode, p.stderr

    def ran(self):
        return os.path.exists(os.path.join(self.tmp, "calls"))

    def test_push_spellings_are_gated(self):
        self.fake(1)
        for cmd in ("git push", "git  push", "git -C . push", "git -c a=b push origin x", "cd . && /usr/bin/git push", "FOO=1 git push; true"):
            code, err = self.hook(cmd)
            self.assertEqual(code, 2, cmd)
            self.assertIn("NEW critical", err)

    def test_other_commands_pass_without_a_scan(self):
        self.fake(1)
        for cmd in ("git status", "git stash push", "git commit -m 'git push'", "git log --grep push", "ls"):
            self.assertEqual(self.hook(cmd)[0], 0, cmd)
        self.assertFalse(self.ran())

    def test_clean_push_passes(self):
        self.assertEqual(self.hook("git push")[0], 0)
        self.assertTrue(self.ran())

    def test_tool_error_blocks_and_is_shown(self):
        self.fake(2, "error: argument --fail-on: invalid choice")
        code, err = self.hook("git push", NFR_MAGIC_FAIL_ON="hgih")
        self.assertEqual(code, 2)
        self.assertIn("invalid choice", err)

    def test_no_upstream_blocks(self):
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        code, err = self.hook("git push")
        self.assertEqual(code, 2)
        self.assertIn("upstream", err)
        self.assertFalse(self.ran())

    def test_missing_tool_blocks(self):
        sysbin = os.pathsep.join(d for d in ("/usr/bin", "/bin") if os.path.isdir(d))
        if any(shutil.which(t, path=sysbin) for t in ("nfr-magic", "uvx")) or not all(shutil.which(t, path=sysbin) for t in ("git", "python3")):
            self.skipTest("system path does not fit")
        os.remove(os.path.join(self.bin, "nfr-magic"))
        code, err = self.hook("git push", PATH=sysbin)
        self.assertEqual(code, 2)
        self.assertIn("uvx", err)

    def test_off_switch(self):
        self.fake(1)
        self.assertEqual(self.hook("git push", NFR_MAGIC_PUSH_GATE="off")[0], 0)

    def test_unparseable_command_mentioning_push_blocks(self):
        self.fake(1)
        self.assertEqual(self.hook("git push 'unterminated")[0], 2)


class Pins(unittest.TestCase):
    FILES = ["README.md", "SKILL.md", "references/ci.md", "references/checks.md", "site/index.html", "site/llms.txt",
             "ci-templates/gitlab-ci.yml", "ci-templates/github-agent-review.yml", "claude-plugin/.mcp.json",
             "claude-plugin/README.md", "claude-plugin/hooks/pre-push-gate.sh", "claude-plugin/skills/nfr-review/SKILL.md", "nfr_magic/mcp.py"]

    def test_installs_are_pinned_to_a_commit(self):
        for f in self.FILES:
            t = read(*f.split("/"))
            self.assertNotRegex(t, r"(pip install|uvx)\s+(-\S+\s+)*[\"']?nfr-magic\b", f)  # the PyPI name is not ours
            for m in re.finditer(r"github\.com/wilfgrainger/nfr-magic(/archive/|@)(\S*)", t):
                self.assertRegex(m.group(2), r"^(%s|\$\{?NFR_MAGIC_REF\}?)" % SHA, f)
            self.assertNotRegex(t, r"git\+https://github\.com/wilfgrainger/nfr-magic(?!@)", f)
            for m in re.finditer(r"NFR_MAGIC_REF[=:]\s*\"?([^\s\"]+)", t):
                self.assertRegex(m.group(1), "^%s$" % SHA, f)

    def test_third_party_action_is_sha_pinned(self):
        for m in re.finditer(r"uses:\s*\S+@(\S+)", read("ci-templates", "github-agent-review.yml")):
            self.assertRegex(m.group(1), "^%s$" % SHA)

    def test_no_stale_version(self):
        for f in self.FILES:
            self.assertNotIn("0.2.0", read(*f.split("/")), f)
        self.assertIn("NFR Magic %s" % __version__, read("references", "checks.md"))


class Workflows(unittest.TestCase):
    def test_release_checks_tag_branch_and_quality_first(self):
        t = read(".github", "workflows", "release.yml")
        self.assertNotIn("skip-existing", t)
        build = t.index("python -m build")
        for need in ("__version__", "merge-base --is-ancestor", "nfr_magic validate", "unittest discover", "nfr_magic bench"):
            self.assertIn(need, t[:build], need)

    def test_site_role_trusts_the_environment_subject(self):
        self.assertIn("repo:${GitHubRepo}:environment:site", read("infra", "site.yaml"))
        self.assertIn("environment: site", read(".github", "workflows", "site.yml"))

    def test_ci_scans_itself_with_fixtures_ignored(self):
        self.assertIn('python -m nfr_magic ci . --out "$RUNNER_TEMP/nfr" --fail-on high', read(".github", "workflows", "ci.yml"))
        self.assertEqual(json.loads(read(".nfr-magic.json"))["ignore"], ["corpus/**", "examples/**", "tests/fixtures/**"])


if __name__ == "__main__":
    unittest.main()
