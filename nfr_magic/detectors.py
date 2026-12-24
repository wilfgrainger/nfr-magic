"""Deterministic detectors for NFR Magic.  nfr-magic: ignore-file

Every detector takes a Context and returns a list of Hit objects. Detectors are
heuristics: they favour clear evidence (file and line) and say how confident they are.
Anything they cannot decide is returned as needs_review for the agent.
Standard library only.
"""
import bisect, fnmatch, json, os, re

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", ".terraform", ".nfr-magic",
             "vendor", "target", ".next", "coverage", ".idea", ".vscode", ".tox", ".mypy_cache", ".pytest_cache",
             "site-packages", "bower_components", ".gradle", "Pods"}
CODE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".cs", ".go", ".rb", ".php",
            ".scala", ".rs", ".swift"}
CONFIG_EXT = {".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".env", ".properties", ".conf", ".xml"}
DOC_EXT = {".md", ".mdx", ".adoc", ".rst"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock",
             "go.sum", "Gemfile.lock", "Cargo.lock", "composer.lock", "packages.lock.json", "bun.lockb", "bun.lock"}
MAX_BYTES = 2_000_000
MAX_LINE = 5000  # regex passes read this much of a line: minified or hostile single-line files must not go quadratic


PLATFORM_FILES = {"wrangler.toml": "cloudflare-workers", "wrangler.json": "cloudflare-workers", "wrangler.jsonc": "cloudflare-workers",
                  "netlify.toml": "netlify", "vercel.json": "vercel", "fly.toml": "fly.io", "render.yaml": "render",
                  "app.yaml": "google-app-engine", "firebase.json": "firebase", "Pulumi.yaml": "pulumi"}


def decode(raw):
    """Text of a file: UTF-8 (BOM dropped), or UTF-16/32 when a BOM says so. Binary files read as empty."""
    import codecs
    for bom, enc in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF16_LE, "utf-16"),
                     (codecs.BOM_UTF16_BE, "utf-16")):
        if raw.startswith(bom):
            return raw.decode(enc, "replace")
    if b"\0" in raw[:4096]:
        return ""
    return raw.decode("utf-8-sig", "replace")


class PlanError(ValueError):
    pass


class Hit(dict):
    """status: fail | needs_review | partial | pass | na. gate=True on an na hit makes the whole check not applicable."""
    def __init__(self, status, file=None, line=None, evidence=None, message=None, confidence="high", severity=None, gate=False):
        super().__init__(status=status, file=file, line=line, evidence=evidence, message=message,
                         confidence=confidence, severity=severity, gate=gate)


def is_test_path(p):
    q = "/" + p.replace("\\", "/").lower()
    name = q.rsplit("/", 1)[-1]
    return (any(s in q for s in ("/test/", "/tests/", "/__tests__/", "/spec/", "/fixtures/", "/testdata/", "/mocks/"))
            or name.startswith("test_") or re.search(r"(_test|\.test|\.spec|_spec)\.[a-z]+$", name) is not None)


def _is_nfr_magic_dir(p):
    """Skip an installed copy of this tool (skill folder or package) inside a scanned repo."""
    if os.path.isdir(os.path.join(p, "nfr_magic")) and os.path.exists(os.path.join(p, "SKILL.md")):
        return True
    return os.path.basename(p) == "nfr_magic" and os.path.exists(os.path.join(p, "detectors.py"))


class Context:
    def __init__(self, root, inputs, ignore=(), tf_plan=None):
        self.root = os.path.abspath(root)
        self.tf_plan = tf_plan
        self.inputs = set(inputs)
        self.ignore = list(ignore)
        self._text = {}
        self._scan = {}
        self._lines = {}
        self.files = []
        self.skipped = []  # (file, reason): read nothing from these, and say so
        for d, dirs, fs in os.walk(self.root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not _is_nfr_magic_dir(os.path.join(d, x)))
            for f in sorted(fs):
                rel = os.path.relpath(os.path.join(d, f), self.root).replace("\\", "/")
                if any(fnmatch.fnmatch(rel, g) for g in self.ignore):
                    continue
                if rel.startswith("cdk.out/") and not f.endswith(".template.json"):
                    continue
                p = os.path.join(d, f)
                if os.path.islink(p):
                    real = os.path.realpath(p)
                    if os.path.commonpath([real, os.path.realpath(self.root)]) != os.path.realpath(self.root):
                        self.skipped.append((rel, "symlink outside the repo"))
                        continue
                try:
                    if os.path.getsize(p) > MAX_BYTES:
                        self.skipped.append((rel, "larger than %d MB" % (MAX_BYTES // 1_000_000)))
                except OSError:
                    self.skipped.append((rel, "broken link or unreadable"))
                    continue
                self.files.append(rel)
        self.code = [f for f in self.files if os.path.splitext(f)[1] in CODE_EXT]
        self.dockerfiles = [f for f in self.files if os.path.basename(f).lower().startswith("dockerfile")
                            or f.endswith(".dockerfile") or os.path.basename(f) == "Containerfile"]
        self.workflows = [f for f in self.files if f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml"))]
        self.ci_files = self.workflows + [f for f in self.files if os.path.basename(f) in (
            ".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "buildspec.yml", "bitbucket-pipelines.yml",
            "cloudbuild.yaml", ".travis.yml") or f.startswith(".circleci/") or f.startswith(".buildkite/")]
        self.docs = [f for f in self.files if os.path.splitext(f)[1] in DOC_EXT
                     or (f.endswith(".txt") and (f.startswith("docs/") or "/docs/" in f))]
        self.tf = [f for f in self.files if f.endswith((".tf", ".tf.json"))]
        self.cfn = [f for f in self.files if self._is_cfn(f)]
        self.resources = []
        self.tf_modules = []
        self.tf_module_res = []  # module calls as pseudo-resources: only their literal arguments can be read
        self.parse_errors = []
        if tf_plan:  # resolved values with modules expanded: replaces the regex parse of .tf files
            rel = os.path.relpath(os.path.abspath(tf_plan), self.root).replace("\\", "/")
            try:
                plan_text = open(tf_plan, encoding="utf-8").read()
                self.resources += parse_tf_plan(rel if not rel.startswith("..") else tf_plan, plan_text)
            except (OSError, ValueError, AttributeError, KeyError, TypeError) as e:
                raise PlanError("cannot read Terraform plan %s: %s. Make it with: terraform show -json plan.out > plan.json"
                                % (tf_plan, e))
        else:
            for f in self.tf:
                if f.endswith(".json"):
                    try:
                        res, mods = parse_tf_json(f, self.text(f))
                    except (ValueError, AttributeError, TypeError) as e:
                        self.parse_errors.append((f, str(e)))
                        continue
                else:
                    t = _tf_uncomment(self.text(f))
                    res = parse_tf(f, t)
                    mods = [{"kind": "tf", "tftype": "module", "type": "module", "name": m.group(1), "file": f,
                             "line": line_of(t, m.start(1)), "props": None, "text": t[m.end():_match_brace(t, m.end()) - 1]}
                            for m in re.finditer(r'^\s*module\s+"([^"]+)"\s*\{', t, re.M)]
                self.resources += res
                self.tf_module_res += mods
                self.tf_modules += [(m["file"], m["line"], m["name"]) for m in mods]
        # IaC this tool does not read, so silence is not mistaken for a pass
        self.out_of_scope = {}
        for f in self.tf:
            for m in re.finditer(r'^\s*resource\s+"((azurerm|google|azuread|oci|alicloud|kubernetes|helm)_)', self.text(f), re.M):
                self.out_of_scope[m.group(2)] = self.out_of_scope.get(m.group(2), 0) + 1
        for f in self.files:
            plat = PLATFORM_FILES.get(os.path.basename(f))
            if plat == "google-app-engine" and not re.search(r"(?m)^runtime:", self.text(f)):
                plat = None  # app.yaml is also a common name for a Kubernetes manifest
            if plat:
                self.out_of_scope[plat] = self.out_of_scope.get(plat, 0) + 1
            if f.endswith(".bicep") or (f.endswith(".json") and "deploymentTemplate.json" in self.text(f)[:400]):
                self.out_of_scope["azure-arm/bicep"] = self.out_of_scope.get("azure-arm/bicep", 0) + 1
        for f in self.cfn:
            try:
                self.resources += parse_cfn(f, self.text(f), self.parse_errors)
            except Exception as e:  # one unreadable template must not stop the review
                self.parse_errors.append((f, str(e)))
        patches = set()  # kustomize patch files are fragments of a workload, not workloads
        for f in self.files:
            if os.path.basename(f) in ("kustomization.yaml", "kustomization.yml"):
                blk = "".join(_yaml_block(self.text(f), k) or "" for k in ("patches", "patchesStrategicMerge"))
                patches |= {os.path.normpath(os.path.join(os.path.dirname(f), p)).replace("\\", "/")
                            for p in re.findall(r"(?m)^\s*-\s*(?:path:\s*)?['\"]?([\w./-]+\.ya?ml)", blk)}
        self.k8s, unrendered = [], []
        for f in self.files:
            if f.endswith((".yml", ".yaml")) and not f.startswith(".github/") and f not in self.cfn and f not in patches:
                self.k8s += parse_k8s(f, self.text(f), unrendered)
        if unrendered:
            self.out_of_scope["helm-template"] = len(unrendered)
        # no pass without sight: reasons a clean IaC or Kubernetes result would be a guess
        self.blind_iac = (["%d Terraform module call(s) not expanded (run with --tf-plan)" % len(self.tf_modules)]
                          if self.tf_modules else []) + ["%s: %s" % e for e in self.parse_errors]
        self.blind_k8s = ["%d Helm template document(s) not rendered (scan `helm template` output)" % len(unrendered)] if unrendered else []
        self.text_files = [f for f in self.files if os.path.splitext(f)[1] in CODE_EXT | CONFIG_EXT | DOC_EXT
                           or f.endswith((".tf", ".tfvars", ".sh", ".ps1", ".txt")) or f in self.dockerfiles
                           or os.path.basename(f).startswith(".env")]

    def lines(self, rel):
        """(newline offsets, split lines) for a file, computed once."""
        if rel not in self._lines:
            t = self.text(rel)
            self._lines[rel] = ([i for i, c in enumerate(t) if c == "\n"], t.splitlines())
        return self._lines[rel]

    def text(self, rel):
        if rel not in self._text:
            p = os.path.join(self.root, rel)
            try:
                if os.path.getsize(p) > MAX_BYTES:
                    self._text[rel] = ""
                else:
                    self._text[rel] = decode(open(p, "rb").read())
            except OSError:
                self._text[rel] = ""
        return self._text[rel]

    def scan_text(self, rel):
        """text() with the tail of over-long lines blanked (offsets kept), for regex passes."""
        if rel not in self._scan:
            t = self.text(rel)
            if any(len(l) > MAX_LINE for l in t.split("\n")):
                t = "\n".join(l[:MAX_LINE] + " " * (len(l) - MAX_LINE) for l in t.split("\n"))
                self.skipped.append((rel, "line longer than %d characters: its tail was not scanned" % MAX_LINE))
            self._scan[rel] = t
        return self._scan[rel]

    def _is_cfn(self, f):
        if f.endswith(".template.json"):
            return True
        if not f.endswith((".yml", ".yaml", ".json", ".template")) or f.startswith(".github/"):
            return False
        t = self.text(f)[:20000]
        return "AWSTemplateFormatVersion" in t or bool(re.search(r"""["']?Type["']?\s*:\s*["']?AWS::""", t))

    def has_iac(self):
        return bool(self.resources or self.tf_modules)

    def res(self, *types):
        return [r for r in self.resources if r["type"] in types]


def line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def _sighted(fn):
    """No pass without sight: a clean result becomes needs_review when IaC this detector would read was not parsed."""
    def run(ctx):
        hits = fn(ctx)
        why = ctx.blind_k8s if fn.__name__.startswith("det_k8s") else ctx.blind_iac
        if why and all(h["status"] in ("pass", "na") for h in hits):
            return [Hit("needs_review", message="Not checked: " + "; ".join(why), confidence="low")]
        return hits
    run.__name__ = fn.__name__
    return run


def _clean(ctx, exts, msg):
    """The clean result of a code detector: pass only when it has a rule for every language present."""
    other = sorted({os.path.splitext(f)[1] for f in ctx.code if not is_test_path(f)} - set(exts))
    if other:
        return [Hit("needs_review", message="No rule for %s files: not checked" % ", ".join(other), confidence="low")]
    return [Hit("pass", message=msg)]


def _call_args(text, start):
    """Text of a call's arguments from just after its opening parenthesis to the matching close."""
    depth, i = 1, start
    while i < min(len(text), start + 2000) and depth:
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        i += 1
    return text[start:i]


def grep(ctx, files, pattern, flags=re.I, skip_tests=True, per_file_limit=20):
    rx = re.compile(pattern, flags)
    out = []
    for f in dict.fromkeys(files):
        if skip_tests and is_test_path(f):
            continue
        t = ctx.scan_text(f)
        if "nfr-magic: ignore-file" in t[:600]:
            if (f, "nfr-magic: ignore-file marker") not in ctx.skipped:
                ctx.skipped.append((f, "nfr-magic: ignore-file marker"))
            continue
        n, seen = 0, set()
        offs, lines = None, None
        for m in rx.finditer(t):
            if offs is None:
                offs, lines = ctx.lines(f)
            ln = bisect.bisect_left(offs, m.start()) + 1
            if ln in seen:
                continue
            seen.add(ln)
            line = lines[ln - 1] if ln <= len(lines) else ""
            out.append((f, ln, line.strip()[:200], m))
            n += 1
            if n >= per_file_limit:
                break
    return out


# ------------------------------------------------------------------ IaC parsing
TF_TO_CFN = {
    "aws_s3_bucket": "AWS::S3::Bucket", "aws_db_instance": "AWS::RDS::DBInstance",
    "aws_rds_cluster_instance": "AWS::RDS::DBInstance", "aws_rds_cluster": "AWS::RDS::DBCluster",
    "aws_ebs_volume": "AWS::EC2::Volume", "aws_efs_file_system": "AWS::EFS::FileSystem",
    "aws_elasticache_replication_group": "AWS::ElastiCache::ReplicationGroup",
    "aws_opensearch_domain": "AWS::OpenSearchService::Domain", "aws_elasticsearch_domain": "AWS::OpenSearchService::Domain",
    "aws_security_group": "AWS::EC2::SecurityGroup", "aws_security_group_rule": "AWS::EC2::SecurityGroupIngress",
    "aws_vpc_security_group_ingress_rule": "AWS::EC2::SecurityGroupIngress",
    "aws_lb_listener": "AWS::ElasticLoadBalancingV2::Listener", "aws_alb_listener": "AWS::ElasticLoadBalancingV2::Listener",
    "aws_lb": "AWS::ElasticLoadBalancingV2::LoadBalancer", "aws_alb": "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "aws_cloudfront_distribution": "AWS::CloudFront::Distribution", "aws_kms_key": "AWS::KMS::Key",
    "aws_dynamodb_table": "AWS::DynamoDB::Table", "aws_iam_access_key": "AWS::IAM::AccessKey",
    "aws_iam_user": "AWS::IAM::User", "aws_cloudtrail": "AWS::CloudTrail::Trail",
    "aws_cloudwatch_log_group": "AWS::Logs::LogGroup", "aws_cloudwatch_metric_alarm": "AWS::CloudWatch::Alarm",
    "aws_cloudwatch_composite_alarm": "AWS::CloudWatch::CompositeAlarm",
    "aws_wafv2_web_acl_association": "AWS::WAFv2::WebACLAssociation", "aws_wafv2_web_acl": "AWS::WAFv2::WebACL",
    "aws_api_gateway_rest_api": "AWS::ApiGateway::RestApi", "aws_apigatewayv2_api": "AWS::ApiGatewayV2::Api",
    "aws_secretsmanager_secret": "AWS::SecretsManager::Secret",
    "aws_secretsmanager_secret_rotation": "AWS::SecretsManager::RotationSchedule",
    "aws_lambda_function": "AWS::Lambda::Function", "aws_ecs_service": "AWS::ECS::Service",
    "aws_appautoscaling_target": "AWS::ApplicationAutoScaling::ScalableTarget",
    "aws_autoscaling_group": "AWS::AutoScaling::AutoScalingGroup", "aws_backup_plan": "AWS::Backup::BackupPlan",
    "aws_backup_vault_lock_configuration": "BW::Backup::VaultLock",
    "aws_budgets_budget": "AWS::Budgets::Budget", "aws_ce_anomaly_monitor": "AWS::CE::AnomalyMonitor",
    "aws_s3_bucket_public_access_block": "BW::S3::BucketPublicAccessBlock",
    "aws_s3_account_public_access_block": "BW::S3::AccountPublicAccessBlock",
    "aws_s3_bucket_acl": "BW::S3::BucketAcl", "aws_s3_bucket_policy": "AWS::S3::BucketPolicy",
    "aws_s3_bucket_lifecycle_configuration": "BW::S3::Lifecycle", "aws_iam_policy": "AWS::IAM::ManagedPolicy",
    "aws_iam_role_policy": "AWS::IAM::Policy", "aws_iam_user_policy": "AWS::IAM::Policy",
    "aws_iam_group_policy": "AWS::IAM::Policy", "aws_iam_role": "AWS::IAM::Role",
    "aws_iam_policy_document": "BW::IAM::PolicyDocument", "aws_xray_group": "BW::XRay",
    "aws_flow_log": "AWS::EC2::FlowLog", "aws_guardduty_detector": "AWS::GuardDuty::Detector",
}

_TF_HEAD = re.compile(r'^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.M)


def _match_brace(text, start):
    depth, i, n, in_str = 1, start, len(text), False
    while i < n and depth:
        c = text[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "#" or (c == "/" and text[i:i + 2] == "//"):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "<" and text[i:i + 2] == "<<":
            m = re.match(r"<<-?\s*([A-Z_]+)\s*\n", text[i:])
            if m:
                end = re.search(r"^\s*%s\s*$" % m.group(1), text[i + m.end():], re.M)
                i = i + m.end() + (end.end() if end else 0)
                continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    return i


_TF_TOK = re.compile(r'"|#|//|/\*|<<-?[ \t]*(\w+)[ \t]*\n')


def _tf_uncomment(text):
    """HCL with comments blanked out (length and newlines kept, so offsets hold). Strings and heredocs are left alone."""
    out, i, n = [], 0, len(text)
    while True:
        m = _TF_TOK.search(text, i)
        if not m:
            break
        s, tok, blank = m.start(), m.group(0), False
        if tok == '"':
            j = s + 1
            while j < n and text[j] not in '"\n':
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
        elif m.group(1):
            end = re.compile(r"^[ \t]*%s[ \t]*$" % m.group(1), re.M).search(text, m.end())
            j = end.end() if end else n
        else:
            j = text.find("*/", s + 2) if tok == "/*" else text.find("\n", s)
            j, blank = n if j < 0 else j + (2 if tok == "/*" else 0), True
        out += [text[i:s], re.sub(r"[^\n]", " ", text[s:j]) if blank else text[s:j]]
        i = j
    return "".join(out) + text[i:]


def parse_tf_json(f, text):
    """Resources and module calls from Terraform JSON syntax (*.tf.json), rendered as HCL-like text for the detectors.
    shortcut: a nested block written as one JSON object (not a list) reads as an attribute; handle it if such files turn up."""
    doc = json.loads(text)
    res, mods = [], []
    for block in ("resource", "data"):
        for tftype, named in (doc.get(block) or {}).items():
            for name, vals in named.items():
                vals = vals[0] if isinstance(vals, list) and vals else vals
                res.append({"kind": "tf", "block": block, "tftype": tftype, "type": TF_TO_CFN.get(tftype, tftype), "name": name,
                            "file": f, "line": line_of(text, max(0, text.find('"%s"' % name))), "end": None, "props": None,
                            "text": _hcl(vals)})
    for name, vals in (doc.get("module") or {}).items():
        vals = vals[0] if isinstance(vals, list) and vals else vals
        mods.append({"kind": "tf", "tftype": "module", "type": "module", "name": name, "file": f,
                     "line": line_of(text, max(0, text.find('"%s"' % name))), "props": None, "text": _hcl(vals)})
    return res, mods


def parse_tf(f, text):
    out = []
    for m in _TF_HEAD.finditer(text):
        end = _match_brace(text, m.end())
        body = text[m.end():end - 1]
        out.append({"kind": "tf", "block": m.group(1), "tftype": m.group(2),
                    "type": TF_TO_CFN.get(m.group(2), m.group(2)), "name": m.group(3), "file": f,
                    "line": line_of(text, m.start(1)), "end": line_of(text, end), "props": None, "text": body})
    return out


def _hcl(values, ind="  "):
    """Render planned values as HCL-like text so the existing Terraform detectors read them unchanged."""
    out = []
    for k, v in sorted((values or {}).items()):
        if v is None:
            continue
        if isinstance(v, bool):
            out.append('%s%s = %s' % (ind, k, "true" if v else "false"))
        elif isinstance(v, (int, float)):
            out.append('%s%s = %s' % (ind, k, v))
        elif isinstance(v, str):
            if v.lstrip().startswith("{") and '"Statement"' in v:  # IAM policy JSON
                out.append('%s%s = <<POLICY\n%s\nPOLICY' % (ind, k, json.dumps(json.loads(v), indent=1)))
            else:
                out.append('%s%s = "%s"' % (ind, k, v.replace('"', '\\"')))
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            for x in v:
                out.append("%s%s {\n%s\n%s}" % (ind, k, _hcl(x, ind + "  "), ind))
        elif isinstance(v, list):
            out.append('%s%s = %s' % (ind, k, json.dumps(v)))
        elif isinstance(v, dict):
            out.append('%s%s = %s' % (ind, k, json.dumps(v)))
    return "\n".join(out)


def parse_tf_plan(f, text):
    """Resources from `terraform show -json plan.out` (planned_values, child modules included)."""
    doc = json.loads(text)
    mods = [(doc.get("planned_values") or doc.get("values") or {}).get("root_module") or {}]
    out = []
    while mods:
        m = mods.pop()
        mods += m.get("child_modules") or []
        for r in m.get("resources") or []:
            if r.get("mode") != "managed":
                continue
            idx = text.find('"address": "%s"' % r["address"])
            if idx < 0:
                idx = text.find('"address":"%s"' % r["address"])
            body = _hcl(r.get("values"))
            out.append({"kind": "tf", "block": "resource", "tftype": r["type"], "type": TF_TO_CFN.get(r["type"], r["type"]),
                        "name": r["address"].split(r["type"] + ".", 1)[-1] if not r["address"].startswith("module.") else r["address"],
                        "file": f, "line": line_of(text, idx) if idx >= 0 else 1, "end": None, "props": None,
                        "text": body + "\n  # address " + r["address"], "address": r["address"]})
    return out


def tf_attr(body, name):
    m = re.search(r'^\s*%s\s*=\s*(.+?)\s*$' % re.escape(name), body, re.M)
    if not m:
        return None
    v = m.group(1).strip().rstrip(",")
    return v.strip('"')


def tf_blocks(body, name):
    out = []
    for m in re.finditer(r'^\s*%s\s*\{' % re.escape(name), body, re.M):
        end = _match_brace(body, m.end())
        out.append(body[m.end():end - 1])
    return out


def tf_rule_blocks(body, name):
    """Nested blocks in the shapes HCL allows: name { }, dynamic "name" { content { } } and name = [{ }, ...]."""
    out = tf_blocks(body, name)
    for m in re.finditer(r'^\s*dynamic\s+"%s"\s*\{' % name, body, re.M):
        out += tf_blocks(body[m.end():_match_brace(body, m.end()) - 1], "content")
    for m in re.finditer(r'^\s*%s\w*\s*=\s*\[' % name, body, re.M):
        i = m.end()
        while True:
            i += len(body[i:]) - len(body[i:].lstrip(" \t\r\n,"))
            if body[i:i + 1] != "{":
                break
            end = _match_brace(body, i + 1)
            out.append(body[i + 1:end - 1])
            i = end
    return out


def _yaml_block(text, key, ind=r"[ \t]*"):
    """The indented block under `key:` in block-style YAML (regex only), or None."""
    m = re.search(r"^(%s)%s:[ \t]*(?:#[^\n]*)?\n" % (ind, re.escape(key)), text, re.M)
    if not m:
        return None
    stop = re.compile(r"^[ \t]{0,%d}[^\s#-]" % len(m.group(1)), re.M).search(text, m.end())
    return text[m.end():stop.start() if stop else len(text)]


def _yaml_loader():
    try:
        import yaml  # optional
    except Exception:
        return None

    class L(yaml.SafeLoader):
        pass

    def _tag(loader, suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return {"Fn::" + suffix: loader.construct_scalar(node)}
        if isinstance(node, yaml.SequenceNode):
            return {"Fn::" + suffix: loader.construct_sequence(node, deep=True)}
        return {"Fn::" + suffix: loader.construct_mapping(node, deep=True)}
    L.add_multi_constructor("!", _tag)
    return lambda t: yaml.load(t, Loader=L)  # nosec B506: L subclasses SafeLoader (CloudFormation tags only)


_YAML = _yaml_loader()


def parse_cfn(f, text, errors=None):
    doc = None
    try:
        doc = json.loads(text)
    except Exception:
        if _YAML:
            try:
                doc = _YAML(text)
            except Exception:
                doc = None
    out = []
    if isinstance(doc, dict) and isinstance(doc.get("Resources"), dict):
        for name, r in doc["Resources"].items():
            if not isinstance(r, dict):
                continue
            idx = text.find(name)
            out.append({"kind": "cfn", "type": str(r.get("Type", "")), "name": name, "file": f,
                        "line": line_of(text, idx) if idx >= 0 else 1, "props": r.get("Properties") or {},
                        "deletion_policy": r.get("DeletionPolicy"), "text": json.dumps(r, default=str)})
        return out
    # fallback: indentation-based extraction of YAML resources (no PyYAML)
    sec = _yaml_block(text, "Resources", "") or text
    ind = re.match(r"(?:[ \t]*(?:#[^\n]*)?\n)*([ \t]+)", sec)
    ind = ind.group(1) if ind else "  "
    for m in re.finditer(r"^%s([A-Za-z0-9]+):[ \t]*(?:#[^\n]*)?\n" % ind, sec, re.M):
        block = _yaml_block(sec, m.group(1), ind)
        tm = re.search(r"^\s+Type:\s*['\"]?(AWS::[\w:]+)", block, re.M)  # Type need not be the first key
        if not tm:
            continue
        dp = re.search(r"^\s+DeletionPolicy:\s*['\"]?(\w+)", block, re.M)
        out.append({"kind": "cfn", "type": tm.group(1), "name": m.group(1), "file": f,
                    "line": line_of(text, text.find(m.group(0))), "props": None, "deletion_policy": dp and dp.group(1),
                    "text": block})
    n = len(re.findall(r"""["']?\bType["']?\s*:\s*["']?AWS::""", sec))
    if errors is not None and n > len(out):
        errors.append((f, "read %d of %d resources (install PyYAML to read every CloudFormation YAML shape)" % (len(out), n)))
    return out


K8S_WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob")


def parse_k8s(f, text, unrendered=None):
    """Kubernetes objects from plain manifests or `helm template` output (multi-document YAML, regex only).
    Workload documents that are raw Helm templates need rendering first: they are appended to unrendered."""
    if "apiVersion:" not in text or "kind:" not in text:
        return []
    out, pos = [], 0
    for doc in re.split(r"(?m)^---[^\n]*\n", text):
        start = text.find(doc, pos) if doc else pos
        pos = start + len(doc)
        km = re.search(r"(?m)^kind:\s*['\"]?(\w+)", doc)
        if not re.search(r"(?m)^apiVersion:", doc):
            continue
        if "{{" in doc and (not km or km.group(1) in K8S_WORKLOADS):
            if unrendered is not None:
                unrendered.append((f, line_of(text, start)))
            continue
        if not km:
            continue
        # line by line: a nested quantifier here backtracked exponentially on metadata without a name (generateName)
        meta = _yaml_block(doc, "metadata", "") or ""
        nm = re.search(r"(?m)^%sname:\s*['\"]?([\w.-]+)" % re.match(r"[ \t]*", meta).group(0), meta)
        out.append({"kind": "k8s", "type": "K8s::" + km.group(1), "k8s_kind": km.group(1), "name": nm.group(1) if nm else km.group(1).lower(),
                    "file": f, "line": line_of(text, start), "end": line_of(text, pos), "text": doc, "offset": start})
    return out


def _k8s_line(r, rx):
    m = re.search(rx, r["text"], re.M)
    return (r["line"] + r["text"].count("\n", 0, m.start()), m.group(0).strip()) if m else (r["line"], None)


def _k8s_hit(r, status, rx, msg, sev, conf="high"):
    ln, ev = _k8s_line(r, rx) if rx else (r["line"], None)
    return Hit(status, r["file"], ln, ev or "%s %s" % (r["k8s_kind"], r["name"]), msg, conf, sev)


def _workloads(ctx):
    return [r for r in ctx.k8s if r["k8s_kind"] in K8S_WORKLOADS]


@_sighted
def det_k8s_security_context(ctx):
    ws = _workloads(ctx)
    if not ws:
        return [Hit("na", message="No Kubernetes workloads")]
    hits = []
    for r in ws:
        t = r["text"]
        for rx, msg, sev in ((r"privileged:\s*true", "Privileged container", "critical"),
                             (r"allowPrivilegeEscalation:\s*true", "Privilege escalation allowed", "high"),
                             (r"host(Network|PID|IPC):\s*true", "Pod shares a host namespace", "high"),
                             (r"runAsUser:\s*0\b", "Container runs as UID 0", "high")):
            if re.search(rx, t):
                hits.append(_k8s_hit(r, "fail", rx, "%s (%s %s)" % (msg, r["k8s_kind"], r["name"]), sev))
        if not re.search(r"runAsNonRoot:\s*true", t) and not re.search(r"runAsUser:\s*[1-9]", t):
            hits.append(_k8s_hit(r, "fail", None, "No runAsNonRoot or non-zero runAsUser: may run as root (%s %s)" % (r["k8s_kind"], r["name"]),
                                 "medium", "medium"))
    return hits or [Hit("pass", message="%d workloads run non-root and unprivileged" % len(ws))]


@_sighted
def det_k8s_image_unpinned(ctx):
    ws = _workloads(ctx)
    if not ws:
        return [Hit("na")]
    hits = []
    for r in ws:
        for m in re.finditer(r"(?m)^\s*-?\s*image:\s*['\"]?([^\s'\"]+)", r["text"]):
            img = m.group(1)
            if "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                hits.append(Hit("fail", r["file"], r["line"] + r["text"].count("\n", 0, m.start()), "image: " + img,
                                "Image not pinned (latest or no tag)", "high", "low"))
    return hits or [Hit("pass", message="Images pinned")]


@_sighted
def det_k8s_replicas(ctx):
    ws = [r for r in ctx.k8s if r["k8s_kind"] in ("Deployment", "StatefulSet")]
    if not ws:
        return [Hit("na")]
    hits = []
    pdbs = [r for r in ctx.k8s if r["k8s_kind"] == "PodDisruptionBudget"]
    hpas = [r for r in ctx.k8s if r["k8s_kind"] == "HorizontalPodAutoscaler"]
    for r in ws:
        m = re.search(r"(?m)^\s+replicas:\s*(\d+)", r["text"])
        scaled = any(re.search(r"name:\s*['\"]?%s\b" % re.escape(r["name"]), h["text"]) for h in hpas)
        if (not m or int(m.group(1)) < 2) and not scaled:
            hits.append(_k8s_hit(r, "fail", r"^\s+replicas:\s*\d+", "%s %s runs %s replica: no redundancy across nodes or zones"
                                 % (r["k8s_kind"], r["name"], m.group(1) if m else "1 (default)"), "medium"))
        if not re.search(r"readinessProbe:", r["text"]):
            hits.append(_k8s_hit(r, "needs_review", None, "No readinessProbe on %s %s: unhealthy pods keep receiving traffic"
                                 % (r["k8s_kind"], r["name"]), "medium", "medium"))
    if not pdbs:
        hits.append(Hit("needs_review", ws[0]["file"], ws[0]["line"], None,
                        "No PodDisruptionBudget: node drains and upgrades can take every replica down", "medium", "medium"))
    return hits or [Hit("pass", message="%d workloads are redundant" % len(ws))]


@_sighted
def det_k8s_limits(ctx):
    ws = _workloads(ctx)
    if not ws:
        return [Hit("na")]
    hits = [_k8s_hit(r, "fail", None, "No resource limits on %s %s: one pod can starve the node" % (r["k8s_kind"], r["name"]),
                     "medium", "medium") for r in ws if not re.search(r"limits:", r["text"])]
    return hits or [Hit("pass", message="Workloads set resource limits")]


@_sighted
def det_k8s_network_policy(ctx):
    ws = _workloads(ctx)
    if not ws:
        return [Hit("na")]
    if any(r["k8s_kind"] in ("NetworkPolicy", "CiliumNetworkPolicy", "AuthorizationPolicy") for r in ctx.k8s):
        return [Hit("pass", message="Network policies defined")]
    return [Hit("fail", ws[0]["file"], ws[0]["line"], None, "No NetworkPolicy: every pod can reach every other pod", "medium", "medium")]


def prop(r, *path):
    """Return a CFN property by path, or None. For Terraform returns None."""
    v = r.get("props")
    if v is None:
        return None
    for p in path:
        if isinstance(v, dict) and p in v:
            v = v[p]
        else:
            return None
    return v


def truthy(v):
    return v is True or (isinstance(v, str) and v.strip().strip('"').lower() == "true")


def falsy_or_missing(v):
    return v is None or v is False or (isinstance(v, str) and v.strip().strip('"').lower() == "false")


def cfn_text_attr(r, key):
    """Fallback for YAML parsed without PyYAML."""
    m = re.search(r"^\s*%s:\s*['\"]?([^'\"\n#]+)" % re.escape(key), r["text"], re.M)
    return m.group(1).strip() if m else None


def attr(r, tf_name, cfn_path):
    if r["kind"] == "tf":
        return tf_attr(r["text"], tf_name)
    if r["props"] is not None:
        return prop(r, *cfn_path)
    return cfn_text_attr(r, cfn_path[-1])


def refers_to(text, r):
    """True when text references resource r by address (Terraform) or logical ID (CloudFormation), not by substring."""
    if r["kind"] == "tf":
        if r.get("address"):  # from a plan: references are resolved to IDs/ARNs, so match on the address comment or name
            return r["address"] in text or ('"%s"' % r["name"]) in text
        return re.search(r"\b%s\.%s\b" % (re.escape(r.get("tftype") or ""), re.escape(r["name"])), text) is not None
    n = re.escape(r["name"])
    return re.search(r'"Ref"\s*:\s*"%s"|"Fn::GetAtt"\s*:\s*\[\s*"%s"|"Fn::GetAtt"\s*:\s*"%s\.|!Ref\s+%s\b|!GetAtt\s+%s\.|'
                     r'Ref:\s*%s\b|\$\{%s[.}]' % ((n,) * 7), text) is not None


def related(r, others):
    return any(refers_to(o["text"], r) for o in others if r["kind"] != "cfn" or o["file"] == r["file"])


_UNRESOLVED = re.compile(r"^\s*(var|local|module|data|each|count|terraform)\.|\$\{|^\s*[a-z_]+\(|^\s*!(Ref|If|FindInMap|Sub|Select|ImportValue)|Fn::")


def unresolved(v):
    """A Terraform/CFN expression we cannot evaluate statically (variables, locals, module outputs, functions)."""
    if isinstance(v, dict):
        return any(str(k).startswith("Fn::") or k == "Ref" for k in v)
    return isinstance(v, str) and bool(_UNRESOLVED.search(v))


def rh(r, status, msg, evidence=None, confidence="high", severity=None, value=None):
    if status == "fail" and value is not None and unresolved(value):
        return Hit("needs_review", r["file"], r["line"], evidence or "%s %s" % (r.get("tftype") or r["type"], r["name"]),
                   "%s? Value is set by %s, which cannot be resolved statically: run with --tf-plan" % (msg, str(value)[:60]),
                   "low", severity)
    return Hit(status, r["file"], r["line"], evidence or "%s %s" % (r.get("tftype") or r["type"], r["name"]),
               msg, confidence, severity)


# ------------------------------------------------------------------ detectors
def det_secrets(ctx):
    pats = [
        (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key ID", "critical", "high"),
        (r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}", "AWS secret access key", "critical", "high"),
        (r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----", "Private key", "critical", "high"),
        (r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "GitHub token", "critical", "high"),
        (r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "Slack token", "critical", "high"),
        (r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}", "Stripe live key", "critical", "high"),
        (r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/\"']+:[^@\s/\"'$]{4,}@", "Credentials in connection string", "high", "medium"),
        (r"(?i)\b[a-z0-9_]*(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']",
         "Credential assigned to a literal", "high", "medium"),
        # unquoted KEY=value, .env files only
        (r"(?im)^\s*(?:export\s+)?[a-z0-9_]*(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[a-z0-9_]*=([^\s\"'][^\s\"']{7,})\s*$",
         "Credential assigned to a literal", "high", "medium"),
    ]
    # placeholders are matched as whole words or obvious template syntax, so 'Latest2024!' is not a 'test' placeholder
    placeholder = re.compile(r"(?i)example|\b(changeme|change_me|dummy|placeholder|redacted|sample|fake|test|todo|none|null|"
                             r"secret_name|password_here|your_\w+)\b|your[_-]|xxx|\*\*\*|<|\$\{|\{\{|%\(")
    hits = []
    files = [f for f in ctx.text_files if os.path.basename(f) not in LOCKFILES]
    for rx, label, sev, conf in pats:
        literal = label == "Credential assigned to a literal"
        scope = [f for f in files if os.path.basename(f).startswith(".env") or f.endswith(".env")] if rx is pats[-1][0] else files
        for f, ln, line, m in grep(ctx, scope, rx, flags=0, skip_tests=False):
            val = m.group(0)
            secret = m.group(m.lastindex) if literal else val
            if placeholder.search(secret if literal else val):
                continue
            if literal and not _looks_secret(secret, m.group(0)):
                continue
            if literal and (REF_NAME.search(re.split(r"[\"']?\s*[:=]", m.group(0))[0]) or secret.startswith(("$2a$", "$2b$", "$2y$", "$argon2"))):
                continue  # secret_name, SECRET_ARN, hashed_password, a bcrypt hash: a pointer or a hash, not a credential
            in_test = is_test_path(f)
            masked = val[:6] + "…" + "*" * 4
            in_docs = f in ctx.docs or f.endswith((".md", ".rst", ".adoc")) or f.startswith(("docs/", "doc/"))
            if in_test or (in_docs and sev != "critical"):  # fixtures and docs examples: review, kept out of the score and gate
                where = "test data" if in_test else "documentation"
                hits.append(Hit("needs_review", f, ln, masked, label + " in %s: confirm it is not a real credential" % where, "medium", "low"))
            else:
                hits.append(Hit("fail", f, ln, masked, label, conf, sev))
    return hits or ([Hit("pass", message="%d files read; no credentials found" % len(files))] if files else [])


REF_NAME = re.compile(r"(?i)(hash|(_|\b|(?<=[a-z]))(name|arn|id|ids|path|file|url|uri|header|field|env|var|ref|type|prefix|"
                      r"region|policy|label|param|parameter|length|len|regex|pattern|key_?id|location|dir)$)")


def _code_only(line):
    """The line with string literals removed but their interpolations kept, so prose in a message is not a field."""
    keep = " ".join(re.findall(r"\$?\{([^{}]*)\}", line))
    return re.sub(r"([\"'`])(?:\\.|(?!\1).)*\1", " ", line) + " " + keep


def _entropy(s):
    import math
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _looks_secret(value, assignment):
    """A literal looks like a credential when it is not an identifier-like word and has enough variety."""
    v = value.strip()
    if re.fullmatch(r"[a-z]+\d{0,2}([_.-][a-z]+\d{0,2})*", v):  # snake/kebab/dotted identifiers, field names, env names
        return False
    if re.fullmatch(r"([A-Z][a-z]+){3,}\d{0,2}", v):  # PascalCase phrases such as IamUsedForTesting
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", v) or re.fullmatch(r"[a-z]+\d{0,2}([A-Z][a-z]+\d{0,2})+", v):  # CONSTANT_NAMES, camelCase
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 3 or _entropy(v) >= 3.5


@_sighted
def det_iam_wildcard(ctx):
    hits = []
    pol = [r for r in ctx.resources if r["type"] in ("AWS::IAM::ManagedPolicy", "AWS::IAM::Policy", "AWS::IAM::Role",
                                                       "BW::IAM::PolicyDocument", "AWS::S3::BucketPolicy")
           or (r["kind"] == "tf" and "policy" in r.get("tftype", ""))]
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    # "*" as the value or anywhere in the list: JSON, HCL, and YAML block lists
    star = r"""["']?(?:%s)["']?\s*[:=]\s*(?:["']\*["']|\[[^\]]*["']\*["']|(?:[ \t]*\n[ \t]*-[^\n]*)*?[ \t]*\n[ \t]*-[ \t]*["']\*["'])"""
    star_action, star_res = re.compile(star % "Action|actions"), re.compile(star % "Resource|resources")
    svc_star = re.compile(r"""["']([a-z0-9-]+):\*["']""")
    managed = re.compile(r"policy/(AdministratorAccess|PowerUserAccess|IAMFullAccess)\b")
    for r in pol:
        t = _strip_deny(r["text"])
        if star_action.search(t):
            hits.append(rh(r, "fail", "Policy allows Action \"*\"", severity="critical" if star_res.search(t) else "high"))
        elif svc_star.search(t) and star_res.search(t):
            svc = svc_star.search(t).group(1)
            hits.append(rh(r, "fail", "Service-wide wildcard %s:* on Resource \"*\"" % svc,
                           severity="critical" if svc in ("iam", "sts", "kms", "organizations") else "high"))
        elif re.search(r"iam:PassRole", t) and star_res.search(t):
            hits.append(rh(r, "fail", "iam:PassRole on Resource \"*\" (privilege escalation path)", severity="high"))
        elif managed.search(t):
            name = managed.search(t).group(1)
            hits.append(rh(r, "fail", "AWS managed policy %s attached" % name, severity="critical" if name == "AdministratorAccess" else "high"))
    if not hits and pol:
        hits.append(Hit("pass", message="%d policies checked; no wildcard grants found" % len(pol)))
    elif not pol:
        hits.append(Hit("na", message="No IAM policies in IaC"))
    return hits


_DENY = re.compile(r"""["']?[Ee]ffect["']?\s*[:=]\s*["']?Deny\b""")


def _strip_deny(t):
    """Remove Deny statements (JSON, jsonencode, statement {} blocks): wildcards in a Deny are guardrails, not grants."""
    for _ in range(200):
        m = _DENY.search(t)
        if not m:
            return t
        depth, i = 0, m.start()
        while i > 0:
            i -= 1
            if t[i] == "}":
                depth += 1
            elif t[i] == "{":
                if depth == 0:
                    break
                depth -= 1
        end = _match_brace(t, i + 1) if t[i] == "{" else m.end()
        t = t[:i] + t[end:]
    return t


@_sighted
def det_iam_user_keys(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    ks = ctx.res("AWS::IAM::AccessKey")
    if ks:
        return [rh(r, "fail", "IAM user access key defined in IaC") for r in ks]
    return [Hit("pass", message="No IAM user access keys in IaC")]


@_sighted
def det_encryption_at_rest(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    rules = [
        (("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"), "storage_encrypted", ("StorageEncrypted",), None),
        (("AWS::EC2::Volume",), "encrypted", ("Encrypted",), None),
        (("AWS::EFS::FileSystem",), "encrypted", ("Encrypted",), None),
        (("AWS::ElastiCache::ReplicationGroup",), "at_rest_encryption_enabled", ("AtRestEncryptionEnabled",), None),
    ]
    hits, seen = [], 0
    for types, tfa, cp, _ in rules:
        for r in ctx.res(*types):
            if r.get("tftype") == "aws_rds_cluster_instance":
                continue
            # Aurora cluster instances inherit; DB instances that belong to a cluster are skipped
            if r["kind"] == "tf" and tf_attr(r["text"], "cluster_identifier"):
                continue
            seen += 1
            v = attr(r, tfa, cp)
            if not truthy(v):
                hits.append(rh(r, "fail", "Encryption at rest not enabled (%s)" % (tfa if r["kind"] == "tf" else cp[-1]), value=v))
    for r in ctx.res("AWS::OpenSearchService::Domain"):
        seen += 1
        if r["kind"] == "tf":
            ok = any(truthy(tf_attr(b, "enabled")) for b in tf_blocks(r["text"], "encrypt_at_rest"))
        else:
            ok = truthy(prop(r, "EncryptionAtRestOptions", "Enabled")) or "EncryptionAtRestOptions" in r["text"] and r["props"] is None
        if not ok:
            hits.append(rh(r, "fail", "OpenSearch domain without encryption at rest"))
    for r in ctx.tf_module_res:
        if tf_attr(r["text"], "storage_encrypted") == "false":
            hits.append(rh(r, "fail", "Encryption at rest switched off in module arguments (storage_encrypted)"))
    for r in ctx.resources:  # stores this detector has no rule for must not hide behind the ones it has
        if re.search(r"(?i)(redshift|docdb|neptune|dax)(_|::)(db)?cluster$|aws_instance$|ec2::instance$|launch_?template$", r["type"]):
            hits.append(rh(r, "needs_review", "Encryption at rest not checked: no rule for %s" % r["type"], confidence="low"))
    if not hits:
        hits.append(Hit("pass" if seen else "na", message="%d data stores checked" % seen))
    return hits


@_sighted
def det_tls_in_transit(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits, seen = [], 0
    old = re.compile(r"ELBSecurityPolicy-(2015|2016-08|TLS-1-0|TLS-1-1|FS-2018|FS-1-1)|TLSv1(_2016)?\b(?!\.2)|TLSv1\.1", re.I)
    for r in ctx.res("AWS::ElasticLoadBalancingV2::Listener"):
        seen += 1
        proto = attr(r, "protocol", ("Protocol",))
        if str(proto).upper().strip('"') == "HTTP":
            redirect = re.search(r"redirect", r["text"], re.I) and re.search(r"HTTPS", r["text"])
            if not redirect:
                hits.append(rh(r, "fail", "HTTP listener without redirect to HTTPS"))
        pol = attr(r, "ssl_policy", ("SslPolicy",))
        if pol and old.search(str(pol)):
            hits.append(rh(r, "fail", "Outdated TLS policy %s" % pol))
    for r in ctx.res("AWS::CloudFront::Distribution"):
        seen += 1
        if re.search(r"""(viewer_protocol_policy\s*=\s*"allow-all")|(ViewerProtocolPolicy["']?\s*[:=]\s*["']?allow-all)""", r["text"]):
            hits.append(rh(r, "fail", "CloudFront allows plain HTTP (viewer_protocol_policy allow-all)"))
        if re.search(r"""minimum_protocol_version\s*=\s*"(TLSv1|TLSv1_2016|TLSv1\.1_2016|SSLv3)"|MinimumProtocolVersion["']?\s*[:=]\s*["']?(TLSv1|TLSv1_2016|TLSv1\.1_2016|SSLv3)["']?(\s|[,}]|$)""", r["text"]):
            hits.append(rh(r, "fail", "CloudFront minimum protocol below TLS 1.2"))
    for r in ctx.res("AWS::ElastiCache::ReplicationGroup"):
        seen += 1
        v = attr(r, "transit_encryption_enabled", ("TransitEncryptionEnabled",))
        if not truthy(v):
            hits.append(rh(r, "fail", "ElastiCache transit encryption not enabled", value=v))
    if not hits:
        hits.append(Hit("pass" if seen else "na", message="%d listeners/distributions/caches checked" % seen))
    return hits


def det_tls_verify_disabled(ctx):
    pats = (r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|_create_unverified_context|CERT_NONE|"
            r"ServerCertificateCustomValidationCallback\s*=.*=>\s*true|ServerCertificateValidationCallback.*=>\s*true|"
            r"TrustAllCerts|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|strictSSL\s*:\s*false")
    hits = [Hit("fail", f, ln, line, "TLS certificate verification disabled") for f, ln, line, _ in
            grep(ctx, ctx.code + [f for f in ctx.text_files if f.endswith((".env", ".yml", ".yaml"))], pats, flags=0)]
    return hits or [Hit("pass", message="No disabled certificate verification found")] if ctx.code else (hits or [Hit("na")])


def det_weak_crypto(ctx):
    if not ctx.code:
        return [Hit("na", message="No code")]
    hits = []
    # cipher names are case-sensitive and anchored: "DES/" matched any path containing nodes/ or guides/
    strong = (r"AES\.MODE_ECB|/ECB/|\"ECB\"|[\"']DES/|\bDES\b|DESede|TripleDES|\bRC4\b|ARC4|"
              r"createCipheriv?\(\s*['\"](?i:des|rc4|aes-\d+-ecb)")
    for f, ln, line, _ in grep(ctx, ctx.code, strong, flags=0):
        hits.append(Hit("fail", f, ln, line, "Broken cipher or ECB mode", "high", "high"))
    weak_hash = (r"hashlib\.(md5|sha1)\(|MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|createHash\(\s*['\"](md5|sha1)['\"]|"
                 r"\bmd5\(|crypto/md5|crypto/sha1|MD5\.Create\(|SHA1\.Create\(|Digest::MD5|Digest::SHA1")
    for f, ln, line, _ in grep(ctx, ctx.code, weak_hash):
        nonsec = re.search(r"usedforsecurity\s*=\s*False|etag|checksum|cache", line, re.I)
        if not nonsec:
            hits.append(Hit("needs_review", f, ln, line, "MD5/SHA-1 in use: confirm it is not security-relevant",
                            "medium", "medium"))
    return hits or [Hit("pass", message="No weak algorithms found")]


@_sighted
def det_kms_rotation(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    ks = ctx.res("AWS::KMS::Key")
    hits = []
    for r in ks:
        spec = attr(r, "customer_master_key_spec", ("KeySpec",))
        if spec and "SYMMETRIC_DEFAULT" not in str(spec):
            continue
        v = attr(r, "enable_key_rotation", ("EnableKeyRotation",))
        if not truthy(v):
            hits.append(rh(r, "fail", "Customer-managed key without automatic rotation", value=v))
    return hits or [Hit("pass" if ks else "na", message="%d keys checked" % len(ks))]


def det_sql_concat(ctx):
    if not ctx.code:
        return [Hit("na", message="No code")]
    p = (r"(execute|executemany|raw|query|exec)\s*\(\s*f[\"'].*(select|insert|update|delete)\b|"
         r"(execute|query|raw)\s*\(\s*[\"'][^\"']*(select|insert|update|delete)[^\"']*[\"']\s*(%|\+|\.format\()|"
         r"(query|execute|raw)\s*\(\s*`[^`]*(select|insert|update|delete)[^`]*\$\{|"
         r"executeQuery\s*\(\s*\"[^\"]*\"\s*\+|createQuery\s*\(\s*\"[^\"]*\"\s*\+|"
         r"new\s+SqlCommand\s*\(\s*\$\"|new\s+SqlCommand\s*\(\s*\"[^\"]*\"\s*\+|"
         # SQL built in a variable first, then executed
         r"=\s*[\"'][^\"'\n]*(select\b[^\"'\n]*\bfrom\b|insert\s+into|update\b[^\"'\n]*\bset\b|delete\s+from)[^\"'\n]*[\"']\s*(%|\+|\.format\()")
    return [Hit("fail", f, ln, line, "SQL built from strings: use bound parameters", "medium") for f, ln, line, _ in grep(ctx, ctx.code, p)] \
        or _clean(ctx, (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".cs"), "No string-built SQL found")


def det_shell_injection(ctx):
    if not ctx.code:
        return [Hit("na")]
    p = (r"os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\((?:[^()]|\([^()]*\))*shell\s*=\s*True|"
         r"(?:child_process\.|(?<![.\w]))exec(Sync)?\s*\(\s*[\"'][^\"'\n]*[\"']\s*\+|"
         r"child_process\.exec(Sync)?\s*\(\s*`[^`]*\$\{|\bexec(Sync)?\s*\(\s*`[^`]*\$\{|Runtime\.getRuntime\(\)\.exec\s*\(\s*[^\"]|(?<![.\w])eval\s*\(\s*(?![\"'`)])")
    return [Hit("fail", f, ln, line, "Shell or eval with dynamic input", "medium") for f, ln, line, _ in grep(ctx, ctx.code, p)
            if not re.search(r"\b(def|function|func|fn)\s+eval\s*\(|\beval\s*\(\s*self\b", line)] \
        or _clean(ctx, (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt"), "No shell or eval injection patterns found")


def det_unsafe_deserialisation(ctx):
    if not ctx.code:
        return [Hit("na")]
    p = (r"pickle\.loads?\(|cPickle\.loads?\(|marshal\.loads?\(|yaml\.load\(|yaml\.unsafe_load|"
         r"jsonpickle\.decode|BinaryFormatter|ObjectInputStream\s*\(|\bunserialize\s*\(|XMLDecoder|"
         r"TypeNameHandling\.(All|Auto|Objects)")
    js = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")
    return [Hit("fail", f, ln, line, "Unsafe deserialisation API", "medium") for f, ln, line, m in grep(ctx, ctx.code, p)
            if not (m.group(0).lower() == "yaml.load(" and re.search(r"Safe|BaseLoader", _call_args(ctx.text(f), m.end())))
            and not (f.endswith(js) and re.search(r"yaml\.load\(", line) and not re.search(r"unsafe|DEFAULT_FULL|JSON_SCHEMA", line))] \
        or [Hit("pass", message="No unsafe deserialisation found")]


def det_cors_wildcard(ctx):
    p = (r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|allow_origins\s*=\s*\[\s*[\"']\*|origin\s*:\s*[\"']\*[\"']|"
         r"CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowAnyOrigin\(\)|"
         r"AllowOrigins[\"']?\s*:\s*\[\s*[\"']\*|allow_origins\s*=\s*\[\s*\"\*\"\s*\]|\bcors\(\s*\)")
    files = ctx.code + ctx.tf + ctx.cfn
    if not files:
        return [Hit("na")]
    hits = [Hit("fail", f, ln, line, "CORS allows any origin", "medium") for f, ln, line, _ in grep(ctx, files, p)]
    host_cfg = [f for f in ctx.files if os.path.basename(f) in HOST_HEADER_FILES]
    headers = grep(ctx, host_cfg + ctx.code + ctx.tf + ctx.cfn, r"helmet|Talisman|Content-Security-Policy|SecurityHeaders|response_headers_policy|ResponseHeadersPolicy|Strict-Transport-Security")
    if not hits and not headers and ctx.code:
        hits.append(Hit("needs_review", message="No security-header middleware or response headers policy found", confidence="low"))
    return hits or [Hit("pass", headers[0][0] if headers else None, headers[0][1] if headers else None,
                        message="Restrictive CORS; security headers configured" if headers else "No wildcard CORS")]


def det_debug_enabled(ctx):
    p = (r"^\s*DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|ASPNETCORE_ENVIRONMENT=Development|"
         r"NODE_ENV=development|FLASK_DEBUG=1|app\.UseDeveloperExceptionPage\(\)|display_errors\s*=\s*On")
    files = ctx.code + ctx.dockerfiles + [f for f in ctx.text_files if "settings" in f.lower() or f.endswith(".env")]
    if not files:
        return [Hit("na")]
    return [Hit("fail", f, ln, line, "Debug or development mode enabled", "medium")
            for f, ln, line, _ in grep(ctx, files, p, flags=re.M)] or [Hit("pass", message="No debug flags found")]


CLEANUP_CALL = (r"\.(close|abort|disconnect|terminate|cancel|destroy|dispose|release|unlink|unregister|removeChild|remove|"
                r"revokeObjectURL|stop|shutdown|kill|unsubscribe|removeItem|clear)\(\s*\)\s*;?\s*\}?\s*(catch|$)")


def det_swallowed_exceptions(ctx):
    if not ctx.code:
        return [Hit("na")]
    p = (r"except(\s+[\w.,() ]+)?(\s+as\s+\w+)?\s*:\s*\n\s*pass\b|except\s*:\s*$|"
         r"catch\s*(\([^)]*\))?\s*\{\s*\}|catch\s*\([^)]*\)\s*\{\s*//[^\n]*\n\s*\}")
    hits = []
    for f, ln, line, _ in grep(ctx, ctx.code, p, flags=re.M):
        # a named, narrow exception ignored on purpose (except ImportError: pass) is a judgement call, not a failure
        narrow = re.match(r"\s*except\s+\(?\s*(?!Exception\b|BaseException\b)[\w.]+", line)
        prev = ctx.lines(f)[1][ln - 2] if ln > 1 else ""
        cleanup = re.search(CLEANUP_CALL, line + "\n" + prev)
        msg = ("Error from cleanup ignored: usually intended, confirm" if cleanup else
               "Specific exception ignored: confirm this is intended" if narrow else "Exception swallowed without handling")
        hits.append(Hit("needs_review" if (narrow or cleanup) else "fail", f, ln, line, msg,
                        "medium", "low" if (narrow or cleanup) else "medium"))
    return hits or [Hit("pass", message="No swallowed exceptions found")]


def _public_entry_points(ctx):
    out = []
    for r in ctx.res("AWS::ElasticLoadBalancingV2::LoadBalancer"):
        internal = attr(r, "internal", ("Scheme",))
        if r["kind"] == "tf" and truthy(internal):
            continue
        if r["kind"] == "cfn" and str(internal).lower() == "internal":
            continue
        typ = attr(r, "load_balancer_type", ("Type",))
        if typ and "network" in str(typ).lower():
            continue
        out.append(r)
    out += ctx.res("AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api", "AWS::CloudFront::Distribution")
    return out


@_sighted
def det_waf_missing(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    eps = _public_entry_points(ctx)
    if not eps:
        return [Hit("na", message="No public entry points in IaC")]
    assoc = ctx.res("AWS::WAFv2::WebACLAssociation")
    hits = []
    for r in eps:
        named = related(r, assoc)
        cf_acl = r["type"] == "AWS::CloudFront::Distribution" and re.search(r"web_acl_id|WebACLId", r["text"])
        if not (named or cf_acl):
            hits.append(rh(r, "fail", "Public entry point without a WAF web ACL", confidence="medium"))
    return hits or [Hit("pass", message="%d public entry points have WAF" % len(eps))]


@_sighted
def det_sg_open_ingress(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits, seen = [], 0
    def ports_ok(lo, hi):
        try:
            lo, hi = int(lo), int(hi)
        except (TypeError, ValueError):
            return False
        return lo == hi and lo in (80, 443)  # 80-443 is a range, not "80 or 443"
    def sev(lo, hi, proto):
        try:
            rng = range(int(lo), int(hi) + 1)
        except (TypeError, ValueError):
            return "critical"
        if str(proto).strip('"') in ("-1", "all") or any(p in rng for p in (22, 3389, 3306, 5432, 1433, 6379, 27017, 9200)):
            return "critical"
        return "high"
    world = r'"0\.0\.0\.0/0"|"::/0"'
    for r in ctx.res("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress") + ctx.tf_module_res:
        seen += r["type"] != "module"
        if r["kind"] == "tf":
            blocks = [r["text"]] if r["type"] == "AWS::EC2::SecurityGroupIngress" else tf_rule_blocks(r["text"], "ingress")
            if r["tftype"] == "aws_security_group_rule" and tf_attr(r["text"], "type") != "ingress":
                continue
            rest = r["text"]
            for b in blocks + tf_rule_blocks(r["text"], "egress"):
                rest = rest.replace(b, "")
            for b in blocks:
                if re.search(world, b):
                    lo, hi, pr = tf_attr(b, "from_port"), tf_attr(b, "to_port"), tf_attr(b, "ip_protocol") or tf_attr(b, "protocol")
                    if not ports_ok(lo, hi):
                        hits.append(rh(r, "fail", "Ingress from 0.0.0.0/0 on ports %s-%s" % (lo, hi), severity=sev(lo, hi, pr)))
            if r["type"] == "AWS::EC2::SecurityGroup" and re.search(world, rest):
                hits.append(rh(r, "needs_review", "0.0.0.0/0 in a rule this parser could not read: confirm ports", confidence="medium"))
        else:
            rules = prop(r, "SecurityGroupIngress") if r["type"] == "AWS::EC2::SecurityGroup" else [r["props"]]
            if r["props"] is None:  # YAML read without PyYAML: one list item per rule
                blk = _yaml_block(r["text"], "SecurityGroupIngress") if r["type"] == "AWS::EC2::SecurityGroup" else r["text"]
                for item in re.split(r"(?m)^\s*-\s", blk or ""):
                    if re.search(r"CidrIp(v6)?:\s*['\"]?(0\.0\.0\.0/0|::/0)", item):
                        lo, hi = (cfn_text_attr({"text": item}, k) for k in ("FromPort", "ToPort"))
                        if not ports_ok(lo, hi):
                            hits.append(rh(r, "fail", "Ingress from 0.0.0.0/0 on ports %s-%s" % (lo, hi),
                                           severity=sev(lo, hi, cfn_text_attr({"text": item}, "IpProtocol"))))
                if blk is None and re.search(r"CidrIp(v6)?[\"']?\s*:\s*['\"]?(0\.0\.0\.0/0|::/0)", r["text"]):
                    hits.append(rh(r, "needs_review", "Ingress from 0.0.0.0/0: confirm ports", confidence="medium"))
                continue
            for rule in rules or []:
                if isinstance(rule, dict) and rule.get("CidrIp") in ("0.0.0.0/0",) or isinstance(rule, dict) and rule.get("CidrIpv6") == "::/0":
                    lo, hi = rule.get("FromPort"), rule.get("ToPort")
                    if not ports_ok(lo, hi):
                        hits.append(rh(r, "fail", "Ingress from 0.0.0.0/0 on ports %s-%s" % (lo, hi),
                                       severity=sev(lo, hi, rule.get("IpProtocol"))))
    return hits or [Hit("pass" if seen else "na", message="%d security groups checked" % seen)]


@_sighted
def det_public_storage(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits = []
    buckets = ctx.res("AWS::S3::Bucket")
    pab = ctx.res("BW::S3::BucketPublicAccessBlock")
    acct = ctx.res("BW::S3::AccountPublicAccessBlock")
    for r in ctx.res("BW::S3::BucketAcl") + buckets:
        acl = attr(r, "acl", ("AccessControl",))
        if acl and re.search(r"public-read|PublicRead|AuthenticatedRead|authenticated-read", str(acl)):
            hits.append(rh(r, "fail", "Public bucket ACL (%s)" % acl, severity="critical"))
    for r in pab + acct:
        if re.search(r"(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false", r["text"]):
            hits.append(rh(r, "fail", "Public access block disabled", severity="critical"))
    for r in buckets:
        if r["kind"] == "cfn":
            cfg = prop(r, "PublicAccessBlockConfiguration")
            if isinstance(cfg, dict) and not all(truthy(cfg.get(k)) for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")):
                hits.append(rh(r, "fail", "Bucket public access block not fully enabled", severity="critical"))
            continue
        covered = acct or any(("aws_s3_bucket.%s." % r["name"]) in p["text"] for p in pab)
        if not covered:
            hits.append(rh(r, "needs_review", "No public access block for this bucket in IaC (AWS blocks by default for new buckets; confirm account-level setting)",
                           confidence="low", severity="medium"))
    for r in ctx.res("AWS::S3::BucketPolicy"):
        if re.search(r"""["']?Principal["']?\s*[:=]\s*["']\*["']|["']?\bAWS["']?\s*[:=]\s*["']\*["']|identifiers\s*=\s*\[\s*"\*"\s*\]""", r["text"]) and not re.search(r"Condition|condition\s*\{", r["text"]):
            hits.append(rh(r, "fail", "Bucket policy grants Principal \"*\" without conditions", severity="critical"))
    return hits or [Hit("pass" if buckets else "na", message="%d buckets checked" % len(buckets))]


@_sighted
def det_public_db(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    dbs = ctx.res("AWS::RDS::DBInstance")
    hits = []
    for r in dbs:
        v = attr(r, "publicly_accessible", ("PubliclyAccessible",))
        if truthy(v) or unresolved(v):
            hits.append(rh(r, "fail", "Database publicly accessible", severity="critical", value=v))
    for r in ctx.tf_module_res:
        if truthy(tf_attr(r["text"], "publicly_accessible")):
            hits.append(rh(r, "fail", "Database publicly accessible (module argument)", severity="critical"))
    for r in ctx.resources:
        if r not in dbs and truthy(attr(r, "publicly_accessible", ("PubliclyAccessible",))):
            hits.append(rh(r, "needs_review", "publicly_accessible on %s, which this check has no rule for" % r["type"], confidence="medium"))
    return hits or [Hit("pass" if dbs else "na", message="%d DB instances checked" % len(dbs))]


def det_dockerfile_root(ctx):
    if not ctx.dockerfiles:
        return [Hit("na", message="No Dockerfiles")]
    hits = []
    for f in ctx.dockerfiles:
        t = ctx.text(f)
        users, base, stages = [], "", {}  # only the final stage runs; it inherits USER from an earlier stage it builds on
        for stage in re.split(r"(?im)^\s*FROM\s+", t)[1:]:
            head = [w for w in stage.split("\n", 1)[0].split() if not w.startswith("--")]
            users, base = stages.get(head[0].lower(), ([], head[0])) if head else ([], "")
            users = re.findall(r"^\s*USER\s+(\S+)", stage, re.M | re.I) or users
            if len(head) > 2:
                stages[head[2].lower()] = (users, base)
        if not users and re.search(r"(public\.ecr\.aws/lambda/|amazon/aws-lambda-|distroless/.*:nonroot|cgr\.dev/)", base):
            continue  # final stage is a Lambda or nonroot base image: it does not run as root
        if not users:
            hits.append(Hit("fail", f, 1, None, "No USER instruction: container runs as root", "high", "medium"))
        elif users[-1].lower() in ("root", "0", "0:0"):
            hits.append(Hit("fail", f, line_of(t, t.rfind(users[-1])), "USER " + users[-1], "Final USER is root", "high", "medium"))
    return hits or [Hit("pass", message="Containers run as non-root")]


def det_image_unpinned(ctx):
    if not ctx.dockerfiles:
        return [Hit("na")]
    hits = []
    for f in ctx.dockerfiles:
        t = ctx.text(f)
        aliases = set()
        for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:[ \t]+AS[ \t]+(\S+))?", t, re.M | re.I):
            img = m.group(1)
            aliases.add((m.group(2) or "").lower())
            if img.lower() == "scratch" or "$" in img or (img.lower() in aliases and not m.group(2) == img):
                continue  # scratch, a build argument, or an earlier stage of this file
            if "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                hits.append(Hit("fail", f, line_of(t, m.start()), "FROM " + img, "Base image not pinned (latest or no tag)", "high", "low"))
    return hits or [Hit("pass", message="Base images pinned")]


def det_lockfile_missing(ctx):
    manifests = {"package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json"),
                 "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt"),
                 "Pipfile": ("Pipfile.lock",), "go.mod": ("go.sum",), "Gemfile": ("Gemfile.lock",),
                 "Cargo.toml": ("Cargo.lock",), "composer.json": ("composer.lock",)}
    hits, seen = [], 0
    fileset = set(ctx.files)
    for f in ctx.files:
        base, d = os.path.basename(f), os.path.dirname(f)
        if base in manifests:
            seen += 1
            if base == "package.json" and '"workspaces"' not in ctx.text(f) and d and any(
                    os.path.join(p, x).replace("\\", "/") in fileset for p in _parents(d) for x in manifests[base]):
                continue
            if not any(os.path.join(d, x).replace("\\", "/").lstrip("/") in fileset for x in manifests[base]):
                if base == "Cargo.toml" and "[lib]" in ctx.text(f) and "[[bin]]" not in ctx.text(f):
                    continue
                hits.append(Hit("fail", f, 1, None, "%s without a committed lockfile" % base, "high", "medium"))
        if base == "requirements.txt":
            seen += 1
            t = ctx.text(f)
            unpinned = [l for l in t.splitlines() if l.strip() and not l.strip().startswith(("#", "-", "git+"))
                        and "==" not in l and "@" not in l]
            if unpinned:
                hits.append(Hit("fail", f, 1, unpinned[0][:80], "%d unpinned requirements" % len(unpinned), "high", "medium"))
    return hits or [Hit("pass" if seen else "na", message="%d manifests checked" % seen)]


def _parents(d):
    parts = d.split("/")
    return ["/".join(parts[:i]) for i in range(len(parts) - 1, -1, -1)]


def _pipeline_text(ctx):
    files = ctx.ci_files + [f for f in ctx.files if os.path.basename(f) in (
        "dependabot.yml", "dependabot.yaml", "renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json",
        ".pre-commit-config.yaml", ".snyk", "Makefile", "package.json", "lefthook.yml", ".gitleaks.toml")]
    return files, "\n".join(ctx.text(f) for f in files)


HOST_HEADER_FILES = ("_headers", "netlify.toml", "vercel.json", "staticwebapp.config.json", "firebase.json")


def _presence(ctx, pattern, label_ok, label_missing, sev="medium", na_when=None, missing_status="fail"):
    files, _ = _pipeline_text(ctx)
    weak = None
    for f in files:
        t = re.sub(r"(?m)(^|\s)#.*$", "", ctx.scan_text(f))  # a commented-out step is not a control
        m = re.search(r"\b(?:%s)\b" % pattern, t, re.I)
        if m and os.path.basename(f) == "package.json":  # installed is not the same as run
            weak = weak or [Hit("partial", f, line_of(t, m.start()), m.group(0)[:80], label_ok + " as a dependency only: confirm it runs in CI")]
        elif m:
            return [Hit("pass", f, line_of(t, m.start()), m.group(0)[:80], label_ok)]
    if weak:
        return weak
    if na_when is not None and na_when:
        return [Hit("na", message="Not applicable")]
    return [Hit(missing_status, None, None, None, label_missing, "medium", sev)]


def det_dep_scanning(ctx):
    if any(os.path.basename(f) in ("dependabot.yml", "dependabot.yaml") for f in ctx.files):
        f = [f for f in ctx.files if os.path.basename(f) in ("dependabot.yml", "dependabot.yaml")][0]
        return [Hit("pass", f, 1, None, "Dependabot configured")]
    return _presence(ctx, r"renovate|trivy|grype|osv-scanner|snyk|npm audit|pip-audit|safety check|dependency-check|"
                          r"govulncheck|bundler-audit|cargo audit|dependency-review-action|inspector2|amazon[- ]inspector",
                     "Dependency scanning found", "No dependency or image vulnerability scanning found", "high")


def det_sbom(ctx):
    return _presence(ctx, r"syft|cyclonedx|spdx|sbom", "SBOM generation found", "No SBOM generation found", "low")


def det_unpinned_actions(ctx):
    if not ctx.workflows:
        return [Hit("na", message="No GitHub Actions workflows")]
    hits = []
    for f in ctx.workflows:
        t = ctx.text(f)
        code = re.sub(r"(?m)(^|\s)#.*$", "", t)  # comments are not configuration
        for m in re.finditer(r"^\s*-?\s*uses:\s*([\w.-]+/[\w./-]+)@([\w.-]+)", t, re.M):
            owner = m.group(1).split("/")[0]
            line = t.splitlines()[line_of(t, m.start()) - 1]
            if owner in ("actions", "github") or re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                continue
            hits.append(Hit("fail", f, line_of(t, m.start()), m.group(0).strip(),
                            "Third-party action pinned to a tag, not a commit SHA", "high", "medium"))
        if re.search(r"(^\s*pull_request_target\s*:|^\s*on:.*\bpull_request_target\b|^\s*-\s*pull_request_target\b)", code, re.M) \
                and re.search(r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/", code):
            hits.append(Hit("fail", f, 1, "pull_request_target", "pull_request_target checks out untrusted PR code", "high", "high"))
        if not re.search(r"^\s*permissions\s*:", code, re.M):
            hits.append(Hit("needs_review", f, 1, None, "No explicit permissions: block (token may be over-privileged)", "medium", "low"))
    return hits or [Hit("pass", message="Workflows pinned and scoped")]


@_sighted
def det_audit_trail(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    trails = ctx.res("AWS::CloudTrail::Trail")
    if not trails:
        return [Hit("needs_review", message="No CloudTrail in this repo: confirm an organisation trail covers these accounts", confidence="low")]
    hits = []
    for r in trails:
        v = attr(r, "enable_log_file_validation", ("EnableLogFileValidation",))
        if not truthy(v):
            hits.append(rh(r, "fail", "CloudTrail log file validation not enabled", severity="medium", value=v))
    return hits or [rh(trails[0], "pass", "CloudTrail with log file validation")]


def det_pii_in_logs(ctx):
    if not ctx.code:
        return [Hit("na")]
    p = (r"(log(ger)?|console|logging|Log|_log|slog|zap|logrus)\.(info|debug|warn|warning|error|log|trace|fatal|"
         r"Info|Debug|Warn|Error|Printf|Println)\s*\([^\n]*\b(password|passwd|secret|token|cvv|cvc|card_?number|"
         r"cardNumber|pan|sort_?code|account_?number|accountNumber|nino|national_?insurance|date_?of_?birth|dob)\b")
    field = re.compile(r"(?<!\w)(password|passwd|secret|token|cvv|cvc|card_?number|cardNumber|pan|sort_?code|account_?number|"
                       r"accountNumber|nino|national_?insurance|date_?of_?birth|dob)(?![\w]|\.(?!value|password|secret|token)\w)", re.I)
    return [Hit("fail", f, ln, line, "Sensitive field passed to a log call", "medium") for f, ln, line, _ in grep(ctx, ctx.code, p)
            if field.search(_code_only(line.split("(", 1)[1] if "(" in line else line))] \
        or [Hit("pass", message="No sensitive fields in log calls found")]


@_sighted
def det_alarms(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    a = ctx.res("AWS::CloudWatch::Alarm", "AWS::CloudWatch::CompositeAlarm")
    if a:
        return [rh(a[0], "pass", "%d alarms defined" % len(a))]
    return [Hit("needs_review", message="No alarms in IaC: confirm alerting is defined elsewhere", confidence="low")]


def det_telemetry(ctx):
    files = ctx.code + ctx.tf + ctx.cfn + [f for f in ctx.files if os.path.basename(f) in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml", "build.gradle")]
    if not files:
        return [Hit("na")]
    m = grep(ctx, files, r"opentelemetry|@opentelemetry|aws-xray-sdk|aws_xray|tracing_config|TracingConfig|aws-lambda-powertools|aws_lambda_powertools|datadog|newrelic|honeycomb", skip_tests=True, per_file_limit=1)
    if m:
        return [Hit("pass", m[0][0], m[0][1], m[0][2], "Tracing/telemetry instrumentation found")]
    return [Hit("needs_review", message="No tracing or telemetry instrumentation found", confidence="low")]


@_sighted
def det_log_retention(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    lg = ctx.res("AWS::Logs::LogGroup")
    hits = [rh(r, "fail", "Log group without explicit retention (kept forever)", severity="low") for r in lg
            if attr(r, "retention_in_days", ("RetentionInDays",)) in (None, "0")]
    return hits or [Hit("pass" if lg else "na", message="%d log groups checked" % len(lg))]


@_sighted
def det_single_az(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits, seen = [], 0
    for r in ctx.res("AWS::RDS::DBInstance"):
        if r["kind"] == "tf" and (tf_attr(r["text"], "cluster_identifier") or r.get("tftype") == "aws_rds_cluster_instance"):
            continue
        seen += 1
        v = attr(r, "multi_az", ("MultiAZ",))
        if not truthy(v):
            hits.append(rh(r, "fail", "Database not Multi-AZ", value=v))
    for r in ctx.res("AWS::ElastiCache::ReplicationGroup"):
        seen += 1
        v = attr(r, "automatic_failover_enabled", ("AutomaticFailoverEnabled",))
        if not truthy(v):
            hits.append(rh(r, "fail", "Cache without automatic failover", value=v))
    for r in ctx.res("AWS::ECS::Service"):
        seen += 1
        dc = attr(r, "desired_count", ("DesiredCount",))
        if dc is not None and str(dc).strip('"') in ("1", "0"):
            hits.append(rh(r, "fail", "Service desired_count %s: no redundancy across AZs" % dc, severity="medium", confidence="medium"))
    return hits or [Hit("pass" if seen else "na", message="%d stateful/critical resources checked" % seen)]


@_sighted
def det_backups(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits, seen = [], 0
    for r in ctx.res("AWS::RDS::DBInstance", "AWS::RDS::DBCluster"):
        if r["kind"] == "tf" and r.get("tftype") == "aws_rds_cluster_instance":
            continue
        seen += 1
        v = attr(r, "backup_retention_period", ("BackupRetentionPeriod",))
        if v is not None and str(v).strip('"') == "0":
            hits.append(rh(r, "fail", "Automated backups disabled (retention 0)"))
    for r in ctx.res("AWS::DynamoDB::Table"):
        seen += 1
        if r["kind"] == "tf":
            ok = any(truthy(tf_attr(b, "enabled")) for b in tf_blocks(r["text"], "point_in_time_recovery"))
        else:
            ok = truthy(prop(r, "PointInTimeRecoverySpecification", "PointInTimeRecoveryEnabled")) or (
                r["props"] is None and "PointInTimeRecoveryEnabled: true" in r["text"])
        if not ok:
            hits.append(rh(r, "fail", "DynamoDB point-in-time recovery not enabled", severity="medium"))
    plans = ctx.res("AWS::Backup::BackupPlan")
    if seen and not plans:
        hits.append(Hit("needs_review", message="No AWS Backup plan in IaC: confirm isolated (cross-account or vault-locked) copies exist", confidence="low"))
    elif plans and not ctx.res("BW::Backup::VaultLock") and not re.search(r"copy_action|CopyActions", " ".join(p["text"] for p in plans)):
        hits.append(rh(plans[0], "needs_review", "Backup plan without cross-account copy or vault lock", confidence="medium", severity="medium"))
    return hits or [Hit("pass" if seen else "na", message="%d data stores checked" % seen)]


@_sighted
def det_deletion_protection(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    hits, seen = [], 0
    for r in ctx.res("AWS::RDS::DBInstance", "AWS::RDS::DBCluster", "AWS::DynamoDB::Table"):
        if r["kind"] == "tf" and (r.get("tftype") == "aws_rds_cluster_instance" or tf_attr(r["text"], "cluster_identifier")):
            continue
        seen += 1
        if r["kind"] == "tf":
            name = "deletion_protection_enabled" if r["type"] == "AWS::DynamoDB::Table" else "deletion_protection"
            v = tf_attr(r["text"], name)
            if not truthy(v):
                hits.append(rh(r, "fail", "%s not enabled" % name, value=v))
        else:
            dp = attr(r, None, ("DeletionProtectionEnabled" if r["type"] == "AWS::DynamoDB::Table" else "DeletionProtection",))
            pol = r.get("deletion_policy")
            if not truthy(dp) and pol not in ("Retain", "Snapshot", "RetainExceptOnCreate"):
                hits.append(rh(r, "fail", "No deletion protection or Retain/Snapshot DeletionPolicy"))
    return hits or [Hit("pass" if seen else "na", message="%d data stores checked" % seen)]


def det_http_no_timeout(ctx):
    if not ctx.code:
        return [Hit("na")]
    hits = []
    for f, ln, line, m in grep(ctx, [f for f in ctx.code if f.endswith(".py")],
                               r"\b(requests|httpx)\.(get|post|put|patch|delete|head|request)\s*\("):
        if "timeout" not in _call_args(ctx.text(f), m.end()):
            hits.append(Hit("fail", f, ln, line, "HTTP call without a timeout", "high", "medium"))
    for f, ln, line, _ in grep(ctx, [f for f in ctx.code if f.endswith(".go")], r"http\.(Get|Post|Head)\(|&http\.Client\{\}"):
        hits.append(Hit("fail", f, ln, line, "Go default HTTP client has no timeout", "high", "medium"))
    return hits or _clean(ctx, (".py", ".go"), "No HTTP calls without timeouts found")


@_sighted
def det_autoscaling(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    svcs = ctx.res("AWS::ECS::Service")
    if not svcs:
        return [Hit("na", message="No ECS services")]
    targets = ctx.res("AWS::ApplicationAutoScaling::ScalableTarget")
    hits = [rh(r, "fail", "ECS service without an autoscaling target", severity="medium", confidence="medium")
            for r in svcs if not related(r, targets)]
    return hits or [Hit("pass", message="Services have autoscaling targets")]


def det_load_tests(ctx):
    m = [f for f in ctx.files if re.search(r"(^|/)(k6|locust|gatling|jmeter|artillery|loadtest|load-test|perf(?=/)|perf[-_]?tests?)(/|[._-])", f, re.I)
         or f.endswith((".jmx",))]
    if m:
        return [Hit("pass", m[0], None, None, "Load test assets found")]
    return _presence(ctx, r"\bk6\b|locust|gatling|jmeter|artillery", "Load testing in pipeline", "No load or performance tests found", "medium")


def det_ci_present(ctx):
    if ctx.ci_files:
        return [Hit("pass", ctx.ci_files[0], None, None, "CI/CD pipeline found")]
    return [Hit("fail", None, None, None, "No CI/CD pipeline configuration found", "high", "medium")]


def det_codeowners(ctx):
    for f in ("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS", ".gitlab/CODEOWNERS"):
        if f in ctx.files:
            return [Hit("pass", f, None, None, "Code owners defined")]
    return [Hit("needs_review", message="No CODEOWNERS: confirm required reviews via branch protection", confidence="low", severity="low")]


def det_iac_present(ctx):
    hits = []
    if ctx.tf_modules:
        f, ln, name = ctx.tf_modules[0]
        hits.append(Hit("needs_review", f, ln, 'module "%s"' % name,
                        "%d Terraform module call(s) not expanded: resources inside them were not checked. Run with --tf-plan"
                        % len(ctx.tf_modules), "high", "medium"))
    if ctx.skipped:
        f, why = ctx.skipped[0]
        hits.append(Hit("needs_review", f, None, why, "%d file(s) were not read (%s): review them separately"
                        % (len(ctx.skipped), ", ".join(sorted({w for _, w in ctx.skipped}))), "high", "low"))
    for kind, n in sorted(ctx.out_of_scope.items()):
        hits.append(Hit("needs_review", message="%d %s resource(s) or config file(s) are outside nfr-magic's detectors: review them separately" % (n, kind),
                        confidence="high", severity="medium"))
    if hits:
        return hits
    if ctx.has_iac():
        r = ctx.resources[0]
        return [Hit("pass", r["file"], r["line"], None, "%d IaC resources found" % len(ctx.resources))]
    if any(f.endswith(("cdk.json", "serverless.yml", "Pulumi.yaml", "template.yaml", "sam.yaml")) for f in ctx.files):
        return [Hit("pass", message="IaC project found (synthesise templates for deeper checks)")]
    return [Hit("needs_review", message="No infrastructure as code found in this repo", confidence="low")]


def det_security_policy(ctx):
    for f in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", ".well-known/security.txt", "security.txt"):
        if f in ctx.files:
            return [Hit("pass", f, None, None, "Vulnerability disclosure policy found")]
    return [Hit("fail", None, None, None, "No SECURITY.md or security.txt", "high", "low")]


def det_tests_present(ctx):
    t = [f for f in ctx.code if is_test_path(f) and not re.search(r"(^|/)(fixtures|testdata|mocks)/", f)]  # test data is not a test
    if not ctx.code:
        return [Hit("na")]
    if t:
        return [Hit("pass", t[0], None, None, "%d test files found" % len(t))]
    return [Hit("fail", None, None, None, "No automated tests found", "high", "medium")]


def det_sast(ctx):
    return _presence(ctx, r"codeql|semgrep|sonar(qube|cloud|source|-scanner)?|bandit|checkov|tfsec|trivy\s+(config|fs)|gitleaks|trufflehog|"
                          r"snyk\s+code|brakeman|gosec|spotbugs|eslint-plugin-security|detect-secrets|kics|cfn-nag|cfn-lint",
                     "Static analysis or secret scanning found", "No SAST or secret scanning in CI", "high")


def det_adr_present(ctx):
    m = [f for f in ctx.docs if re.search(r"(^|/)(adr|adrs|decisions|architecture)(/|[-_.])|(?<![a-z])(design(?![-_ ]?(system|tokens?))|hld|lld|solution)", f, re.I)]
    if m:
        return [Hit("pass", m[0], None, None, "%d design/decision documents found" % len(m))]
    return [Hit("fail" if ctx.code else "na", None, None, None, "No ADRs or design documents found", "medium", "low")]


# as of December 2026 (Python 3.10 ended October 2026, Node.js 20 April 2026): hard-coded, review at each release
EOL = [
    (r"python(2\.7|3\.([0-9]|10))\b(?!\d)", "Python <= 3.10 (EOL)"),
    (r"nodejs(4\.3|6\.10|8\.10|10|12|14|16|18|20)\.x", "Node.js <= 20 Lambda runtime (EOL)"),
    (r"ruby2\.\d|dotnetcore\d|dotnet6\b|go1\.x|java8\b(?!\.al2)", "Deprecated Lambda runtime"),
]


def det_eol_runtime(ctx):
    files = ctx.tf + ctx.cfn + [f for f in ctx.files if os.path.basename(f) in ("serverless.yml", "template.yaml", ".python-version", ".nvmrc", "runtime.txt")]
    hits = []
    for rx, label in EOL:
        for f, ln, line, _ in grep(ctx, files, rx):
            hits.append(Hit("fail", f, ln, line, label))
    for f in files:  # bare version files: "14", "v14.21.3", "3.7.9"
        v = re.match(r"v?(\d+)(?:\.(\d+))?", ctx.text(f).strip()) if os.path.basename(f) in (".nvmrc", ".python-version") else None
        if v and ((int(v.group(1)), int(v.group(2) or 0)) <= (3, 10) if f.endswith(".python-version") else int(v.group(1)) <= 21):
            hits.append(Hit("fail", f, 1, v.group(0), "End-of-life runtime version"))
    for f in ctx.dockerfiles:
        t = ctx.text(f)
        for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", t, re.M | re.I):
            img = m.group(1).lower()
            if re.match(r"(.*/)?python:(2|3\.([0-9]|10))(\b|-|$)(?!\d)", img) or re.match(r"(.*/)?node:(1[0-9]|2[01]|[0-9])(\b|-|$|\.)", img) \
                    or re.match(r"(.*/)?(openjdk|java):(7|8)(\b|-|$)", img) or re.match(r"(.*/)?(ubuntu:(18\.04|16\.04)|debian:(stretch|buster)|centos:)", img):
                hits.append(Hit("fail", f, line_of(t, m.start()), "FROM " + m.group(1), "End-of-life base image"))
    if not files and not ctx.dockerfiles:
        return [Hit("na")]
    return hits or [Hit("pass", message="No end-of-life runtimes found")]


@_sighted
def det_tags(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    prov = [f for f in ctx.tf if re.search(r"default_tags\s*\{", ctx.text(f))]
    if prov:
        return [Hit("pass", prov[0], None, None, "Provider default_tags set")]
    taggable = [r for r in ctx.resources if r.get("block", "resource") == "resource" and r["type"].startswith("AWS::")]
    untagged = [r for r in taggable if not re.search(r"\btags\s*=|\bTags\b", r["text"])]
    if taggable and len(untagged) > len(taggable) / 2:
        return [Hit("fail", untagged[0]["file"], untagged[0]["line"], None,
                    "%d of %d resources have no tags and no provider default_tags" % (len(untagged), len(taggable)), "medium", "low")]
    return [Hit("pass", message="Resources tagged")]


@_sighted
def det_budgets(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    b = ctx.res("AWS::Budgets::Budget", "AWS::CE::AnomalyMonitor")
    if b:
        return [rh(b[0], "pass", "Budget or anomaly monitor defined")]
    return [Hit("needs_review", message="No budgets or cost anomaly monitors in IaC", confidence="low", severity="low")]


@_sighted
def det_secret_rotation(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    s = ctx.res("AWS::SecretsManager::Secret")
    if not s:
        return [Hit("needs_review", message="No Secrets Manager secrets in IaC: confirm where secrets are stored", confidence="low")]
    rot = ctx.res("AWS::SecretsManager::RotationSchedule")
    hits = [rh(r, "needs_review", "Secret without a rotation schedule in IaC", confidence="medium", severity="low")
            for r in s if not related(r, rot)]
    return hits or [Hit("pass", message="Secrets have rotation schedules")]


@_sighted
def det_lifecycle(ctx):
    if not ctx.has_iac():
        return [Hit("na", message="No IaC found")]
    b = ctx.res("AWS::S3::Bucket")
    if not b:
        return [Hit("na")]
    lc = ctx.res("BW::S3::Lifecycle")
    missing = [r for r in b if not (related(r, lc) or re.search(r"lifecycle_rule|LifecycleConfiguration", r["text"]))]
    if missing:
        return [rh(missing[0], "needs_review", "%d buckets without lifecycle/retention rules" % len(missing), confidence="medium", severity="low")]
    return [Hit("pass", message="Buckets have lifecycle rules")]


UK_ADEQUATE = re.compile(r"\b(eu-west-2|eu-west-1|eu-west-3|eu-central-1|eu-central-2|eu-north-1|eu-south-1|eu-south-2)\b")


def det_region_residency(ctx):
    files = ctx.tf + ctx.cfn + [f for f in ctx.files if os.path.basename(f) in ("cdk.json", "samconfig.toml", "serverless.yml")] \
        + [f for f in ctx.code if re.search(r"(^|/)bin/|app\.(ts|py)$|cdk", f)]
    if not files:
        return [Hit("na", message="No deployment configuration")]
    regs = grep(ctx, files, r"\b(us|eu|ap|sa|ca|me|af|il|mx)-(east|west|north|south|central|northeast|southeast|southwest|northwest)-\d\b", per_file_limit=5)
    if not regs:
        return [Hit("needs_review", message="Deployment region not set in code: confirm data residency", confidence="low")]
    non = [(f, ln, line) for f, ln, line, m in regs if not UK_ADEQUATE.search(m.group(0))]
    if non:
        return [Hit("needs_review", f, ln, line, "Region outside UK/EEA: confirm no personal data is stored or processed there, or that transfers are safeguarded", "medium", "high")
                for f, ln, line in non[:5]]
    return [Hit("pass", regs[0][0], regs[0][1], regs[0][2], "UK/EEA regions only")]


def det_region_dependency(ctx):
    files = ctx.tf + ctx.cfn + ctx.code
    hits = grep(ctx, files, r"\bus-east-1\b", per_file_limit=3)
    if hits:
        f, ln, line, _ = hits[0]
        return [Hit("needs_review", f, ln, line, "Dependency on us-east-1 (global control planes / ACM for CloudFront): document region-failure behaviour", "medium")]
    return [Hit("na")]


def det_pan_pattern(ctx):
    rx = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
    hits = []
    for f in ctx.text_files:
        if os.path.basename(f) in LOCKFILES or f.endswith((".svg", ".min.js")):
            continue
        t = ctx.scan_text(f)
        for m in rx.finditer(t):
            digits = re.sub(r"\D", "", m.group(0))
            if not (13 <= len(digits) <= 19) or not digits[0] in "3456" or not _luhn(digits):
                continue
            offs, lines = ctx.lines(f)
            pln = bisect.bisect_left(offs, m.start()) + 1
            # a card word as a whole identifier part on this line or its neighbours: "company" and "expand" are not "pan"
            words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+", " ".join(lines[max(0, pln - 2):pln + 1]))}
            if not words & {"card", "cards", "creditcard", "cardnumber", "pan", "visa", "mastercard", "amex", "payment", "payments", "ccnum"}:
                continue
            in_test = is_test_path(f)
            hits.append(Hit("needs_review" if in_test else "fail", f, pln, digits[:6] + "******" + digits[-4:],
                            "Card number pattern (Luhn-valid)" + (" in test data: confirm it is a scheme test PAN" if in_test else ""),
                            "medium", "low" if in_test else "critical"))
            if len(hits) > 20:
                break
    cvv = grep(ctx, ctx.code, r"\b(cvv|cvc|cvv2|card_?security_?code)\b\s*[:=]")
    hits += [Hit("needs_review", f, ln, line, "CVV/CVC field handled: confirm it is never stored", "medium", "high") for f, ln, line, _ in cvv[:5]]
    return hits or [Hit("na", message="No card data patterns found")]


def _luhn(s):
    total, alt = 0, False
    for ch in reversed(s):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def det_a11y_tests(ctx):
    if not any(f.endswith((".tsx", ".jsx", ".vue", ".svelte", ".html")) for f in ctx.files):
        return [Hit("na", message="No front-end code")]
    found = _presence(ctx, r"axe-core|@axe-core|pa11y|lighthouse|jest-axe|cypress-axe|playwright.*axe",
                      "Automated accessibility checks found", "No automated accessibility checks found", "medium")
    if found[0]["status"] == "pass":
        return found
    tests = [f for f in ctx.code if is_test_path(f)]
    m = grep(ctx, tests, r"getByRole\(|toHaveAccessibleName|toHaveAccessibleDescription|aria-\w+|contrast", skip_tests=False, per_file_limit=1)
    if m:
        return [Hit("partial", m[0][0], m[0][1], m[0][2][:80],
                    "Tests assert accessibility (roles, ARIA or contrast) but no automated scanner such as axe runs", "high", "low")]
    return found


AI_PAT = (r"\b(openai|anthropic|bedrock-runtime|bedrock_runtime|BedrockRuntime|InvokeModel|converse\(|langchain|langgraph|llama_?index|"
          r"transformers|strands|agentcore|bedrock-agentcore|vertexai|google\.generativeai|mistralai|cohere|ollama|litellm|"
          r"@ai-sdk|ai/react|semantic[_-]kernel|autogen|crewai)\b")


def det_ai_usage(ctx):
    files = ctx.code + [f for f in ctx.files if os.path.basename(f) in (
        "package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "Gemfile")] + ctx.tf + ctx.cfn
    m = grep(ctx, files, AI_PAT, flags=re.I, per_file_limit=1)
    if not m:
        return [Hit("na", message="No AI/LLM usage detected", gate=True)]
    f, ln, line, _ = m[0]
    return [Hit("needs_review", f, ln, line, "AI/LLM usage found: review this control", "medium")]


DETECTORS = {k[4:]: v for k, v in globals().items() if k.startswith("det_")}


def doc_keywords(ctx, keywords, max_hits=3):
    """Return evidence lines in docs for any keyword."""
    if not keywords:
        return []
    rx = re.compile("|".join(r"\b" + re.escape(k) for k in keywords), re.I)
    out = []
    for f in ctx.docs:
        t = ctx.text(f)
        for m in rx.finditer(t):
            ln = line_of(t, m.start())
            out.append((f, ln, t.splitlines()[ln - 1].strip()[:200]))
            break
        if len(out) >= max_hits:
            break
    return out
