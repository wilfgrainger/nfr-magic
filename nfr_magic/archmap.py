"""Architecture model for the interactive map.

The model is a small typed JSON document (nodes, edges, lanes). It is derived from IaC and the repo layout
by `derive()`, and can be extended or replaced by an authored `architecture.json` (written by an agent from
a design document, or by a person). Findings are attached to nodes by file and line, or by an explicit
`node` on an agent review.
"""
import json, os, re

D_WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob")

LANES = [
    ("edge", "Edge and network"),
    ("compute", "Compute and services"),
    ("integration", "Integration"),
    ("data", "Data"),
    ("security", "Identity and security"),
    ("ops", "Operations and governance"),
    ("external", "Third parties"),
]
LANE_IDS = [l[0] for l in LANES]

TIER_BY_TYPE = {
    "AWS::CloudFront::Distribution": "edge", "AWS::ElasticLoadBalancingV2::LoadBalancer": "edge",
    "AWS::ApiGateway::RestApi": "edge", "AWS::ApiGatewayV2::Api": "edge", "AWS::WAFv2::WebACL": "edge",
    "AWS::Lambda::Function": "compute", "AWS::ECS::Service": "compute", "AWS::AutoScaling::AutoScalingGroup": "compute",
    "AWS::RDS::DBInstance": "data", "AWS::RDS::DBCluster": "data", "AWS::DynamoDB::Table": "data",
    "AWS::S3::Bucket": "data", "AWS::ElastiCache::ReplicationGroup": "data", "AWS::EFS::FileSystem": "data",
    "AWS::OpenSearchService::Domain": "data", "AWS::EC2::Volume": "data",
    "AWS::IAM::ManagedPolicy": "security", "AWS::IAM::Policy": "security", "AWS::IAM::Role": "security",
    "AWS::IAM::User": "security", "AWS::IAM::AccessKey": "security", "AWS::KMS::Key": "security",
    "AWS::SecretsManager::Secret": "security", "AWS::EC2::SecurityGroup": "edge",
    "AWS::GuardDuty::Detector": "security",
    "AWS::Logs::LogGroup": "ops", "AWS::CloudWatch::Alarm": "ops", "AWS::CloudTrail::Trail": "ops",
    "AWS::Backup::BackupPlan": "ops", "AWS::Budgets::Budget": "ops", "AWS::CE::AnomalyMonitor": "ops",
    "AWS::EC2::FlowLog": "ops",
}
KEYWORD_TIERS = [
    (r"cloudfront|apigateway|api_gateway|_lb\b|_lb_|alb|elb|route53|vpc|subnet|nat_gateway|internet_gateway|transit|waf|globalaccelerator", "edge"),
    (r"lambda|ecs|eks|ec2|instance|function|container|batch|apprunner|app_runner|sfn|state_machine|stepfunction|fargate|beanstalk|lightsail", "compute"),
    (r"sqs|sns|eventbridge|event_bus|cloudwatch_event|kinesis|mq_|msk|pipes|appsync|scheduler", "integration"),
    (r"s3|rds|db_|dynamodb|elasticache|efs|opensearch|elasticsearch|redshift|glue|athena|timestream|neptune|documentdb|docdb|memorydb|fsx|backup_vault|dsql", "data"),
    (r"iam|kms|secret|security_group|acm|cognito|guardduty|shield|macie|inspector|securityhub|ssm_parameter", "security"),
    (r"cloudwatch|log|trail|backup|budget|config|ssm|xray|anomaly|health", "ops"),
]
# Resources whose findings belong to the resource they configure.
AUX_TYPES = {"BW::S3::BucketAcl", "BW::S3::BucketPublicAccessBlock", "AWS::S3::BucketPolicy", "BW::S3::Lifecycle",
             "AWS::ElasticLoadBalancingV2::Listener", "AWS::EC2::SecurityGroupIngress", "AWS::WAFv2::WebACLAssociation",
             "AWS::SecretsManager::RotationSchedule", "AWS::ApplicationAutoScaling::ScalableTarget",
             "BW::IAM::PolicyDocument", "BW::Backup::VaultLock"}
AUX_TF = re.compile(r"_(acl|policy_attachment|public_access_block|versioning|server_side_encryption_configuration|"
                    r"lifecycle_configuration|logging|ownership_controls|notification|permission|target_group_attachment|"
                    r"rule|association|rotation|appautoscaling_policy|listener_rule|cors_configuration|website_configuration|"
                    r"replication_configuration|object_lock_configuration|key_policy|alias)$")
NOISE_TF = {"aws_caller_identity", "aws_region", "aws_partition", "aws_availability_zones", "random_id", "random_string",
            "null_resource", "terraform_data", "time_sleep", "local_file", "archive_file"}

TYPE_KIND = [  # node kind drives the glyph; most specific first, matched on word-ish tokens
    (r"security_?group|firewall|nacl|vpc|subnet|nat|network", "network"),
    (r"iam|role|policy|user|access_?key|identity|idp|cognito|sso|auth", "identity"),
    (r"kms|key|secret|vault|hsm|certificate|acm", "key"),
    (r"log|trail|alarm|monitor|metric|trac(e|ing)|observ|xray", "monitor"),
    (r"backup|budget|cost|anomaly|pipeline|ci|cd|repo|design|doc|governance|process|runbook", "process"),
    (r"model|llm|bedrock|agent|genai|ml", "ai"),
    (r"sqs|sns|queue|topic|event|kinesis|stream|bus|kafka|msk", "queue"),
    (r"rds|db|database|dynamo(db)?|aurora|postgres|mysql|sql|redis|elasticache|cache|opensearch|table|ledger|dsql", "database"),
    (r"s3|bucket|storage|efs|file_?system|blob|object|volume|ebs", "storage"),
    (r"lambda|function", "function"),
    (r"cloudfront|cdn|waf|gateway|api|lb|alb|elb|load_?balancer|ingress|route53|dns|target_?group|listener", "gateway"),
    (r"user|customer|client|browser|mobile|partner|third_?party|external|saas|provider|actor", "actor"),
    (r"ecs|eks|container|service|fargate|ec2|instance|compute|app|server|worker|code", "service"),
]


def kind_for(*texts):
    """Pick a glyph kind from the resource type first, then from names."""
    for text in texts:
        toks = re.split(r"[^a-z0-9]+", (text or "").lower().replace("::", "_"))
        joined = "_".join(t for t in toks if t)
        for rx, k in TYPE_KIND:
            if re.search(r"(^|_)(%s)s?(_|$)" % rx, joined):
                return k
    return "service"


def tier_for(r):
    if r["type"] in TIER_BY_TYPE:
        return TIER_BY_TYPE[r["type"]]
    t = (r.get("tftype") or r["type"]).lower().replace("::", "_")
    for rx, tier in KEYWORD_TIERS:
        if re.search(rx, t):
            return tier
    return "compute"


def short_type(r):
    if r.get("tftype"):
        return r["tftype"].replace("aws_", "").replace("_", " ")
    return r["type"].replace("AWS::", "").replace("::", " ")


def node_id(r):
    return "%s.%s" % (r.get("tftype") or r["type"], r["name"])


def _refs_tf(r, by_ref):
    out = set()
    for m in re.finditer(r"\b(data\.)?(aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)\b", r["text"]):
        key = "%s.%s" % (m.group(2), m.group(3))
        if key in by_ref and by_ref[key] != node_id(r):
            out.add(by_ref[key])
    return out


def _refs_cfn(r, names):
    """References to other resources in the same template only (logical IDs are file-scoped)."""
    out = set()
    t = r["text"]
    words = set(re.findall(r"[A-Za-z0-9]+", t))
    for n in words & set(names.get(r["file"], ())):
        nid = names[r["file"]][n]
        if n == r["name"]:
            continue
        if re.search(r'"%s(\.[A-Za-z0-9]+)?"|!Ref\s+%s\b|!GetAtt\s+%s\.|Ref:\s*%s\b' % ((re.escape(n),) * 4), t):
            out.add(nid)
    return out


PREFERRED_PARENTS = ["aws_lb.", "aws_alb.", "AWS::ElasticLoadBalancingV2::LoadBalancer", "aws_s3_bucket.", "AWS::S3::Bucket",
                     "aws_iam_role.", "AWS::IAM::Role", "aws_iam_user.", "aws_security_group.", "aws_db_instance.",
                     "aws_secretsmanager_secret.", "aws_ecs_service.", "aws_lambda_function."]


def _pref(nid):
    for i, p in enumerate(PREFERRED_PARENTS):
        if nid.startswith(p):
            return i
    return len(PREFERRED_PARENTS)


def derive(ctx):
    """Build nodes and edges from IaC resources and the repo layout."""
    res = [r for r in ctx.resources if not (r.get("tftype") in NOISE_TF)]
    by_ref = {}
    for r in res:
        by_ref["%s.%s" % (r.get("tftype") or r["type"], r["name"])] = node_id(r)
    cfn_names = {}
    for r in res:
        if r["kind"] == "cfn":
            cfn_names.setdefault(r["file"], {})[r["name"]] = node_id(r)
    refs = {}
    for r in res:
        refs[node_id(r)] = _refs_tf(r, by_ref) if r["kind"] == "tf" else _refs_cfn(r, cfn_names)
    is_aux = {node_id(r): (r["type"] in AUX_TYPES or bool(r.get("tftype") and AUX_TF.search(r["tftype"]))) for r in res}
    # policy documents fold into whoever references them
    referenced_by = {}
    for a, bs in refs.items():
        for b in bs:
            referenced_by.setdefault(b, set()).add(a)
    parent = {}
    for r in res:
        nid = node_id(r)
        if not is_aux[nid]:
            continue
        cands = [x for x in refs[nid] if not is_aux.get(x)]
        if r["type"] == "BW::IAM::PolicyDocument":
            cands = [x for x in referenced_by.get(nid, ()) if not is_aux.get(x)]
        if len(cands) == 1:
            parent[nid] = cands[0]
        elif len(cands) > 1:  # e.g. listener -> LB + target group, role attachment -> role + policy
            parent[nid] = sorted(cands, key=lambda x: (_pref(x), x))[0]
    nodes, ranges = {}, []
    for r in res:
        nid = node_id(r)
        target = parent.get(nid, nid)
        if nid not in parent:
            nodes[nid] = {"id": nid, "label": r["name"], "type": short_type(r), "tier": tier_for(r),
                          "kind": kind_for(r.get("tftype") or r["type"], r["name"]),
                          "file": r["file"], "line": r["line"], "source": "iac", "parts": []}
        ranges.append((r["file"], r["line"], r.get("end") or r["line"], target))
    for nid, p in parent.items():
        if p in nodes:
            nodes[p]["parts"].append(nid)
    edges = set()
    for a, bs in refs.items():
        a2 = parent.get(a, a)
        for b in bs:
            b2 = parent.get(b, b)
            if a2 != b2 and a2 in nodes and b2 in nodes:
                edges.add((a2, b2))
    # Kubernetes: workloads and ingress become nodes; findings attach by file and line
    for r in getattr(ctx, "k8s", []):
        tier = {"Ingress": "edge", "Gateway": "edge", "HTTPRoute": "edge"}.get(r["k8s_kind"],
                                                                                 "compute" if r["k8s_kind"] in D_WORKLOADS else None)
        if not tier:
            continue
        nid = "k8s:%s/%s" % (r["k8s_kind"], r["name"])
        if nid not in nodes:
            nodes[nid] = {"id": nid, "label": r["name"], "type": "Kubernetes " + r["k8s_kind"], "tier": tier,
                          "kind": "network" if tier == "edge" else "service", "file": r["file"], "line": r["line"],
                          "source": "iac", "parts": []}
        ranges.append((r["file"], r["line"], r.get("end") or r["line"], nid))
    # repo-level nodes: code services, delivery pipeline, design docs
    groups = {}
    for f in ctx.code:
        if is_test_dir(f):
            continue
        top = f.split("/")[0] if "/" in f else "(root)"
        groups.setdefault(top, []).append(f)
    code_dirs = {}
    for top, fs in sorted(groups.items()):
        nid = "code:" + top
        nodes[nid] = {"id": nid, "label": top if top != "(root)" else ctx.root.rstrip("/").split("/")[-1],
                      "type": "application code (%d files)" % len(fs), "tier": "compute", "kind": "service",
                      "file": fs[0], "line": None, "source": "repo", "parts": []}
        code_dirs[top] = nid
    for f in ctx.dockerfiles:
        top = f.split("/")[0] if "/" in f else "(root)"
        nid = code_dirs.get(top) or (next(iter(code_dirs.values())) if len(code_dirs) == 1 else None)
        if nid:
            nodes[nid]["type"] += ", containerised"
    pipeline = "repo:pipeline"
    nodes[pipeline] = {"id": pipeline, "label": "Delivery pipeline", "type": "CI/CD and dependencies", "tier": "ops",
                       "kind": "process", "file": (ctx.ci_files or [None])[0], "line": None, "source": "repo", "parts": []}
    design = "repo:design"
    nodes[design] = {"id": design, "label": "Design and governance", "type": "%d design documents" % len(ctx.docs),
                     "tier": "ops", "kind": "process", "file": (ctx.docs or [None])[0], "line": None, "source": "repo", "parts": []}
    # code that names AWS resources gets an edge to them (cheap but useful)
    for top, nid in code_dirs.items():
        words = set(re.findall(r"[\w-]+", " ".join(ctx.text(f) for f in groups[top][:200])))
        for r in res:
            rid = parent.get(node_id(r), node_id(r))
            if rid in nodes and nodes[rid]["tier"] in ("data", "integration") and len(r["name"]) > 3 \
                    and r["name"] in words:
                edges.add((nid, rid))
    return {"title": None, "source": "derived", "nodes": list(nodes.values()),
            "edges": [{"from": a, "to": b, "kind": "ref"} for a, b in sorted(edges)],
            "ranges": ranges, "code_dirs": code_dirs}


def is_test_dir(f):
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|fixtures|examples?)(/|$)", f))


def merge_authored(derived, authored):
    """Authored architecture (agent or person) adds to, overrides or replaces the derived one."""
    if not authored:
        return derived
    if authored.get("replace"):
        base = {"nodes": [], "edges": [], "ranges": derived.get("ranges", []), "code_dirs": derived.get("code_dirs", {})}
        # keep repo-level nodes so findings still have a home
        base["nodes"] = [n for n in derived["nodes"] if n["id"] in ("repo:pipeline", "repo:design")]
    else:
        base = json.loads(json.dumps(derived))
    nodes = {n["id"]: n for n in base["nodes"]}
    for rid in authored.get("remove", []):
        nodes.pop(rid, None)
    for n in authored.get("nodes", []):
        if not n.get("id"):
            continue
        cur = nodes.get(n["id"], {"parts": [], "file": None, "line": None})
        cur.update({k: v for k, v in n.items() if v is not None})
        cur.setdefault("label", n["id"])
        try:  # the report interpolates line into HTML
            cur["line"] = int(cur["line"])
        except (TypeError, ValueError):
            cur["line"] = None
        cur["tier"] = cur.get("tier") if cur.get("tier") in LANE_IDS else "compute"
        cur["kind"] = n.get("kind") or kind_for(cur.get("type", ""), cur.get("tech", ""), cur.get("label", ""))
        cur["source"] = "authored" if n["id"] not in {x["id"] for x in derived["nodes"]} else "derived+authored"
        cur.setdefault("parts", [])
        for alias in n.get("aliases", []):  # authored node absorbs derived ones
            if alias in nodes and alias != n["id"]:
                cur["parts"] += [alias] + nodes[alias].get("parts", [])
                nodes.pop(alias)
        nodes[n["id"]] = cur
    alias_of = {}
    for n in nodes.values():
        for p in n.get("parts", []):
            alias_of[p] = n["id"]
    edges = {}
    for e in base["edges"] + authored.get("edges", []):
        a, b = alias_of.get(e["from"], e["from"]), alias_of.get(e["to"], e["to"])
        if a in nodes and b in nodes and a != b:
            edges[(a, b)] = {**edges.get((a, b), {}), **e, "from": a, "to": b}
    ranges = [(f, s, en, alias_of.get(t, t)) for f, s, en, t in base.get("ranges", [])]
    return {"title": authored.get("title") or derived.get("title"), "source": "authored" if authored.get("replace") else "derived+authored",
            "nodes": list(nodes.values()), "edges": list(edges.values()), "ranges": ranges,
            "code_dirs": {k: alias_of.get(v, v) for k, v in base.get("code_dirs", {}).items()}}


DOC_CATS = {"RES", "PRIV", "AI", "OPS"}


def attach(arch, doc, checks):
    """Attach findings and repo-level check results to nodes. Returns arch with node.findings and node.checks."""
    nodes = {n["id"]: n for n in arch["nodes"]}
    for n in nodes.values():
        n["findings"], n["checks"] = [], []
    ranges = arch.get("ranges", [])
    code_dirs = arch.get("code_dirs", {})

    design_mode = doc["meta"].get("mode") == "design"
    if design_mode and "repo:pipeline" in nodes and "repo:design" in nodes:
        nodes.pop("repo:pipeline")
        arch["nodes"] = [n for n in arch["nodes"] if n["id"] != "repo:pipeline"]

    def home_for(f, check):
        if f.get("node") and f["node"] in nodes:
            return f["node"]
        fl, ln = f.get("file"), f.get("line")
        if fl:
            best = None
            for rf, s, e, nid in ranges:
                if rf == fl and nid in nodes:
                    if ln and s <= int(ln) <= max(e, s):
                        if best is None or s >= best[0]:
                            best = (s, nid)
            if best:
                return best[1]
            if any(rf == fl and nid in nodes for rf, s, e, nid in ranges):
                return next(nid for rf, s, e, nid in ranges if rf == fl and nid in nodes)
            if fl.startswith((".github/", ".gitlab", ".circleci/")) or os.path.basename(fl) in (
                    "Jenkinsfile", "requirements.txt", "package.json", "pyproject.toml", "go.mod", "Gemfile", "Cargo.toml"):
                if os.path.basename(fl) == "requirements.txt" or os.path.basename(fl) == "package.json":
                    top = fl.split("/")[0] if "/" in fl else "(root)"
                    if top in code_dirs and code_dirs[top] in nodes:
                        return code_dirs[top]
                return "repo:pipeline" if "repo:pipeline" in nodes else None
            top = fl.split("/")[0] if "/" in fl else "(root)"
            if top in code_dirs and code_dirs[top] in nodes:
                return code_dirs[top]
            if os.path.basename(fl).lower().startswith("dockerfile") and len(code_dirs) == 1:
                cid = next(iter(code_dirs.values()))
                if cid in nodes:
                    return cid
            if fl.endswith((".md", ".adoc", ".rst", ".txt")) and "repo:design" in nodes:
                return "repo:design"
        cat = checks[check]["category"]
        if "docs" in checks[check]["applies"] and cat in DOC_CATS | {"SEC", "PRIV"} and not fl and "repo:design" in nodes \
                and checks[check]["applies"] == ["docs"]:
            return "repo:design"
        return "repo:pipeline" if "repo:pipeline" in nodes else ("repo:design" if "repo:design" in nodes else None)

    for r in doc["results"]:
        placed = set()
        for f in r["findings"]:
            if f["status"] not in ("fail", "needs_review", "suppressed"):
                continue
            nid = home_for(f, r["id"])
            if nid:
                nodes[nid]["findings"].append({"check": r["id"], "id": f["id"]})
                f["node"] = nid
                placed.add(nid)
        if not placed and r["status"] in ("fail", "needs_review", "not_found", "partial"):
            nid = r.get("node") if r.get("node") in nodes else home_for({}, r["id"])
            if nid:
                nodes[nid]["checks"].append(r["id"])
    for f in doc.get("external", []):
        nid = home_for(f, "NM-SEC-020")
        if nid:
            nodes[nid]["findings"].append({"check": "EXTERNAL", "id": f["id"]})
            f["node"] = nid
    # drop empty repo-level nodes that carry nothing
    keep = []
    for n in arch["nodes"]:
        if n["id"].startswith("repo:") and not n["findings"] and not n["checks"]:
            continue
        keep.append(n)
    ids = {n["id"] for n in keep}
    arch["nodes"] = keep
    arch["edges"] = [e for e in arch["edges"] if e["from"] in ids and e["to"] in ids]
    arch["lanes"] = [{"id": i, "label": l} for i, l in LANES if any(n["tier"] == i for n in keep)]
    arch.pop("ranges", None)
    arch.pop("code_dirs", None)
    return arch
