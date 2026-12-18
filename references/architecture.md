# Architecture file (`architecture.json`)

The interactive map is drawn from a small typed model. NFR Magic derives it from Terraform, CloudFormation and the repo layout. You can add to it or replace it by writing `architecture.json` in the output folder, or by passing `--architecture FILE`.

- **Chat and design reviews:** you write the whole file from the design document.
- **Repo reviews:** you add what IaC cannot show: users, third parties, labelled data flows, and friendly names for derived components.

## Format

```json
{
  "title": "Instant Payments Gateway",
  "replace": false,
  "nodes": [
    {"id": "customers", "label": "Customers", "type": "Mobile app users", "tier": "edge", "kind": "actor"},
    {"id": "orchestrator", "label": "Payments orchestrator", "type": "ECS Fargate, eu-west-2", "tier": "compute",
     "description": "Validates and routes payments", "aliases": ["aws_ecs_service.payments", "code:app"]},
    {"id": "ledger", "label": "Core ledger", "type": "Aurora PostgreSQL", "tier": "data", "kind": "database"}
  ],
  "edges": [
    {"from": "customers", "to": "orchestrator", "label": "Faster Payment", "kind": "sync"},
    {"from": "orchestrator", "to": "ledger", "label": "post", "kind": "data"}
  ],
  "remove": ["aws_lb_target_group.api"]
}
```

| Field | Meaning |
|---|---|
| `id` | Stable identifier. Derived nodes use `<terraform type>.<name>` (e.g. `aws_db_instance.ledger`), `<CFN type>.<logical id>`, `code:<top folder>`, `repo:pipeline` and `repo:design`. Reuse a derived id to relabel or annotate it. |
| `label`, `type`, `description` | What people see. Keep labels short (up to about 20 characters). |
| `tier` | Lane: `edge`, `compute`, `integration`, `data`, `security`, `ops`. |
| `kind` | Optional glyph: `actor`, `gateway`, `network`, `service`, `function`, `queue`, `database`, `storage`, `identity`, `key`, `monitor`, `process`, `ai`. Inferred from `type` if omitted. |
| `aliases` | Derived node ids this node absorbs, so their findings move onto it. |
| `edges[].kind` | `sync`, `async`, `data` (animated flows) or `ref` (static dependency). |
| `replace` | `true` drops derived infrastructure nodes and keeps only yours (plus the design and pipeline nodes). |
| `remove` | Derived node ids to hide. |

## Linking verdicts to components

Add `"node": "<id>"` to a review in `agent-findings.json`. Failing reviews then show on that component, and partial or unresolved ones show as review items:

```json
{"check": "NM-RES-003", "status": "fail", "severity": "critical", "node": "ledger",
 "file": "hld.md", "line": 7, "evidence": "Aurora PostgreSQL, single AZ for v1",
 "rationale": "A single AZ failure stops payments; cannot meet 99.95% or RTO 1h."}
```

Findings from detectors are placed automatically by file and line. Code findings go to the code service for their folder, CI and dependency findings to `repo:pipeline`, and document-level gaps to `repo:design`.

## Writing a good map from a design document

- One node per deployable component, data store, external party and user group. Don't make nodes for every AWS resource.
- Name third parties explicitly. They carry outsourcing, exit and concentration findings.
- Label edges with the business action ("authorise payment", "post"), not the protocol alone.
- Put the single most important flow left to right: users → edge → compute → integration → data.
- Typically 6 to 20 nodes. The map stays readable up to about 40.
