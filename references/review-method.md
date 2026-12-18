# Review method

How to decide judgement checks and confirm detector findings.

## Statuses

| Status | Meaning | Who sets it |
|---|---|---|
| `fail` | Concrete evidence the requirement is not met | Detector or agent |
| `needs_review` | A detector found something to confirm, or the check is judgement-only | Detector |
| `not_found` | A document check found no evidence in the documents in scope | Detector |
| `partial` | Evidence exists but is incomplete, or relevant text exists but adequacy is unconfirmed | Detector or agent |
| `pass` | Cited evidence shows the requirement is met | Agent, or an `auto` detector with positive evidence |
| `na` | The requirement does not apply (e.g. no AI usage, no card data, no front end) | Detector or agent |
| `not_determinable` | You cannot decide from the material: the evidence normally lives elsewhere, or the material is ambiguous. Abstaining is correct and expected; guessing is not | Agent |
| `suppressed` | Accepted risk with a reason and expiry in `.nfr-magic.json` | Config |

An agent `pass` cannot clear a detector `fail` unless that finding is listed in `false_positives` with a rationale.

## Evidence rules

- Cite `file:line` for code and IaC, and `file` plus heading for documents.
- Quote at most one or two lines.
- Do not infer compliance from names alone. A file called `threat-model.md` with two lines in it is `partial`, not `pass`.
- Configuration may live outside the repo: organisation CloudTrail, SCPs, IdP MFA policy, the outsourcing register, DPIAs and BCP test records. Do not fail these on absence. Add them to the evidence request list and leave them unresolved.
- Artefacts that belong with the system are `fail` when missing: threat model, RTO/RPO, runbooks, retention rules, data classification of the system's own stores.

## Severity

Start from the check's default severity. Adjust per finding:

- **Raise to critical**: exploitable from the internet without authentication; exposes customer or payment data; grants account-wide admin; secret already committed to history.
- **Lower by one**: only reachable from a non-production path; mitigated by a compensating control you can cite; test fixtures only.

Say why in `rationale` whenever you change severity.

## Judgement checks: what good looks like

**NM-SEC-002 MFA.** Enforced at the IdP or IAM Identity Center for all human access, with phishing-resistant factors for admins. Break-glass accounts are documented and monitored. App login offers or enforces MFA for customers where sensitive actions are possible.

**NM-SEC-004 Authorisation.** Default-deny middleware or a policy engine. Every data access by ID checks ownership or tenancy. There are tests for horizontal escalation. Look for handlers that take an ID from the path or body and query directly.

**NM-SEC-005 Identity and sessions.** Token validation checks issuer, audience, signature algorithm and expiry. Sessions have idle and absolute timeouts and are revoked on logout and password change.

**NM-SEC-022 Validation.** A schema library at the API edge (pydantic, zod, JSON Schema, Bean Validation), with templates auto-escaping by default.

**NM-SEC-032 Segmentation.** Data stores sit in private subnets with no internet route. Production is a separate account. VPC endpoints are used for AWS APIs where data is sensitive.

**NM-SEC-034 Baseline.** SCPs or permission boundaries, AWS Config or Security Hub standards, and a landing zone or Control Tower. This often lives in a platform repo: request evidence.

**NM-RES-001 IBS and tolerances.** The design names the important business services the system supports, the impact tolerance (e.g. "payments unavailable no longer than 2 hours") and where the system sits in the resilience mapping. If the firm is not PRA/FCA regulated, mark `na`.

**NM-RES-002 RTO/RPO.** Stated per component and achievable. A single-AZ database with daily snapshots cannot meet "RPO 15 minutes". Compare the numbers with the architecture.

**NM-RES-005 Testing.** Dated evidence of restore tests and failover or game days. Scenario tests should cover severe-but-plausible events such as region loss, provider outage, ransomware and a bad deploy. A plan without results is `partial`.

**NM-RES-008 Concentration.** The document says what happens if the primary region or the provider fails, which global dependencies exist (IAM, Route 53 and CloudFront control planes, ACM in us-east-1 for CloudFront) and the response.

**NM-PRIV-002 DPIA and lawful basis.** Required for high-risk processing (large-scale special category data, profiling, new technology, systematic monitoring). Usually held by the DPO: request it.

**NM-PRIV-004 Data subject rights.** The system can locate all of one person's data across stores (including logs, analytics and backups policy) and export or erase it.

**NM-PRIV-005 Residency.** UK (eu-west-2) or EEA regions are generally acceptable under UK adequacy regulations. Anything else needs a transfer mechanism and risk assessment. Check third-party SaaS and model endpoints too.

**NM-AI-002/003 LLM and agents.** Untrusted content (user input, retrieved documents, tool output) is kept apart from instructions, and model output is validated before it reaches SQL, shell, HTML or tool calls. Agents use scoped, short-lived credentials and need human approval for payments, deletion and customer-affecting actions.

**NM-PERF-004 Bounded consumption.** Payload size limits, pagination caps, per-client rate limits, and token and budget caps on model calls.

## Detector false positives to watch for

| Detector | Common false positive |
|---|---|
| `secrets` | Documented example keys, test fixtures, hashes that look like keys |
| `weak_crypto` | MD5/SHA-1 used for cache keys, ETags or checksums. Mark these as false positives |
| `sql_concat` | String building of constant SQL with no user input |
| `swallowed_exceptions` | Intentional best-effort cleanup. Still ask for a log line |
| `public_storage` (needs review) | Buckets covered by an account-level block managed elsewhere |
| `waf_missing` | WAF attached by a separate platform stack or Firewall Manager |
| `region_residency` | us-east-1 used only for CloudFront certificates or global services |

## Evidence request list

End every audit with the evidence the repo cannot show, so the user can collect it:

```
Evidence to request
- Organisation CloudTrail and log archive config (NM-OBS-001)
- IdP MFA policy for admin roles (NM-SEC-002)
- Third-party register entry and exit plan for AWS (NM-SUP-004)
- DPIA for the payments service (NM-PRIV-002)
```

## Confidence

Every verdict carries a confidence:

- **high**: the material states it directly, and you can quote the line.
- **medium**: a strong inference from what the material says (e.g. a design that describes one database instance and no replica).
- **low**: a weak inference. Prefer `not_determinable` with an evidence request.

## Evidence that verify accepts

- `file` relative to the reviewed folder, `line` within the file, and a `quote` of a few exact words from that line (whitespace may differ; it is matched within three lines).
- Or `external_ref` naming a document or system the user pointed you to (e.g. "Third-party register entry TP-0042"). Never invent one.
- A failing verdict based on absence cites the section that should have covered it (e.g. the "Non-functional" heading) and says what is missing.
