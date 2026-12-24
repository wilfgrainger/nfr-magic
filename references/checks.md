# NFR Magic check catalogue

Generated from data/checks.json (NFR Magic 0.4.0). Use this when the scanner cannot run: assess each check against the material, cite evidence, and map gaps to the control IDs listed.

## Security

### NM-SEC-001 Least-privilege IAM: no wildcard actions on wildcard resources (high, design-level)

IAM and resource policies grant only the actions and resources a workload needs. No Action "*", and no service-wide wildcards on Resource "*". **Verify:** Search IaC policy documents for Action "*" or service:* combined with Resource "*". **Fix:** Replace wildcards with the specific actions used, scope Resource to ARNs, and add conditions. Generate a starting policy from CloudTrail access activity.

Maps to: owasp-asvs V8.2; owasp-top10 A01:2025; cis-controls 6, 6.8; cis-aws IAM; ncsc-caf B2.c, B2.d; cyber-essentials CE-UAC; nist-csf PR.AA; dora Art.9; pci-dss Req.7.2; iso27001 A.5.15, A.8.2; iso25010 Security

### NM-SEC-002 MFA for privileged, remote and externally exposed access (high, design-level)

Phishing-resistant MFA is enforced for administrative access, remote access and any externally exposed application that handles sensitive data. **Verify:** Check identity provider configuration, IAM Identity Center or IdP policy, and the application login flow for enforced MFA. **Fix:** Enforce MFA at the IdP or IAM Identity Center. Deny console and API access without aws:MultiFactorAuthPresent for human roles.

Maps to: owasp-asvs V6.5; owasp-top10 A07:2025; cis-controls 6.3, 6.4, 6.5; cis-aws IAM; ncsc-caf B2.a; cyber-essentials CE-UAC; nist-csf PR.AA; dora Art.9; pci-dss Req.8.4; iso27001 A.8.5; iso25010 Security

### NM-SEC-003 No long-lived access keys for workloads (medium, design-level)

Workloads authenticate with roles and short-lived credentials (instance or task roles, OIDC federation for CI). No IAM user access keys. **Verify:** Look for IAM users with access keys in IaC and for static keys in CI configuration. **Fix:** Use IAM roles for compute, OIDC federation for CI/CD, and IAM Identity Center for people. Delete IAM user keys.

Maps to: cis-controls 5, 6; cis-aws IAM; ncsc-caf B2.d; cyber-essentials CE-UAC; nist-csf PR.AA; pci-dss Req.8.6; iso27001 A.5.17, A.8.5; iso25010 Security

### NM-SEC-004 Server-side authorisation on every request (high, design-level)

Every endpoint enforces authorisation server-side, denies by default, and checks object-level ownership (no IDOR). **Verify:** Review route handlers and middleware: is there a default-deny policy, and does every data access check the caller's rights to that object? **Fix:** Centralise authorisation in middleware or a policy engine, deny by default, and add object-level checks with tests for horizontal privilege escalation.

Maps to: owasp-asvs V8.2, V8.3; owasp-top10 A01:2025; cis-controls 6; ncsc-caf B2.a; nist-csf PR.AA; pci-dss Req.7; iso27001 A.8.3; iso25010 Security

### NM-SEC-005 Central identity provider and secure sessions (medium, design-level)

Users authenticate through a central IdP (OIDC/SAML). Sessions and tokens are bound, short-lived, revocable and validated. **Verify:** Check the authentication library, token validation (issuer, audience, signature, expiry) and session timeout and termination. **Fix:** Use a maintained OIDC library, validate all token claims, set idle and absolute timeouts, and revoke sessions on logout and credential change.

Maps to: owasp-asvs V6.8, V7.2, V7.3, V9.1, V10.1; owasp-top10 A07:2025; ncsc-caf B2.a; nist-csf PR.AA; pci-dss Req.8.3; iso27001 A.8.5; iso25010 Security

### NM-SEC-010 No hardcoded secrets (critical)

No credentials, keys, tokens or private keys in source, configuration, IaC or container images. **Verify:** Scan all files for key formats and credential assignments. **Fix:** Remove the secret, rotate it immediately (assume it is compromised), and load it at runtime from Secrets Manager or Parameter Store.

Maps to: owasp-asvs V13.3; owasp-top10 A07:2025; cis-controls 3, 16; ncsc-caf B2.d; nist-csf PR.AA, PR.DS; dora Art.9; pci-dss Req.8.3; iso27001 A.5.17; iso25010 Security

### NM-SEC-011 Secrets in a managed vault with rotation (medium, design-level)

Secrets live in a managed store (Secrets Manager, Parameter Store SecureString, Vault) with automatic rotation where supported. **Verify:** Look for secrets-manager resources and rotation configuration in IaC. **Fix:** Store secrets in Secrets Manager with rotation lambdas or managed rotation; grant read access per workload role.

Maps to: owasp-asvs V13.3; cis-controls 3; ncsc-caf B3.c; nist-csf PR.DS; pci-dss Req.8.6; iso27001 A.5.17, A.8.24; iso25010 Security

### NM-SEC-012 Encryption at rest for all data stores (high, design-level)

Databases, volumes, file systems, caches and search clusters are encrypted at rest, using customer-managed KMS keys for sensitive data. **Verify:** Check storage resources for encryption settings. **Fix:** Enable storage encryption (StorageEncrypted, Encrypted, AtRestEncryptionEnabled) and use a customer-managed KMS key for confidential data.

Maps to: owasp-asvs V14.2; owasp-top10 A04:2025, A06:2025; cis-controls 3.11; cis-aws Storage; ncsc-caf B3.c; nist-csf PR.DS; uk-gdpr Art.32; pra-outsourcing SS2/21:DataSecurity; dora Art.9; pci-dss Req.3.5; iso27001 A.8.24; iso25010 Security

### NM-SEC-013 TLS for all data in transit (high, design-level)

All traffic uses TLS 1.2 or later, including service-to-service. No plaintext listeners, no allow-all viewer protocols, no disabled certificate verification. **Verify:** Check load balancer listeners, CDN viewer policies, cache and database transit encryption, and HTTP clients that disable verification. **Fix:** Redirect HTTP to HTTPS, use a TLS 1.2+ security policy (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06), enable transit encryption, and never disable verification.

Maps to: owasp-asvs V12.1, V12.2, V12.3; owasp-top10 A04:2025; cis-controls 3.10; ncsc-caf B3.b; nist-csf PR.DS; uk-gdpr Art.32; dora Art.9; pci-dss Req.4.2; iso27001 A.8.24; iso25010 Security

### NM-SEC-014 Approved cryptography only (high)

No MD5 or SHA-1 for security purposes, no DES/3DES/RC4, no ECB mode. Passwords use an adaptive KDF (Argon2id, scrypt, bcrypt, PBKDF2). **Verify:** Search code for weak algorithm and mode usage, then confirm whether each use is security-relevant. **Fix:** Use SHA-256+ for integrity, AES-GCM for encryption, Argon2id or bcrypt for passwords, and a crypto library's safe defaults.

Maps to: owasp-asvs V11.3, V11.4, V6.2; owasp-top10 A04:2025; nist-csf PR.DS; pci-dss Req.8.3; iso27001 A.8.24; iso25010 Security

### NM-SEC-015 Customer-managed key rotation (medium)

Customer-managed KMS keys have automatic rotation enabled. **Verify:** Check KMS key resources for EnableKeyRotation / enable_key_rotation. **Fix:** Set enable_key_rotation = true on symmetric customer-managed keys.

Maps to: owasp-asvs V11.1; cis-controls 3; nist-csf PR.DS; pci-dss Req.3.7; iso27001 A.8.24; iso25010 Security

### NM-SEC-020 Parameterised queries and no shell injection (high)

Queries use parameter binding or a safe ORM API. Operating system commands never interpolate untrusted input. **Verify:** Search for string-built SQL and shell invocations with interpolation. **Fix:** Use bound parameters, ORM query builders, and argument arrays without shell=True.

Maps to: owasp-asvs V1.2; owasp-top10 A05:2025; cis-controls 16; nist-csf PR.PS; pci-dss Req.6.2; iso27001 A.8.28; iso25010 Security

### NM-SEC-021 Safe deserialisation (high)

Untrusted data is never deserialised with formats that can execute code (pickle, yaml.load, Java native serialisation, BinaryFormatter, PHP unserialize). **Verify:** Search for unsafe deserialisation APIs and trace whether input can be attacker-controlled. **Fix:** Use JSON or yaml.safe_load, or sign and verify serialised payloads.

Maps to: owasp-asvs V1.5; owasp-top10 A08:2025; cis-controls 16; pci-dss Req.6.2; iso27001 A.8.28; iso25010 Security

### NM-SEC-022 Input validation and output encoding at trust boundaries (medium)

Input is validated against an allow-list schema at every trust boundary, and output is encoded for its context. **Verify:** Review API handlers for schema validation and templates for auto-escaping. **Fix:** Validate with a schema library at the edge and keep template auto-escaping on.

Maps to: owasp-asvs V1.1, V2.2; owasp-top10 A05:2025; nist-csf PR.PS; pci-dss Req.6.2; iso27001 A.8.28; iso25010 Security

### NM-SEC-023 Security headers and restrictive CORS (medium)

Browser-facing apps set CSP, HSTS, X-Content-Type-Options and frame protections. CORS allows only named origins. **Verify:** Look for wildcard CORS origins and for header middleware (helmet, Talisman, response headers policies). **Fix:** Restrict CORS to an explicit origin list and add a security-headers middleware or CloudFront response headers policy.

Maps to: owasp-asvs V3.4, V3.5; owasp-top10 A02:2025; nist-csf PR.PS; pci-dss Req.6.4; iso27001 A.8.26; iso25010 Security

### NM-SEC-024 No debug mode or verbose errors in production (medium)

Debug modes, stack traces and framework error pages are off in production builds and images. **Verify:** Search for debug flags and development environment settings baked into images. **Fix:** Drive debug settings from environment configuration that defaults to off and return generic error responses.

Maps to: owasp-asvs V13.4, V16.5; owasp-top10 A02:2025; cis-controls 4; cyber-essentials CE-SC; pci-dss Req.2.2; iso27001 A.8.9; iso25010 Security

### NM-SEC-025 Exceptions handled explicitly and failing closed (medium)

Errors are caught narrowly, logged, and leave the system in a safe state. No swallowed exceptions; security decisions fail closed. **Verify:** Search for empty catch blocks and bare except: pass. **Fix:** Catch specific exceptions, log with context, and return a safe failure. Fail closed on authorisation and validation errors.

Maps to: owasp-asvs V16.5, V15.3; owasp-top10 A10:2025; iso27001 A.8.28; iso25010 Security

### NM-SEC-026 WAF and rate limiting on public entry points (medium, design-level)

Internet-facing load balancers, APIs and CDNs sit behind a WAF with managed rules and rate-based rules. APIs throttle per client. **Verify:** Find public entry points in IaC and check for a WAF association and throttling. **Fix:** Associate an AWS WAF web ACL (managed core rule set plus rate-based rule) and set API Gateway usage plans or throttling.

Maps to: owasp-asvs V2.4; owasp-top10 A06:2025; cis-controls 13; ncsc-caf B4; nist-csf PR.IR; dora Art.9; pci-dss Req.6.4; iso25010 Security

### NM-SEC-027 Current threat model (medium, design-level)

A threat model (e.g. STRIDE) exists for the system, names trust boundaries and abuse cases, and has been reviewed since the last significant change. **Verify:** Look for a threat model document and check it names data flows, trust boundaries, threats and mitigations. **Fix:** Run a threat-modelling session, record it next to the design, and review it on every significant change.

Maps to: owasp-asvs V15.1; owasp-top10 A06:2025; cis-controls 16; ncsc-caf B4.a, A2.b; nist-csf ID.RA; dora Art.8; pci-dss Req.6.2; iso27001 A.8.25, A.8.27; iso25010 Security

### NM-SEC-030 No unrestricted inbound network access (high, design-level)

Security groups and NACLs do not allow 0.0.0.0/0 or ::/0 ingress except HTTP/HTTPS on public load balancers. Never SSH, RDP or database ports. **Verify:** Check security group ingress rules for open CIDRs. **Fix:** Restrict ingress to known CIDRs or security groups, and use SSM Session Manager instead of SSH/RDP.

Maps to: owasp-top10 A01:2025, A02:2025; cis-controls 12, 13; cis-aws Networking; ncsc-caf B4.b; cyber-essentials CE-FW; nist-csf PR.IR; dora Art.9; pci-dss Req.1.3; iso27001 A.8.20, A.8.22; iso25010 Security

### NM-SEC-031 No publicly accessible data stores (critical, design-level)

Buckets, databases and snapshots are never public. Bucket policies have no unconditioned Principal "*". **Verify:** Check bucket ACLs, public access blocks, bucket policies and database publicly_accessible flags. **Fix:** Enable S3 Block Public Access at account and bucket level, remove public ACLs, set publicly_accessible = false, and serve content through CloudFront with OAC.

Maps to: owasp-top10 A01:2025; cis-controls 3, 12; cis-aws Storage; ncsc-caf B3.c; cyber-essentials CE-SC; nist-csf PR.DS; uk-gdpr Art.32; pra-outsourcing SS2/21:DataSecurity; pci-dss Req.1.4; iso27001 A.8.3, A.8.20; iso25010 Security

### NM-SEC-032 Network segmentation and environment separation (medium, design-level)

Workloads run in private subnets, data stores are isolated, and production is separated from non-production (separate accounts). **Verify:** Review VPC and subnet design and account structure. **Fix:** Place compute and data in private subnets with VPC endpoints, and separate prod and non-prod into distinct accounts.

Maps to: cis-controls 12; ncsc-caf B4; cyber-essentials CE-FW; nist-csf PR.IR; pci-dss Req.1; iso27001 A.8.22, A.8.31; iso25010 Security

### NM-SEC-033 Hardened containers (medium)

Containers run as a non-root user from pinned, minimal, supported base images. **Verify:** Check Dockerfiles for USER and base image tags. **Fix:** Add a non-root USER, pin base images by digest or version, and use minimal or distroless images.

Maps to: owasp-top10 A02:2025; cis-controls 4; ncsc-caf B4.b; cyber-essentials CE-SC; nist-csf PR.PS; pci-dss Req.2.2; iso27001 A.8.9; iso25010 Security

### NM-SEC-034 Hardened baseline configuration as code (low, design-level)

Services start from a documented secure baseline (account guardrails, SCPs, Config rules) enforced as code. **Verify:** Look for SCPs, AWS Config conformance packs or Security Hub standards in IaC or docs. **Fix:** Adopt an organisation baseline with SCPs and Config or Security Hub standards deployed by IaC.

Maps to: cis-controls 4.1; cis-aws Monitoring; ncsc-caf B4.b; cyber-essentials CE-SC; nist-csf PR.PS; pci-dss Req.2.2; iso27001 A.8.9; iso25010 Security

## Privacy and data protection

### NM-PRIV-001 Personal data inventory and classification (high, design-level)

Personal and confidential data is inventoried and classified, with where it is stored and how it flows (record of processing). **Verify:** Look for data classification, a data inventory or data-flow diagram, and records of processing. **Fix:** Classify each data store, tag resources with classification, and keep the record of processing current.

Maps to: owasp-asvs V14.1; cis-controls 3.2; ncsc-caf B3.a; nist-csf ID.AM; uk-gdpr Art.30, Art.5(1)(c); dora Art.8; iso27001 A.5.12, A.5.34; iso25010 Security

### NM-PRIV-002 Lawful basis and DPIA (high, design-level)

The lawful basis for each processing purpose is recorded, and a DPIA exists for high-risk processing. **Verify:** Look for a DPIA and lawful-basis statements. **Fix:** Complete a DPIA with the DPO before go-live and record the lawful basis per purpose.

Maps to: uk-gdpr Art.6, Art.35; iso27001 A.5.34; iso25010 Security

### NM-PRIV-003 Retention periods defined and enforced (medium, design-level)

Retention periods are defined per data set and enforced automatically (lifecycle rules, TTLs, deletion jobs). **Verify:** Look for a retention schedule and lifecycle or TTL configuration. **Fix:** Define retention per data set and implement S3 lifecycle rules, DynamoDB TTL or scheduled deletion.

Maps to: owasp-asvs V14.2; cis-controls 3.4; uk-gdpr Art.5(1)(e); pci-dss Req.3.2; iso27001 A.8.10, A.5.33; iso25010 Security

### NM-PRIV-004 Data subject rights by design (medium, design-level)

The system can find, export, correct and erase an individual's data across all stores and backups within statutory timescales. **Verify:** Review whether subject access, rectification and erasure are implemented end to end. **Fix:** Index personal data by subject, build export and erasure jobs, and document backup handling.

Maps to: uk-gdpr Art.15, Art.16, Art.17, Art.25; iso27001 A.5.34; iso25010 Security

### NM-PRIV-005 Data residency and international transfers (high, design-level)

Personal data stays in the UK or in jurisdictions with UK adequacy regulations, or transfers are covered by an appropriate safeguard (IDTA/Addendum) and transfer risk assessment. **Verify:** Check deployment regions and any third-party processing locations. **Fix:** Deploy to eu-west-2 (London) or an adequate jurisdiction, and document transfer safeguards for anything else.

Maps to: uk-gdpr Art.44; pra-outsourcing SS2/21:DataSecurity; dora Art.28; iso27001 A.5.34; iso25010 Security

### NM-PRIV-006 Minimisation and masking outside production (medium, design-level)

Only necessary personal data is collected. Non-production environments use synthetic or masked data. **Verify:** Review data models and test data sources. **Fix:** Drop unneeded fields, pseudonymise where possible, and use synthetic data in non-production.

Maps to: owasp-asvs V14.2; uk-gdpr Art.25, Art.5(1)(c); iso27001 A.8.11, A.8.33; iso25010 Security

## Reliability and resilience

### NM-RES-001 Important business services and impact tolerances (high, design-level)

The system is mapped to the important business services it supports, each with a set impact tolerance (maximum tolerable disruption). **Verify:** Look for named important business services, impact tolerances and the mapping of this system's people, processes, technology and third parties. **Fix:** Identify the important business services this system supports, record the impact tolerance, and add the system to the resilience mapping.

Maps to: ncsc-caf A3, B5; nist-csf GV.OC, ID.AM; pra-opres SS1/21:IBS, SS1/21:ImpactTolerance, SS1/21:Mapping; fca-sysc SYSC 15A; dora Art.8; iso27001 A.5.30; iso25010 Reliability

### NM-RES-002 RTO and RPO defined and consistent with tolerances (high, design-level)

Recovery time and recovery point objectives are stated per component, and they fit inside the impact tolerance. **Verify:** Look for RTO/RPO values and compare them with the impact tolerance and the architecture's actual recovery capability. **Fix:** State RTO and RPO per component and design backups and failover to meet them.

Maps to: cis-controls 11; ncsc-caf B5, D1; nist-csf RC.RP; pra-opres SS1/21:ImpactTolerance; fca-sysc SYSC 15A; dora Art.11, Art.12; iso27001 A.5.30, A.8.13; iso25010 Reliability

### NM-RES-003 Multi-AZ for stateful and critical components (high, design-level)

Databases, caches and critical services span at least two availability zones with automatic failover. **Verify:** Check database multi_az, cache automatic failover and service subnet spread. **Fix:** Enable Multi-AZ or a multi-AZ cluster, automatic failover for caches, and spread tasks across AZs.

Maps to: ncsc-caf B5; nist-csf PR.IR; pra-opres SS1/21:ImpactTolerance; dora Art.9, Art.11; iso27001 A.8.14; iso25010 Reliability

### NM-RES-004 Automated, isolated backups with point-in-time recovery (high, design-level)

Data stores have automated backups with defined retention, point-in-time recovery, and a copy isolated from production (separate account or immutable vault). **Verify:** Check backup retention, PITR, AWS Backup plans and vault lock. **Fix:** Use AWS Backup with cross-account copies and Vault Lock, and enable PITR on DynamoDB and RDS.

Maps to: cis-controls 11.2, 11.4; ncsc-caf B5; nist-csf RC.RP, PR.DS; uk-gdpr Art.32; dora Art.12; iso27001 A.8.13; iso25010 Reliability

### NM-RES-005 Restore, DR and severe-but-plausible scenario testing (high, design-level)

Restores and failover are tested on a schedule, and scenario tests show the service stays within impact tolerance. **Verify:** Look for restore test records, game days, DR test results and scenario testing. **Fix:** Schedule restore tests and game days (e.g. AWS FIS AZ-failure scenarios) and record results against the tolerance.

Maps to: cis-controls 11.5; ncsc-caf D1; nist-csf RC.RP; pra-opres SS1/21:ScenarioTesting, SS1/21:SelfAssessment; fca-sysc SYSC 15A; dora Art.11, Art.24, Art.25; iso27001 A.5.30; iso25010 Reliability

### NM-RES-006 Timeouts, retries and circuit breaking (medium, design-level)

Every outbound call has a timeout, bounded retries with jitter, and degrades gracefully when a dependency fails. **Verify:** Search HTTP clients for missing timeouts. **Fix:** Set explicit connect/read timeouts, use exponential backoff with jitter, and add circuit breakers or fallbacks for critical dependencies.

Maps to: owasp-top10 A10:2025; nist-csf PR.IR; dora Art.9; iso25010 Reliability

### NM-RES-007 Deletion protection on critical data (medium, design-level)

Critical databases and tables have deletion protection, and stacks retain stateful resources on delete. **Verify:** Check deletion_protection and DeletionPolicy settings. **Fix:** Set deletion_protection = true and DeletionPolicy: Retain/Snapshot on stateful resources.

Maps to: cis-controls 11; nist-csf PR.DS; iso27001 A.8.13; iso25010 Reliability

### NM-RES-008 Region and concentration risk assessed (medium, design-level)

Dependence on a single region, on global control planes (e.g. us-east-1) and on a single provider is assessed, with a documented response. **Verify:** Check for multi-region or region-failure analysis and concentration risk assessment. **Fix:** Document region-failure behaviour, remove avoidable us-east-1 dependencies, and record concentration risk with mitigations.

Maps to: ncsc-caf B5; pra-outsourcing SS2/21:BusinessContinuity, SS2/21:ConcentrationRisk; fca-sysc SYSC 8; dora Art.29; iso27001 A.5.30; iso25010 Reliability

## Performance and scalability

### NM-PERF-001 Performance targets defined (medium, design-level)

Latency percentiles, throughput, concurrency and availability targets (SLOs) are stated. **Verify:** Look for SLOs, p95/p99 latency and throughput targets. **Fix:** Define SLIs and SLOs per user journey and alert on error-budget burn.

Maps to: iso27001 A.8.6; iso25010 Performance efficiency

### NM-PERF-002 Autoscaling and capacity limits (medium, design-level)

Services scale automatically within set limits, and service quotas have been checked for peak load. **Verify:** Check for autoscaling targets and policies on services. **Fix:** Add Application Auto Scaling targets and policies, set max capacity, and raise quotas ahead of peaks.

Maps to: ncsc-caf B5; nist-csf PR.IR; iso27001 A.8.6; iso25010 Performance efficiency

### NM-PERF-003 Load and performance testing (medium, design-level)

Load tests run before release against the stated targets. **Verify:** Look for k6, Locust, Gatling, JMeter or Artillery tests. **Fix:** Add a load test for key journeys and run it in a pre-production stage.

Maps to: iso27001 A.8.6; iso25010 Performance efficiency

### NM-PERF-004 Bounded consumption (medium, design-level)

Request sizes, pagination, batch sizes, queue depths and any LLM token or spend are capped per client. **Verify:** Review handlers for unbounded queries, missing pagination and uncapped model calls. **Fix:** Enforce maximum payload and page sizes, per-client quotas, and token and budget caps on model calls.

Maps to: owasp-asvs V4.1; owasp-top10 A06:2025; owasp-llm LLM10:2025; iso25010 Performance efficiency

## Observability and audit

### NM-OBS-001 Central, tamper-protected audit logging (high, design-level)

API activity and security events are logged centrally (CloudTrail organisation trail, application audit events), with log file validation and restricted, immutable storage. **Verify:** Look for CloudTrail and audit log configuration. It may be managed at organisation level, so confirm. **Fix:** Enable an organisation CloudTrail with log file validation into a locked-down log archive account with Object Lock.

Maps to: owasp-asvs V16.3, V16.4; owasp-top10 A09:2025; cis-controls 8.2, 8.9; cis-aws Logging; ncsc-caf C1; nist-csf DE.CM; dora Art.10; pci-dss Req.10.2; iso27001 A.8.15; iso25010 Maintainability

### NM-OBS-002 No secrets or personal data in logs (high, design-level)

Logs exclude credentials, tokens, card data and unnecessary personal data, or mask them. **Verify:** Search logging calls for sensitive field names. **Fix:** Remove or mask sensitive fields with a logging filter and add a test that fails if they appear.

Maps to: owasp-asvs V16.2, V14.2; owasp-top10 A09:2025; nist-csf PR.DS; uk-gdpr Art.5(1)(c), Art.32; pci-dss Req.3.3; iso27001 A.8.11, A.8.15; iso25010 Maintainability

### NM-OBS-003 Actionable alerting with owners (medium, design-level)

Security and availability signals raise alerts routed to a named owner, not just logs. **Verify:** Look for alarm resources and alert routing (CloudWatch alarms, EventBridge rules, GuardDuty findings to on-call). **Fix:** Define alarms on SLO burn, errors, saturation and security findings, and route them to on-call.

Maps to: owasp-top10 A09:2025; cis-controls 8; cis-aws Monitoring; ncsc-caf C1, C2; nist-csf DE.AE, DE.CM; dora Art.10; pci-dss Req.10.4; iso27001 A.8.16; iso25010 Maintainability

### NM-OBS-004 Metrics, traces and structured logs per service (medium, design-level)

Each service emits structured logs, metrics and distributed traces with correlation IDs (OpenTelemetry or X-Ray). **Verify:** Look for OpenTelemetry, X-Ray, Powertools or equivalent instrumentation. **Fix:** Adopt OpenTelemetry (or Powertools for Lambda) with trace context propagation and structured JSON logs.

Maps to: ncsc-caf C1; nist-csf DE.CM; pra-opres SS1/21:Mapping; iso27001 A.8.16; iso25010 Maintainability

### NM-OBS-005 Defined log retention (medium, design-level)

Log groups have explicit retention aligned to legal and regulatory minimums (e.g. at least 12 months for PCI audit logs) and data-protection maximums. **Verify:** Check log group resources for a retention setting. **Fix:** Set retention_in_days on every log group and archive long-term audit logs to an immutable store.

Maps to: cis-controls 8.10; ncsc-caf C1; uk-gdpr Art.5(1)(e); pci-dss Req.10.5; iso27001 A.8.15; iso25010 Maintainability

## Operability, change and incidents

### NM-OPS-001 Runbooks and on-call ownership (medium, design-level)

Each service has a named owner, an on-call rota and runbooks for its likely failures. **Verify:** Look for runbooks, playbooks, CODEOWNERS and on-call references. **Fix:** Write runbooks for the top failure modes and link them from alerts.

Maps to: ncsc-caf D1; nist-csf RS.MA; dora Art.11, Art.17; pci-dss Req.12.10; iso27001 A.5.24, A.5.26; iso25010 Reliability

### NM-OPS-002 Incident classification and regulatory reporting path (high, design-level)

Incidents are classified against regulatory thresholds, with a path to report to the PRA/FCA (new regime from 18 March 2027), the ICO (personal data breaches, 72 hours) and, where in scope, EU authorities under DORA. **Verify:** Look for incident severity definitions and reporting obligations in the incident process. **Fix:** Add regulatory thresholds and reporting steps (PRA/FCA operational incident report, ICO breach notification, DORA major incident) to the incident process.

Maps to: ncsc-caf D1; nist-csf RS.CO; uk-gdpr Art.33, Art.34; pra-opres SS1/26:IncidentReporting; fca-sysc PS26/2; dora Art.17, Art.19; pci-dss Req.12.10; iso27001 A.5.24, A.5.26; iso25010 Reliability

### NM-OPS-003 Controlled change through pipelines and review (medium, design-level)

All changes go through version control, peer review and an automated pipeline. Environments are separated. **Verify:** Check for CI/CD configuration and code ownership. **Fix:** Add a pipeline with required reviews (CODEOWNERS plus branch protection) and promotion between environments.

Maps to: cis-controls 16; nist-csf PR.PS; dora Art.9; pci-dss Req.6.5; iso27001 A.8.32, A.8.31; iso25010 Reliability

### NM-OPS-004 Infrastructure as code (low, design-level)

Infrastructure is defined as code and deployed by pipeline, with drift detection. **Verify:** Look for Terraform, CloudFormation, CDK or similar. **Fix:** Codify the infrastructure and enable drift detection.

Maps to: cis-controls 4; nist-csf PR.PS; iso27001 A.8.9; iso25010 Reliability

### NM-OPS-005 Vulnerability disclosure route (low)

There is a published way to report vulnerabilities (SECURITY.md or security.txt). **Verify:** Look for SECURITY.md or .well-known/security.txt. **Fix:** Add SECURITY.md with a contact and response expectations.

Maps to: nist-csf RS.MA; iso27001 A.6.8; iso25010 Reliability

## Maintainability and engineering hygiene

### NM-MAINT-001 Automated tests in CI (medium)

Automated tests exist and run on every change. **Verify:** Look for test files and a test step in CI. **Fix:** Add unit and integration tests and run them on every pull request.

Maps to: iso27001 A.8.29; iso25010 Maintainability

### NM-MAINT-002 SAST and secret scanning in CI (high)

Static analysis and secret scanning run on every change and block on high-severity findings. **Verify:** Look for CodeQL, Semgrep, Sonar, Bandit, Checkov, tfsec, gitleaks or TruffleHog in pipelines. **Fix:** Add Semgrep or CodeQL plus gitleaks to CI, and IaC scanning with Checkov or Trivy config.

Maps to: owasp-asvs V15.1; cis-controls 16.12; nist-csf PR.PS; pci-dss Req.6.2; iso27001 A.8.29, A.8.28; iso25010 Maintainability

### NM-MAINT-003 Architecture decisions recorded (low, design-level)

Significant design decisions are recorded (ADRs) and the design document is current. **Verify:** Look for ADRs or a design document. **Fix:** Start an ADR log (docs/adr) and record decisions as they are made.

Maps to: ncsc-caf B4.a; iso27001 A.8.27; iso25010 Maintainability

### NM-MAINT-004 Supported runtimes only (medium)

Languages, runtimes and base images are vendor-supported (not end-of-life). **Verify:** Check Lambda runtimes, Dockerfile base images and engine versions. **Fix:** Upgrade to a supported runtime (e.g. python3.12+, nodejs22.x+) and track EOL dates.

Maps to: owasp-top10 A03:2025; cis-controls 2.2; ncsc-caf B4; cyber-essentials CE-SUM; pci-dss Req.6.3; iso27001 A.8.8; iso25010 Maintainability

## Supply chain and third parties

### NM-SUP-001 Dependency lockfiles committed (medium)

Every package manifest has a committed lockfile, so builds are reproducible. **Verify:** Check each manifest directory for its lockfile. **Fix:** Commit the lockfile and use frozen installs in CI (npm ci, pip install --require-hashes, uv sync --frozen).

Maps to: owasp-asvs V15.2; owasp-top10 A03:2025; cis-controls 16.4; nist-csf GV.SC; pci-dss Req.6.3; iso27001 A.5.21; iso25010 Security

### NM-SUP-002 Automated dependency and image vulnerability scanning (high, design-level)

Dependencies and images are scanned for known vulnerabilities on every change and on a schedule, with a patching SLA. **Verify:** Look for Dependabot, Renovate, Trivy, Grype, OSV-Scanner, Snyk, npm audit or pip-audit in repo config and pipelines. **Fix:** Enable Dependabot or Renovate and add a scanner step (e.g. Trivy or OSV-Scanner) that fails on critical findings.

Maps to: owasp-asvs V15.2; owasp-top10 A03:2025; cis-controls 7, 16; cyber-essentials CE-SUM; nist-csf ID.RA; dora Art.9; pci-dss Req.6.3, Req.11.3; iso27001 A.8.8; iso25010 Security

### NM-SUP-003 SBOM produced for releases (low)

Each release produces a software bill of materials (CycloneDX or SPDX). **Verify:** Look for SBOM generation (syft, cyclonedx, spdx) in pipelines. **Fix:** Generate a CycloneDX SBOM in the release pipeline and store it with the artefact.

Maps to: owasp-top10 A03:2025; cis-controls 16.4; nist-csf GV.SC; pci-dss Req.6.3; iso27001 A.5.21; iso25010 Security

### NM-SUP-004 Material third parties registered with exit plans (high, design-level)

Cloud and other material third-party services are assessed for materiality, recorded in the outsourcing/third-party register, and have tested exit and substitution plans. **Verify:** Look for a third-party register entry, materiality assessment and exit plan covering the cloud provider and key SaaS. **Fix:** Record the arrangement in the register, document stressed and non-stressed exit options with timelines, and test them.

Maps to: cis-controls 15; ncsc-caf A4; nist-csf GV.SC; uk-gdpr Art.28; pra-outsourcing SS2/21:Materiality, SS2/21:Register, SS2/21:ExitPlanning; fca-sysc SYSC 8, PS26/2; dora Art.28, Art.30; iso27001 A.5.19, A.5.23; iso25010 Security

### NM-SUP-005 Pipeline integrity (medium)

CI/CD uses pinned (SHA) third-party actions, least-privilege tokens, protected branches and reviewed changes. No pull_request_target with untrusted checkout. **Verify:** Check workflow files for unpinned actions, broad permissions and dangerous triggers. **Fix:** Pin actions to full commit SHAs, set permissions: read-all by default, require reviews via branch protection, and use OIDC for cloud credentials.

Maps to: owasp-asvs V15.2; owasp-top10 A08:2025; cis-controls 16; nist-csf PR.PS; dora Art.9; pci-dss Req.6.5; iso27001 A.8.32, A.8.4; iso25010 Security

## Payments data

### NM-PAY-001 Card data scoped out or protected (critical, design-level)

Primary account numbers are tokenised or never touched. Sensitive authentication data (CVV, PIN, track data) is never stored. The cardholder data environment is minimised. **Verify:** Search code, fixtures and logs for card numbers and CVV fields, and confirm the payment flow uses hosted fields or tokenisation. **Fix:** Use the PSP's hosted fields or tokenisation so PANs never reach your systems, and remove stored SAD.

Maps to: uk-gdpr Art.5(1)(c); pci-dss Req.3.2, Req.3.3, Req.3.5; iso27001 A.8.11; iso25010 Security

## AI and agent risk

### NM-AI-001 AI models inventoried and risk-tiered (medium, design-level)

Models and AI components (including third-party LLMs) are in the model inventory with a risk tier, owner and intended use. **Verify:** Look for a model inventory entry, tiering and ownership. **Fix:** Register each model use in the model inventory with tier, owner, limitations and validation plan.

Maps to: nist-csf ID.AM; pra-model-risk SS1/23:P1, SS1/23:P2; iso27001 A.5.9; iso25010 Safety

### NM-AI-002 Prompt injection and output handling (high, design-level)

LLM features treat model input and output as untrusted: untrusted content is separated from instructions, and outputs are validated before use in queries, code, HTML or tool calls. **Verify:** Review prompt construction, retrieval sources and how model output is consumed. **Fix:** Separate system instructions from untrusted content, validate and encode outputs, and never pass raw output to interpreters.

Maps to: owasp-top10 A05:2025; owasp-llm LLM01:2025, LLM05:2025; iso25010 Safety

### NM-AI-003 Least-privilege agents with human approval (high, design-level)

AI agents hold only the permissions their task needs, use scoped short-lived credentials, and require human approval for consequential or irreversible actions. **Verify:** Review the agent's tools, IAM role and approval gates. **Fix:** Scope agent roles to specific actions, broker credentials at runtime, and add approval steps for payments, deletions and customer-affecting actions.

Maps to: owasp-top10 A01:2025; owasp-llm LLM06:2025; cis-controls 6; pra-model-risk SS1/23:P5; iso25010 Safety

### NM-AI-004 Model validation and monitoring (medium, design-level)

Model behaviour is validated before use, proportionate to tier, and monitored in production for drift, errors and harmful output. **Verify:** Look for evaluation results, independent validation and production monitoring. **Fix:** Add evaluation suites, independent review for higher tiers, and production monitoring with thresholds.

Maps to: owasp-llm LLM09:2025; pra-model-risk SS1/23:P3, SS1/23:P4; iso25010 Safety

## Accessibility

### NM-ACC-001 Accessibility target and automated checks (medium, design-level)

User interfaces target WCAG 2.2 AA, with automated accessibility checks in CI and periodic manual testing. **Verify:** Look for an accessibility statement or target and axe, pa11y or Lighthouse checks. **Fix:** Add axe-core or pa11y to CI and record a WCAG 2.2 AA target and test results.

Maps to: iso25010 Interaction capability; wcag22 Level AA

## Cost and ownership

### NM-COST-001 Resources tagged for ownership and classification (low, design-level)

Resources carry owner, cost centre, environment and data-classification tags. **Verify:** Check for provider default tags or tags on resources. **Fix:** Set provider default_tags with owner, cost-centre, environment and data-classification.

Maps to: cis-controls 1; nist-csf ID.AM; iso27001 A.5.9; iso25010 Performance efficiency

### NM-COST-002 Budgets and cost anomaly alerts (low, design-level)

Budgets and cost anomaly detection alert the owning team. **Verify:** Look for budget or anomaly-monitor resources. **Fix:** Add AWS Budgets and Cost Anomaly Detection monitors routed to the owning team.

Maps to: iso25010 Performance efficiency
