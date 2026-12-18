# UK financial services context

Use this when the `uk-fs-reg`, `privacy` or `ai` packs are selected. It explains what each regulatory check is looking for. It is orientation, not legal advice: the firm's compliance function owns interpretation.

## Operational resilience (`pra-opres`, `fca-sysc`)

- **Rules:** the PRA Rulebook Operational Resilience Part and SS1/21 for PRA-regulated firms, and FCA SYSC 15A for FCA-regulated firms.
- **What firms must do:**
  - identify important business services (IBS)
  - set an impact tolerance for each
  - map the people, processes, technology, facilities and third parties behind each IBS
  - run severe-but-plausible scenario testing
  - keep a self-assessment
- **Deadline:** firms had to be able to stay within impact tolerances by 31 March 2025.
- **What a system review should find:**
  - which IBS the system supports (NM-RES-001)
  - RTO/RPO that fit inside the tolerance (NM-RES-002)
  - architecture that can meet them (NM-RES-003, NM-RES-004)
  - test evidence (NM-RES-005)
- **Incident reporting (`SS1/26:IncidentReporting`, `PS26/2`):** a single FCA, PRA and Bank of England regime for operational incidents and material third-party arrangements applies from **18 March 2027** (PRA PS7/26 with SS1/26; FCA PS26/2 with FG26/3 and FG26/4). It uses one report updated through initial, intermediate and final phases, with the final update within 30 working days. Incident processes should classify against the regime's thresholds (NM-OPS-002).

## Outsourcing and third parties (`pra-outsourcing`, `fca-sysc`)

- **PRA SS2/21** (as updated in March 2026 by PS7/26) covers outsourcing and third-party risk management. It now applies the same oversight to material third-party arrangements as to material outsourcing.
- **FCA:** SYSC 8 for outsourcing, plus FG16/5 for cloud outsourcing.
- **Expectations:**
  - materiality assessment
  - entry in the outsourcing and third-party register
  - contractual rights (audit, access, data location)
  - data security
  - business continuity
  - documented and tested **exit plans**, both stressed and non-stressed (NM-SUP-004)
  - concentration risk (NM-RES-008)
- **Critical third parties:** under the UK critical third parties regime (PRA SS6/24, FCA PS24/16), HM Treasury can designate providers, and cloud providers have been designated. Designation does not move the firm's own resilience and outsourcing obligations onto the provider.

## Model risk (`pra-model-risk`)

- **SS1/23** sets five principles:
  1. model identification and risk-based classification
  2. governance
  3. development, implementation and use
  4. independent validation
  5. risk mitigants
- **Scope:** formally it applies to UK banks and building societies with approval to use internal models for regulatory capital. Other firms commonly adopt it as good practice.
- **AI:** treat AI and LLM components as models. Inventory and tier them (NM-AI-001), validate and monitor them (NM-AI-004), and add mitigants such as human approval and limits (NM-AI-003).

## Data protection (`uk-gdpr`)

- **Law:** UK GDPR and the Data Protection Act 2018, as amended by the Data (Use and Access) Act 2025, whose provisions are commencing in stages. Check current ICO guidance for commenced changes.
- **Articles most relevant to system design:**
  - Art. 5 principles, including minimisation (5(1)(c)), storage limitation (5(1)(e)) and security (5(1)(f))
  - Art. 25 data protection by design
  - Art. 30 records of processing
  - Art. 32 security of processing
  - Arts. 33–34 breach notification (to the ICO within 72 hours where required)
  - Art. 35 DPIA
  - Chapter V international transfers (cited as Art.44)

## DORA (`dora`)

- **Scope:** Regulation (EU) 2022/2554 has applied since 17 January 2025 to EU financial entities. It is relevant to UK groups with EU-regulated subsidiaries or operations. For a purely UK firm, mark `dora` mappings as context only and say so.
- **Articles cited:**
  - Art. 5–6 governance and ICT risk framework
  - Art. 8 identification
  - Art. 9 protection and prevention
  - Art. 10 detection
  - Art. 11 response and recovery
  - Art. 12 backup
  - Art. 17 and 19 incident management and reporting
  - Art. 24–25 resilience testing
  - Art. 28–30 ICT third-party risk, concentration and contracts

## Security frameworks commonly expected

- **NCSC CAF 4.0** (August 2025). Not mandatory for most FS firms, but widely used as an outcome framework, and it maps cleanly to resilience thinking.
- **Cyber Essentials v3.3** (from 27 April 2026). Often a supply-chain requirement. MFA is now required for cloud services that offer it.
- **PCI DSS 4.0.1.** Applies wherever card data is stored, processed or transmitted. Scope reduction through tokenisation or hosted fields is the main lever (NM-PAY-001).
- **ISO/IEC 27001:2022 Annex A.** The control set most auditors will ask about.

## Severity in FS context

Raise severity when a gap touches:

- an important business service
- customer money movement
- authentication to customer accounts
- personal data at scale
- a material third party with no exit plan
