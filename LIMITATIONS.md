# What nfr-magic does not prove

nfr-magic produces an **automated, evidence-linked advisory review**. It is not a certification, attestation, audit opinion or legal advice. Read its output with these limits in mind.

- **A pass is not compliance.** A pass means the cited evidence meets the check's requirement. It does not mean the control is operating effectively over time, or that every instance across your estate is covered.
- **Mappings are the maintainers' judgement.** Each mapping records its relationship (direct, partial or related) and its review status. Most start as `proposed`. The coverage percentages measure mapped checks, not whole standards.
- **Standards are referenced, not reproduced.** For ISO, CIS, PCI, NCSC and regulator material, consult the issuing body's text. The titles shown are nfr-magic's own short descriptions.
- **Detectors are heuristics.** They read Terraform, CloudFormation/CDK output, code and documents statically. They do not see runtime configuration, organisation-level controls, or anything outside the reviewed folder. Published precision and recall (see `BENCHMARK.md`) apply to the nfr-goat corpus, not to your systems.
- **Agent verdicts are judgements.** Every agent verdict must cite evidence that the tool checks exists. Agents can still be wrong about what the evidence means. Low-confidence and abstained items need a human.
- **Design reviews depend on the document.** A design review sees only what the document says. Silence is reported as a gap, but it may reflect an incomplete document rather than a missing control.
- **Regulatory content is orientation.** PRA, FCA and DORA mappings help you find relevant expectations. They do not determine whether your firm meets them. Your compliance function owns that judgement.
- **Not covered:** runtime testing, penetration testing, people and physical controls, and contractual review of third parties.
