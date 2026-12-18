# Governance

nfr-magic is maintained by its founding maintainer (@wilfgrainger), who is seeking a second maintainer.

## Decisions

- Code changes need one maintainer approval and green CI, including `nfr-magic validate` and the nfr-goat benchmark.
- **Mapping changes** (a check's control IDs, relationship or rationale) need a provenance record (`nfr_magic/data/provenance.json`) and a review by someone other than the author. A mapping becomes `reviewed` only when a named practitioner signs it off in the pull request.
- New standard packs need: the issuing body and version, a licence note saying what may be reproduced (usually identifiers only), and at least one reviewer with working knowledge of the standard.

## Standards versions

Each pack records its version. When a standard is updated (Cyber Essentials every April, CIS Benchmarks often, OWASP Top 10 roughly every four years), the change goes in `CHANGELOG.md` with the IDs added, removed or renumbered.

## Independence

nfr-magic is a personal open-source project. It is not affiliated with, or endorsed by, any employer, regulator or standards body.
