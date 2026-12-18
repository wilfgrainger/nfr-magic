# Contributing

Thanks for helping. The most valuable contributions are, in order:

1. **Mapping reviews.** Check a standard pack's mappings in `nfr_magic/data/provenance.json` against your professional knowledge. Change `relationship` if needed, add a `rationale` in your own words, and set `status: reviewed`, `reviewer` (name or handle, plus role) and `reviewed` (date) in a pull request.
2. **Corpus cases.** Add a deliberately flawed or deliberately compliant fixture to `corpus/` with its expected results in `corpus/expected.json`. Traps are welcome: code that looks wrong but is compliant, and the reverse.
3. **Detectors.** Add a `det_<name>(ctx)` function in `nfr_magic/detectors.py` that returns `Hit` objects, wire it to a check in the catalogue, and add a corpus case that proves it.
4. **Scanner importers.** Add rule-ID or keyword mappings in `nfr_magic/importers.py`.

## Rules

- **Standard library only.** No runtime dependencies.
- **Never paste text from ISO, CIS, PCI SSC, NCSC or regulators.** Use identifiers and your own short description.
- **Run the checks before opening a pull request:**
  - `python -m nfr_magic validate`
  - `python -m unittest discover -s tests`
  - `python -m nfr_magic bench`
- One check, one reason, one fix.

## Development

```bash
python -m nfr_magic ci examples/sample --out /tmp/out
open /tmp/out/report.html
```
