# Life Makeover SEA Analyzer

This build adds support for the SEA `data.png` catalog container while
preserving the existing Compact/MPPC protocol implementation.

## Verified SEA catalog

- Catalog layout: `sea-en-discovered`
- Fashion records: 9,701
- Suite records: 969
- Matched suite relations: 6,683
- Unmatched suite items: 0

The parser discovers the localized Fashion/FashionSuite table pairs and selects
the English pair. CN parsing remains the first path, so the existing behavior is
unchanged for the original package layout.

SEA reports are bound to their exact catalog SHA-256 and fashion count before a
WeChat import is generated. Existing pool mappings were cross-checked against
2,040 referenced fashion IDs and 201 suite memberships. Incomplete streams and
ambiguous draw snapshots continue to fail closed.

## Start

Install the dependencies from `YKARequirements.txt`, then run
`python YKAApp.py`. Captures and reports remain under
`%LOCALAPPDATA%\YKAAuto`; raw PCAP files are not uploaded by the application.
