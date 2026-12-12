# YKA Signed Remote Configuration

## Stable Entry

The desktop client reads the same public `config/latest.json` and
`config/YKAC1Dictionary.json` as YKAPhone. The second filename is historical.
It carries the signed C2 dictionary with schema 2. The outer configuration
uses schema 1. Both its compact catalog and registry use schema 2.

The client checks in the background at startup and on focus after at least
ten minutes. The settings page permits an immediate check. Each object has
its own ETag. A 304 response must correspond to the last committed bytes
for that object and origin. Capture and analysis keep their initial snapshot.

## Fallback Order

1. The verified current pair.
2. The previous verified pair if it is still valid and compatible with the bundled content.
3. The packaged pair, including when the network is unavailable.

If no trusted pair can be loaded, the GUI refuses a new export from capture.
No request carries account, capture, report or export data.

## Bundle Schema

`latest.json` is one signed JSON object containing:

- `schema_version`
- monotonically increasing `config_version`
- `config_id`
- UTC `issued_at` and `expires_at`
- `min_shell_version`
- `target_package`
- `game_version_range`
- canonical SHA-256 values for all four embedded sections
- `compatibility_profiles`
- `compact_catalog`
- `compact_registry`
- `pool_catalog`
- RSA signature metadata

The signature is RSA-3072 PKCS#1 v1.5 with SHA-256 over deterministic JSON
bytes: UTF-8, object keys sorted recursively, no insignificant whitespace, and
`signature` removed from the signed root object. JSON numbers retain their
parsed numeric representation, including a fractional suffix such as `.0`.

## Activation Rules

- Both clients embed the same public key and reject unknown key IDs or
  algorithms.
- All metadata, section hashes, schemas, target package, catalog binding,
  timestamps, and minimum shell version must pass before activation.
- Configuration and dictionary versions cannot decrease. A new dictionary must
  preserve previously accepted catalogs. The configuration selects the catalog
  that the dictionary must contain. Every registry hash must match.
- The client writes both files to the inactive slot and checks the bytes on disk.
  Replacing `pair-state.json` activates the pair. A partially written slot never
  becomes the active pair. Cached pairs are verified again when opened.
- The wire selects its own catalog for decoding. New exports use the signed
  dictionary's supported format and the configuration's selected catalog.
- Remote configuration cannot change memory limits, export completeness gates,
  account binding, canonical JSON verification, or unknown-data semantics.

## Updating the packaged content

Run `python Packaging/YKASyncContent.py --check` with the phone repository
available. Use `--sync` to import an already signed release. A trust root change
requires a separate software release. This workflow does not use signing keys.
