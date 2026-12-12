# C1 Standalone Dictionary Contract

## Scope

`YKAC1Dictionary.json` is the only data file required to parse a C1 wire. It is
independent from the game protocol configuration, pool catalog, compact
registry, network state, and currently active game version.

The dictionary is one UTF-8 JSON file with no BOM and no external file
references. It inlines every immutable compact catalog needed for historical
C1 decoding.

## Signed root

The root has exactly these fields:

```text
schema_version
dictionary_version
dictionary_id
issued_at
payload_sha256
payload
signature
```

`dictionary_version` is positive and monotonically increasing.
`dictionary_id` is immutable. A dictionary has no expiry because historical
C1 wires must remain decodable offline.

`payload_sha256` is the uppercase SHA-256 of canonical `payload`. Canonical JSON
uses Unicode code-point key ordering, UTF-8, no insignificant whitespace, and
the shortest valid JSON number representation.

The RSA signature covers:

```text
ASCII("YKA-C1-DICTIONARY-V1") || 0x00 || canonical(unsigned_root)
```

`unsigned_root` is the complete root except for `signature`. The trusted public
key comes from the shell trust asset, never from the dictionary.

## Payload

The payload has exactly these fields:

```text
format
active_catalog_id
wire_contract
codec_contracts
catalogs
```

`format` is `YKA-C1-DICTIONARY`. `catalogs` is an ascending array of complete
compact catalog objects. Every catalog verifies its own `content_sha256`; the
array order, object `catalog_id`, and content hash must agree.

`active_catalog_id` chooses the catalog for new encoding only. Decoding always
reads the eight-digit BCD catalog ID from the wire and resolves that exact
immutable snapshot. An unknown or invalid ID is an error; the parser never
falls back to the active or latest catalog.

## Codec contracts

The current signed dictionary must assert exactly the frozen codec 0 through 4
contracts. A four-contract D1 dictionary is rejected rather than migrated or
silently downgraded. These are compile-time contracts, not remotely
configurable behavior:

```text
0 C1-H1-S-v1
1 C1-H1-SB-v1
2 C1-H1-SD-v1
3 C1-H1-SDB-v1
4 C1-D2-OE-v1
```

The complete codec 4 grammar is frozen in `C1_CODEC4_SPEC.md`. Dictionary
metadata identifies supported compiled behavior but must never alter codec
semantics.

The Ver1.2 built-in dictionary is version `2`, ID
`20260725T160630Z-v00000002`, payload SHA-256
`DF49AC90885B107507F1526205E2DB33E9069B8FB56381F994D49AB6E525EDD6`,
and file SHA-256
`63C7E89DBB1D6B48E0744A36EDE9E39C7A7DEA1C9034E7D313015763D4ABA1B6`.

## Activation

The C1 dictionary uses its own `current -> previous -> builtin` atomic store.
It is downloaded and verified separately from the general game configuration.
A general configuration may reference a dictionary ID, version, payload hash,
and active catalog, but must not embed the dictionary.

When an update is incomplete or invalid, the previous verified pairing remains
active. A C1-only failure must not disable capture, raw JSON export, or J1.

Ver1.2 is a development-contract reset: capture metadata is accepted only as
schema 2 with `authentication_frame_types` as a non-empty unique array. The
former singular field and schema-1 metadata are rejected rather than migrated.
