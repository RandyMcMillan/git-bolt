# `git-bolt` v4.1.0-r2 — Partition p1-index-core

**Review scope:** Non-security functional correctness, wire-format conformance, and regression-test correctness in the supplied source.

I can review those aspects, but I can’t conduct vulnerability discovery against the release candidate or provide adversarial triggers for security bypasses. The findings below are limited to ordinary specification-conformance and test-correctness issues.

**Review method:** Static examination of the supplied source. No repository checkout, compilation, or test execution was performed.

## P1-C01 — Ambiguous-prefix regression test does not exercise ambiguity

**Severity:** Low  
**Location:** `src/index.rs` — `tests::gbix_unified_roundtrip_merging_forward_compat_and_golden_bytes`

### Offending code

```rust
let d1 = mk_dig(0xab, 0x10, 0x22);
let d2 = mk_dig(0xab, 0x10, 0x99);
```

```rust
// Ambiguous H3 prefix returns raw 32-byte digests for both d1 and d2.
let q_h3_ambig = IndexQuery::parse("blake3-v3:ab100000").unwrap();
assert_eq!(
    lookup_shard(&raw, fmt, &q_h3_ambig).unwrap(),
    ShardLookup::NotFound
);
let q_h3_ambig2 =
    IndexQuery::parse(&format!("blake3-v3:{}", &to_hex(&d1)[..8]))
        .unwrap();
assert_eq!(
    lookup_shard(&raw, fmt, &q_h3_ambig2).unwrap(),
    ShardLookup::Found { digest: d1, oids: vec![o1] }
);
```

### Concrete failure mode

The fixture produces the following digest prefixes:

| Digest | First eight hexadecimal characters |
|---|---|
| `d1` | `ab102200` |
| `d2` | `ab109900` |

Consequently:

1. `ab100000` matches neither digest.
2. `ab102200` matches only `d1`.
3. Neither assertion exercises `ShardLookup::Ambiguous`.
4. The test passes without establishing the ambiguity behavior described by its comment.

This is a concrete regression-test defect, not evidence that the production ambiguity implementation is incorrect.

### Minimal defensive fix

Retain the existing assertions as separate `NotFound` and single-match cases, and add an actual ambiguous-prefix fixture inside the existing object-format loop:

```rust
let mut d4 = d1;
d4[31] ^= 0x01;

let ambiguous_raw = encode_shard(
    fmt,
    0xab,
    &[
        IndexRow {
            digest: d1,
            oid: o1,
            kinds: KIND_H3,
        },
        IndexRow {
            digest: d4,
            oid: o2,
            kinds: KIND_H3,
        },
    ],
)
.unwrap();

let query = IndexQuery::parse(
    &format!("blake3-v3:{}", &to_hex(&d1)[..8]),
)
.unwrap();

let mut expected = vec![d1, d4];
expected.sort_unstable();

assert_eq!(
    lookup_shard(&ambiguous_raw, fmt, &query).unwrap(),
    ShardLookup::Ambiguous(expected),
);
```

This establishes the documented result variant, complete digest representation, and deterministic ordering for both SHA-1 and SHA-256 repositories.

## P1-C02 — Forward-compatible extension names are subject to unnecessary UTF-8 validation

**Severity:** Low  
**Location:** `src/index.rs` — `parse_index_tree`

### Offending code

```rust
let text = std::str::from_utf8(raw)
    .map_err(|_| BoltError::policy("non-UTF-8 index tree listing"))?;
let mut shards = BTreeMap::new();
for line in text.lines() {
    let Some((meta, name)) = line.split_once('\t') else {
        return Err(BoltError::policy("malformed index ls-tree line"));
    };
    if name.len() != 2 || !is_lower_hex(name) {
        continue;
    }
```

### Concrete failure mode

The supplied GBIX v1 specification requires readers to ignore non-`<00..ff>` extension entries.

Git pathnames are byte sequences, however, and are not universally required to be UTF-8. A legitimate extension pathname using a legacy filesystem encoding can therefore be outside UTF-8 while remaining an ordinary Git pathname.

At the parser boundary, the implementation validates the entire listing as UTF-8 before determining which entries belong to GBIX v1. Consequently, the parser's acceptance criteria are stricter than the stated extension-name contract.

Whether this manifests through the CLI also depends on Git's pathname quoting configuration and the command setup in the omitted `src/git.rs`.

### Minimal defensive fix

Use NUL-delimited `git ls-tree -z` output consistently and parse pathname fields as byte slices. Perform ASCII/UTF-8 conversion only after identifying a recognized two-character lowercase hexadecimal shard name.

The relevant classification should have the following structure:

```rust
if name.len() != 2
    || !name.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
{
    continue;
}

let name = std::str::from_utf8(name)
    .expect("validated ASCII hexadecimal shard name");
```

Keep the existing mode, object-type, OID-format, and uniqueness validation for recognized shard entries. Add a parser-level regression test covering an ordinary non-UTF-8 extension pathname alongside a valid GBIX shard.

---

## Review summary

| ID | Severity | Category |
|---|---|---|
| P1-C01 | Low | Ambiguity regression-test correctness |
| P1-C02 | Low | Forward-compatible pathname parsing |

**Verdict:** Two non-security correctness/conformance findings in the supplied partition. A `PASS` declaration is therefore inappropriate.

Cross-file conformance with `SPEC.md`, `src/main.rs`, `tests/index.rs`, and `tools/controls.py` remains unassessed because their contents were not supplied. This review does not constitute security clearance or release approval.