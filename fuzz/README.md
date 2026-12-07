# Fuzz targets

Built with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which needs
nightly Rust:

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run verify_claims              # until stopped
cargo +nightly fuzz run verify_claims -- -max_total_time=600
```

| Target | What it fuzzes | What it checks besides panics |
|---|---|---|
| `decode_token` | `Token::from_bytes` on raw bytes, then `to_bytes` and `verify_claims` | |
| `verify_claims` | generated claim sets (any shape, under the keys the crate reads) and request contexts | the contract between `check_well_formed` and `verify_claims`: `check_well_formed` fails only with `MalformedClaim`, `UnsupportedVersion` or `InvalidOptions`; when it fails, so does `verify_claims`; when it passes, `verify_claims` doesn't find the token malformed |
| `catu_uri` | arbitrary request URIs (and `cath` header values) against fixed `catu` claims covering every component and match type | the same URI gets the same result twice |
| `moqt_claim` | `MoqtClaim::from_cbor` on generated CBOR, then `permits` and `matches_name` | a claim that parses survives `to_cbor` unchanged, and permits the same requests after it |

`src/lib.rs` generates the CBOR for `verify_claims` and `moqt_claim`. Its
keys and values come mostly from the labels the crate acts on (claim keys,
URI components, match types, tags), so inputs reach the claim checks rather
than stopping in the CBOR decoder.

CI builds every target and runs each for 30 seconds. A crash leaves the input
in `artifacts/<target>/`; reproduce it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`.
