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
| `verify_claims` | generated claim sets (any shape, under the keys the crate reads) and request contexts | the contract between `check_well_formed` and `verify_claims`: `check_well_formed` fails only with `MalformedClaim`, `UnsupportedVersion` or `InvalidOptions`; when it fails, so does `verify_claims`; when it passes, `verify_claims` doesn't find the token malformed; and `refuse_unchecked_claims` never accepts a token the same options without it refuse, and keeps that contract |
| `catu_uri` | arbitrary request URIs (and `cath` header values) against fixed `catu` claims covering every component and match type | the same URI gets the same result twice |
| `moqt_claim` | `MoqtClaim::from_cbor` on generated CBOR, then `permits` and `matches_name` | a claim that parses survives `to_cbor` unchanged, and permits the same requests after it |

`src/lib.rs` generates the CBOR for `verify_claims` and `moqt_claim`. Its
keys and values come mostly from the labels the crate acts on (claim keys,
URI components, match types, tags), so inputs reach the claim checks rather
than stopping in the CBOR decoder. For `catgeocoord`, `catgeoalt`,
`geohash`, `cattpk` and `catnetprint`, whose shapes random values rarely
hit, it mostly generates that shape: coordinates at and beyond their
ranges, values that aren't finite, geohashes holding those coordinates and
ones past the 18 characters a location is encoded to, two fixed P-256 keys
that the client certificate chains in the options are drawn from too, and a
few fingerprint types and values, differing in case, that the client's
fingerprints are drawn from.

CI builds every target on each change. The fuzzing runs daily in
`.github/workflows/fuzz.yml`: each target for 15 minutes, in parallel, with
its corpus kept in the Actions cache between runs and minimized after each.
Run it by hand from the Actions tab (Fuzz, Run workflow), with the number of
seconds per target, for example before tagging a release.

A crash fails that target's job and uploads the input as the artifact
`fuzz-crash-<target>`. Locally, a crash leaves it in `artifacts/<target>/`.
Reproduce it with `cargo +nightly fuzz run <target> <file>`.
