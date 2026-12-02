# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Media over QUIC (MoQ)** support for draft-ietf-moq-c4m-02 (only -02;
  claims in draft -01's array form are rejected):
  - The `moqt` module with typed `MoqtClaim` / `MoqtScope` / `BinMatch` scopes,
    `MoqtAction` codes (SETUP = 1 through SUBSCRIBE_TRACKS = 9), and
    `MoqtRequest`. The claim is encoded as a map, `{0: [scopes...]}`. Parsing
    is strict, and any other map key is rejected. Matching is bytewise against
    Full Track Names.
  - `TokenBuilder::moqt` and `TokenBuilder::moqt_reval`.
  - `MoqtScope::matches_name`, the action-independent name matcher that
    `permits` uses, for re-checking namespaces and tracks against a scope.
    Permitting a namespace action doesn't limit what it delivers, so relays
    must filter each delivered namespace or track with it.
  - `MoqtAction::target`, which returns a `MoqtTarget` (session, namespace,
    or track): the parts of a scope that apply to the action.
  - `MoqtRevalidation`, the recipient's `moqt-reval` policy, and
    `parse_moqt_reval`, which reads a `moqt-reval` value.
  - `Token::moqt_claim` and `Token::moqt_reval`.
  - `VerificationOptions::{verify_moqt, moqt_request, moqt_revalidation,
    moqt_claim_labels}`. `MoqtClaimLabels` overrides the provisional claim
    labels, and `Token::moqt_claim_at` / `moqt_reval_at` read a claim at any
    label.
    With `verify_moqt`, tokens without a `moqt` claim are denied.
  - `VerificationOptions::moqt_dpop_verified`. With `verify_moqt`, tokens with
    a `cnf` claim are denied unless the caller confirms it has verified the
    DPoP proof.
  - With `verify_moqt`, tokens with `catreplay` 1 (single connection) must
    carry `cti` and `exp`.
  - New errors `Error::InvalidMoqtClaim`, `Error::MoqtNotAuthorized`,
    `Error::MoqtRevalidationUnsupported`, and `Error::MoqtDpopRequired`.
  - New constants `moqt_keys`, `moqt_claim_keys`, `moqt_actions`,
    `moqt_match_types`, and `cwt_keys::CNF`. The claim keys -65537 and -65538
    are the draft's Private Use placeholders, pending IANA.
  - `examples/moqt.rs`.
- `CborValue::Float`. Half, single, and double precision floats are decoded, and
  floats are encoded in the shortest exact width. Floats compare by bit
  pattern, so a NaN claim value doesn't make a decoded token look modified
  (which would re-encode it and break its signature).
- Float-valued `exp`, `nbf` and `iat` claims, which CTA-5007-B allows, are
  read. `exp` and `nbf` are enforced, rounding toward rejection (`exp` down,
  `nbf` up). NaN, infinities and negative zero, which CTA-5007-B §4.5 rules
  out, fail those checks. Nothing checks `iat`, so such a value reads as 0.

### Changed

- **BREAKING:** `CborValue` is now `#[non_exhaustive]` and gained a `Float`
  variant.
- **BREAKING:** `VerificationOptions` has new public fields, so struct literals
  must use `..VerificationOptions::new()` or the builder methods. Don't use
  `..Default::default()`: it turns off the `exp` and `nbf` checks.

## [0.4.1] - 2026-12-02

### Added

- `VerifyingKey`, a typed verification key that carries its algorithm, and
  `Token::verify_with_key`, which rejects a token whose header `alg` doesn't
  match the key's algorithm before running any cryptography.
- **ES256** (ECDSA using the P-256 curve and SHA-256) signing and verification
  support, producing/consuming `COSE_Sign1` structures.
- **PS256** (RSASSA-PSS using SHA-256 and MGF1 with SHA-256) signing and
  verification support, producing/consuming `COSE_Sign1` structures.
- `Algorithm::Es256` and `Algorithm::Ps256` variants, plus their COSE algorithm
  identifiers (`-7` and `-37`).
- `Error::InvalidKey` for malformed DER key material.
- `examples/asymmetric_signing.rs` and `examples/sample_es256_ps256_tokens.rs`
  demonstrating the new asymmetric algorithms and key formats.

### Changed

- **BREAKING:** `Algorithm` and `Error` are now `#[non_exhaustive]`. Downstream
  `match` expressions over either enum must include a wildcard arm. This is a
  one-time break that allows future variants (additional algorithms or error
  cases) to be added without further breakage.
- **BREAKING:** Minimum supported Rust version (MSRV) raised to `1.88.0`,
  required by the asymmetric crypto dependencies.
- Tokens are tagged according to their algorithm: HMAC (MAC) algorithms use
  `COSE_Mac0` (tag 17) while asymmetric signature algorithms use `COSE_Sign1`
  (tag 18). `Token::from_bytes` accepts both tagged and untagged input.
- `Token::to_bytes` now returns `Error::InvalidFormat` when the protected header
  carries no algorithm, instead of emitting a bare untagged COSE array that the
  crate's own `verify` would reject. This state is only reachable by manually
  constructing a `Token` via `Token::new` without an algorithm.

### Deprecated

- `Token::verify(&[u8])`: use `verify_with_key`. `verify` takes the algorithm
  from the token's own `alg` header, so it now only accepts HMAC-SHA256 and
  returns `Error::InvalidAlgorithm` for ES256/PS256. Never pass it a public
  key: an attacker can forge an `HmacSha256` token MACed with the public key
  bytes.

### Security

- ES256 signatures are now produced in canonical "low-S" form, and verification
  rejects high-S (non-canonical) ECDSA signatures. ECDSA signatures are
  malleable — for a valid `(r, s)`, the pair `(r, n - s)` verifies over the same
  message — so without this a third party could derive a second valid signature
  for an unchanged token. Requiring low-S makes the signature bytes a stable
  identity for a token.
- PS256 rejects RSA keys whose modulus is smaller than 2048 bits, on both the
  signing and verification paths. Smaller moduli (e.g. 512- or 1024-bit) are too
  weak to be secure — a 512-bit modulus is factorable on commodity hardware —
  and neither the DER decoders nor PSS verification impose a floor, so without
  this an undersized key would sign and verify normally.

## [0.2.7] - 2025-11-05

### Added

- **CATTPRINT** (TLS Fingerprint) claim support, including verification of
  fingerprint type and value.
- `FingerprintType` enum representing the supported TLS fingerprint types.

### Changed

- TLS fingerprint values are matched case-insensitively (compared in lowercase).
- Updated dependencies.

### Fixed

- Corrected error messages and comments around fingerprint matching.
- Handle signed integer CBOR types when decoding claims.

## [0.2.6] - 2025-10-30

### Added

- **CATU** URI component matching for `FILENAME`, `STEM`, and `PARENT_PATH`.
- Additional tests and documentation for CATU URI components.
- GitHub CI workflow.

### Changed

- Updated dependencies.

[Unreleased]: https://github.com/fastly/rust-cat/compare/0.4.1...HEAD
[0.4.1]: https://github.com/fastly/rust-cat/compare/0.2.7...0.4.1
[0.2.7]: https://github.com/fastly/rust-cat/compare/0.2.6...0.2.7
[0.2.6]: https://github.com/fastly/rust-cat/releases/tag/0.2.6
