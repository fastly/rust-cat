# Common Access Token (CAT) for Rust

[![Crates.io](https://img.shields.io/crates/v/common-access-token.svg)](https://crates.io/crates/common-access-token)
[![Documentation](https://docs.rs/common-access-token/badge.svg)](https://docs.rs/common-access-token)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A Rust implementation of the Common Access Token (CAT) specification, which is based on CBOR Object Signing and Encryption (COSE). Common Access Tokens are compact, secure tokens designed for efficient transmission in resource-constrained environments.

## Overview

Common Access Tokens provide a more compact alternative to JSON Web Tokens (JWT) by using CBOR encoding instead of JSON. This makes them ideal for IoT devices, embedded systems, and other environments where bandwidth and processing power are limited.

This library uses the [minicbor](https://crates.io/crates/minicbor) crate for CBOR serialization and deserialization, and supports both COSE_Sign1 and COSE_Mac0 structures for token verification.

## Features

- Compact Representation: CBOR-encoded tokens are significantly smaller than equivalent JWT tokens
- Flexible Token Structure: Support for both protected and unprotected headers
- Multiple Token Formats: Compatible with both COSE_Sign1 and COSE_Mac0 structures
- Standard Claims: Support for all standard CWT claims (iss, sub, aud, exp, nbf, iat, cti)
- Custom Claims: Support for application-specific claims with string, binary, integer, and nested map values
- CAT-specific Claims: Support for CAT-specific claims like CATU (URI restrictions), CATR (token renewal), CATM (HTTP methods), and more
- Key Identifiers: Support for both binary and string key identifiers (kid)
- Multiple Signing Algorithms: HMAC-SHA256 (HS256) MACs, plus ECDSA P-256 (ES256) and RSASSA-PSS (PS256) asymmetric signatures
- Comprehensive Verification: Validate signatures, expiration times, and other claims
- CAT-specific Validation: Validate URI restrictions, HTTP method constraints, and replay protection
- Media over QUIC (MoQ): Issue and validate `moqt` / `moqt-reval` scopes from draft-ietf-moq-c4m for MoQT relays, publishers, and clients

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
common-access-token = "0.8"
```

### WebAssembly

`wasm32-wasip1` (for example Fastly Compute) works with no extra setup.

For browsers and Node.js (`wasm32-unknown-unknown` with wasm-bindgen), enable
the `js` feature (new in 0.6):

```toml
[dependencies]
common-access-token = { version = "0.8", features = ["js"] }
```

It takes randomness (for the PS256 salt) from `crypto.getRandomValues` and the
current time from `Date.now()`. Node.js 19 or later is needed for
`crypto.getRandomValues`. Without the feature, the `wasm32-unknown-unknown`
build fails in `getrandom`. The feature is off by default because wasm-bindgen
breaks non-JavaScript WASM hosts, and it does nothing on other targets.

### JavaScript and TypeScript

[`npm/`](npm/) packages this crate for JavaScript and TypeScript, in browsers
and Node.js, as `@fastly/common-access-token`. Its bindings are in
[`bindings/wasm/`](bindings/wasm/). See [npm/README.md](npm/README.md).

## Usage

### Creating a token

You can create tokens with various claims and headers using the builder pattern:

```rust
use common_access_token::{
    Algorithm, CborValue, KeyId, RegisteredClaims, TokenBuilder, current_timestamp,
};
use std::collections::BTreeMap;

// Secret key for signing
let key = b"my-secret-key-for-hmac-sha256";
let now = current_timestamp();

// Create a token with string key ID
let token = TokenBuilder::new()
    .algorithm(Algorithm::HmacSha256)
    .protected_key_id(KeyId::string("my-key-id"))
    .registered_claims(
        RegisteredClaims::new()
            .with_issuer("example-issuer")
            .with_subject("example-subject")
            .with_audience("example-audience")
            .with_expiration(now + 3600) // 1 hour from now
            .with_not_before(now)
            .with_issued_at(now)
            .with_cti(b"token-id-1234".to_vec())
    )
    .custom_string(100, "custom-string-value")
    .custom_binary(101, b"custom-binary-value".to_vec())
    .custom_int(102, 12345)
    // You can also add nested maps as claims
    .custom_map(103, {
        let mut map = std::collections::BTreeMap::new();
        map.insert(1, CborValue::Text("nested-value".to_string()));
        map.insert(2, CborValue::Integer(42));
        map
    })
    .sign(key)
    .expect("Failed to sign token");

// Encode token to bytes
let token_bytes = token.to_bytes().expect("Failed to encode token");
```

### Verifying a token

```rust
use common_access_token::{Token, VerificationOptions, VerifyingKey};

// Decode the token
let token = Token::from_bytes(&token_bytes).expect("Failed to decode token");

// Verify the signature
token
    .verify_with_key(VerifyingKey::HmacSha256(key))
    .expect("Failed to verify signature");

// Verify the claims
let options = VerificationOptions::new()
    .verify_exp(true)
    .verify_nbf(true)
    .expected_issuer("example-issuer")
    .expected_audience("example-audience");

token.verify_claims(&options).expect("Failed to verify claims");

// Access token data
if let Some(kid) = token.header.key_id_text() {
    println!("Key ID: {}", kid);
}

if let Some(iss) = &token.claims.registered.iss {
    println!("Issuer: {}", iss);
}

// Access custom claims
if let Some(text) = token.get_custom_string(100) {
    println!("Custom string: {}", text);
}

// Access nested map claims
if let Some(nested @ CborValue::Map(map)) = token.get_custom_claim(103) {
    println!("Found nested map with {} entries", map.len());

    if let Some(CborValue::Text(text)) = nested.get(1) {
        println!("Nested text: {}", text);
    }
}
```

#### Issuers and keys

CTA-5007-B §4.6.1 requires a recipient to reject a token that isn't signed by
an issuer it accepts, with a key associated with that issuer.
`verify_with_key` checks the signature against the key you pass, and
`verify_claims` compares `iss` only when `expected_issuer` is set, so binding
issuers to keys is up to you: pick the verification key by issuer (or by a key
ID that belongs to one issuer). If one key serves several issuers, or you pick
keys by key ID alone, set `expected_issuer` so a token from another issuer
signed with that key is rejected.

## Binary vs String Key IDs

The library supports both binary and string key identifiers:

```rust
// String key ID
let string_kid = KeyId::string("my-key-id");

// Binary key ID
let binary_kid = KeyId::binary(vec![0x01, 0x02, 0x03, 0x04, 0x05]);
```

A `kid` is always a byte string in the token (RFC 9052 §3.1), so a string key
ID is written as its UTF-8 bytes and decodes as `KeyId::Binary`. Key IDs with
the same bytes are equal whichever variant they are, so
`token.header.key_id() == Some(KeyId::string("my-key-id"))` still holds, and
`token.header.key_id_text()` reads it back as a string. A text `kid` from an
older token still decodes, as `KeyId::String`.

## Advanced Usage

### Token Format

Common Access Tokens are encoded as CBOR objects following the COSE (CBOR Object Signing and Encryption) specification. When using HMAC algorithms (like HmacSha256), tokens are created as COSE_Mac0 structures with CWT (tag 61) and COSE_Mac0 (tag 17) CBOR tags for compatibility with other CAT implementations.

The token structure is:

```text
COSE_Mac0 = [
  protected: bstr .cbor header_map,
  unprotected: header_map,
  payload: bstr .cbor claims,
  signature: bstr
]
```

Asymmetric signature algorithms (ES256, PS256) instead use the COSE_Sign1 structure with CWT (tag 61) and COSE_Sign1 (tag 18) CBOR tags. The array layout is identical; only the final element is a signature rather than a MAC.

The CWT tag is optional (RFC 8392 §6), and the CTA-5007-B Annex A example tokens don't carry it. For recipients that accept only tokens starting with the COSE tag, `TokenBuilder::cwt_tag(false)` leaves it out (`Token::with_cwt_tag(false)` does the same for a decoded token). The tag isn't signed, and `Token::from_bytes` accepts tokens with or without it.

An HMAC token's MAC is verified over the COSE_Mac0 `MAC_structure` (context `"MAC0"`, RFC 9052 §6.3) only. For tokens from an issuer that MACs over the COSE_Sign1 structure (context `"Signature1"`) instead, `token.verify_hmac_allowing_legacy_sign1(key)` also accepts that form; it isn't RFC 9052 or CTA-5007-B conformant.

### Signing Algorithms

The library supports three algorithms, selected via `Algorithm` on the builder. The `sign()` key bytes and the `VerifyingKey` passed to `verify_with_key()` are interpreted according to the algorithm:

| Algorithm           | COSE id | Structure  | `sign()` key                     | `verify_with_key()` key              |
| ------------------- | ------- | ---------- | -------------------------------- | ------------------------------------ |
| `Algorithm::HmacSha256` | 5   | COSE_Mac0  | raw symmetric key bytes          | `VerifyingKey::HmacSha256` (raw bytes) |
| `Algorithm::Es256`  | -7      | COSE_Sign1 | PKCS#8 DER P-256 private key      | `VerifyingKey::Es256` (SPKI DER public key) |
| `Algorithm::Ps256`  | -37     | COSE_Sign1 | PKCS#8 DER RSA private key        | `VerifyingKey::Ps256` (SPKI DER public key) |

ES256 is ECDSA over the NIST P-256 curve with SHA-256; signatures are the fixed 64-byte COSE `r || s` form. PS256 is RSASSA-PSS with SHA-256 and MGF1-SHA-256. PSS uses a random salt, so each signature over the same input differs while all remain valid.

> **Verify with a typed `VerifyingKey`.** `verify_with_key()` rejects any token whose header `alg` doesn't match the key's algorithm, which prevents algorithm-confusion forgery (an `HmacSha256` token MACed with your public key).

```rust
use common_access_token::{Algorithm, KeyId, RegisteredClaims, TokenBuilder, VerifyingKey, current_timestamp};

// `private_key` is PKCS#8 DER; `public_key` is SPKI DER.
let token = TokenBuilder::new()
    .algorithm(Algorithm::Es256)
    .protected_key_id(KeyId::string("my-ec-key"))
    .registered_claims(
        RegisteredClaims::new()
            .with_issuer("example-issuer")
            .with_expiration(current_timestamp() + 3600),
    )
    .sign(private_key)
    .expect("Failed to sign token");

let token_bytes = token.to_bytes().expect("Failed to encode token");
let decoded = common_access_token::Token::from_bytes(&token_bytes).expect("decode");
decoded
    .verify_with_key(VerifyingKey::Es256(public_key))
    .expect("Failed to verify ES256 signature");
```

### Nested Map Claims

You can include complex structured data in tokens using nested maps. Map keys
are `MapKey`s: integers, text, or arrays of those. CWT and COSE labels can be
integers or text (RFC 8392, RFC 9052), `cath` (CTA-5007-B §4.6.13) is keyed
by header names, and `catif` (§4.9.1) by text and arrays. Claim labels can be
text too, though the registered and CAT claims all
use integers.

```rust
use common_access_token::{CborValue, MapKey, TokenBuilder};

// Create a nested map
let location_data = CborValue::map([
    (MapKey::from(1), CborValue::Text("coordinates".to_string())),
    (MapKey::from("lat"), CborValue::Integer(40)),
    (MapKey::from("lon"), CborValue::Integer(-74)),
]);

// Add it to a token
let token = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(200, location_data)
    .sign(key)
    .expect("Failed to sign token");

// Read it back
let location = token.get_custom_claim(200).unwrap();
assert_eq!(location.get("lat"), Some(&CborValue::Integer(40)));
```

Maps encode with integer keys first, then text keys, then array keys. Lookups
on the maps themselves (`claims.custom`, `header.protected`, a
`CborValue::Map`) take a `MapKey`: `claims.custom.get(&MapKey::from(100))`.
Claims with text labels are never registered claims (a text `"aud"` isn't
`aud`), and verification ignores them like any unknown claim.

### Token Verification Options

You can customize token verification with various options:

```rust
use common_access_token::VerificationOptions;

// Standard verification options
let options = VerificationOptions::new()
    .verify_exp(true)       // Verify expiration time
    .require_exp(true)      // Require expiration claim to be present
    .verify_nbf(true)       // Verify not-before time
    .expected_issuer("trusted-issuer")  // Require iss, and check it
    .expected_audience("my-service");   // Require aud, and check it
// .require_iss(true) / .require_aud(true) require the claim without
// checking its value

// CAT-specific verification options
let cat_options = VerificationOptions::new()
    // Standard verification
    .verify_exp(true)
    .expected_issuer("trusted-issuer")

    // CAT-specific verification
    .verify_catu(true)                              // Verify URI restrictions
    .uri("https://api.example.com/users/123")       // URI to verify against

    .verify_catm(true)                              // Verify HTTP method restrictions
    .http_method("GET")                             // HTTP method to verify against

    .verify_catreplay(true)                         // Verify replay protection
    .token_seen_before(false);                      // Whether token has been seen before

token.verify_claims(&options).expect("Failed to verify claims");
token.verify_claims(&cat_options).expect("Failed to verify CAT-specific claims");
```

#### Restrictive claims

A token's `catu`, `catm`, `cath`, `catnip` and `catnetprint` claims restrict the request
it can be used for, and this library can't see the request. So `verify_claims`
checks each one against the context you pass, and rejects a token carrying one
whose context you didn't pass (`UnverifiedClaim`): CTA-5007-B §4.3.1.2 accepts a
claim only if what it asserts is "true or not relevant to the recipient".

| Claim | Context to pass |
|---|---|
| `catu` | `uri` |
| `catm` | `http_method` |
| `cath` | `request_header` (once per field line) or `request_headers` |
| `catnip` | `client_ip` and/or `client_asn` |
| `catnetprint` | `client_fingerprints`, or `fingerprint_type` and `fingerprint_value` |

If the token travels in the request URI, remove it from the URI before passing
`uri` (CTA-5007-B §4.6.10).

Passing the context runs the check; the `verify_catu`-style flags are no longer
needed (they still work, and still require their context). Pass every piece of
request context you have. A claim that genuinely can't apply to this recipient
can be declared with `not_relevant`, by claim key:

```rust
let options = VerificationOptions::new()
    .uri("https://cdn.example.com/video.m3u8")
    .client_ip("203.0.113.7".parse().unwrap())
    // This recipient serves a protocol with no HTTP methods.
    .not_relevant([cat_keys::CATM]);
```

Missing context isn't the same as a claim not applying: a recipient that
doesn't know the client's IP should still reject a token restricted to some
networks, which is the default.

Declaring a claim that does apply not relevant isn't CTA-5007-B conformant. Only
those five claims can be listed (and the ones `refuse_unchecked_claims`
refuses, under it), and not while their context is also passed
(`InvalidOptions`). Under `verify_moqt`, `catm` is treated as not relevant,
since a MoQ action has no HTTP method; pass the connection URI for `catu` (for
WebTransport, the session URL).

`catreplay` is checked only with `verify_catreplay(true)` and
`token_seen_before(..)` together, since CTA-5007-B makes rejecting a replay a
MAY; `token_seen_before` alone does nothing. Claims this library
doesn't implement are ignored, as CTA-5007-B §4.3.1.5 requires of claims a
recipient doesn't understand: `catpor`, `catif`, `catifdata` and `catr`
(which a renewal service, not a verifier, acts on).

`catalpn`, `catgeoiso3166`, `geohash`, `cattpk`, `catgeocoord` and `catgeoalt`, which recipients MAY support, are
checked when you pass their context and ignored otherwise. They aren't
restrictive claims in the sense above: without the context, a token carrying
one isn't rejected.

| Claim | Context to pass | Rejected (error) when |
|---|---|---|
| `catalpn` (§4.6.12) | `tls_alpn(id)`, `tls_alpn_unknown()` or `not_over_tls()` | the ALPN isn't listed (compared byte for byte), isn't known, or the request isn't over TLS (`InvalidAlpnClaim`) |
| `catgeoiso3166` (§4.6.14) | `client_country("US")`, and `client_region("CA")` if known | no listed code matches: a country code matches any of its regions, a region code needs that region (`InvalidGeoClaim`) |
| `geohash` (§4.6.16) | `client_geohash("9q8yyk")`, or without it `client_location(37.77, -122.42)` | the client's geohash doesn't start with a listed one; from a location, the point isn't in a listed geohash's cell (`InvalidGeoClaim`) |
| `cattpk` (§4.6.18) | `client_certificate_keys(keys)`: the DER SubjectPublicKeyInfo of each certificate in the client's chain, none for no certificate or no TLS | no key is the claim's, compared byte for byte (`InvalidTlsKeyClaim`) |
| `catgeocoord` (§4.6.15) | `client_location(37.77, -122.42)`, and `allow_unencrypted_catgeocoord(true)` (not conformant: the claim must be encrypted) | the client isn't within any listed circle, along the WGS84 geodesic (`InvalidGeoClaim`); without the opt-out, any `catgeocoord` (`MalformedClaim`) |
| `catgeoalt` (§4.6.17) | `client_altitude(meters)` | the altitude is outside altitude ± deviation (`InvalidGeoClaim`) |

Once checked, a malformed claim is rejected too, including a `catgeoiso3166`
code that isn't an ISO 3166 code, and a `geohash` longer than 4 characters
(it must be encrypted, §4.6.16) or wrapped in a CRS tag (279), as only WGS84
is supported. Codes and geohashes compare case-insensitively. How the
recipient locates the client is up to it.

`client_location` serves both location claims, so they can't disagree about
where the client is: without `client_geohash`, the location is encoded as a
geohash as long as the claim's longest one (longitude bit first, base 32), and
the client matches a listed geohash whose cell holds its point. A point on the
edge between cells is in the one to its north or east, and latitude 90 and
longitude 180 are in the top and rightmost cells. The encoding is exact up to
18 characters; a longer geohash, possible only with
`allow_unencrypted_precise_geohash`, matches no location. An explicit
`client_geohash` wins over the location for `geohash`, and
`allow_unencrypted_catgeocoord` isn't needed for it.

#### Refusing unchecked claims

A recipient that must not accept a restriction it can't enforce can turn the
claims above into restrictive ones with `refuse_unchecked_claims(true)`. A token
carrying one of these claims, when it isn't checked, then fails with
`UnverifiedClaim`, naming the claim and the option that would check it:

| Claim | Refused unless |
|---|---|
| `catalpn`, `catgeoiso3166`, `geohash`, `cattpk`, `catgeocoord`, `catgeoalt` | their context is passed (table above) |
| `catreplay` (§4.6.6) 1 or 2 | `verify_catreplay(true)`; `catreplay` 0 permits replay, so it restricts nothing and isn't refused |
| `moqt`, `moqt-reval` | `verify_moqt(true)` |
| `catpor` (§4.6.7) | always refused: this library doesn't apply it |

```rust
let options = VerificationOptions::new()
    .refuse_unchecked_claims(true)
    .tls_alpn("h2")
    // This recipient doesn't serve MoQ.
    .not_relevant([moqt_keys::MOQT, moqt_keys::MOQT_REVAL])
    // It applies catpor itself.
    .supported_claims([cat_keys::CATPOR]);
```

A claim listed in `not_relevant` isn't refused, as for `catu`; these claims can
be listed there only under `refuse_unchecked_claims`, and not while their
context is passed (`InvalidOptions`). A claim listed in `supported_claims`
counts as handled by the recipient, so it isn't refused either, and its format
is checked. A claim in both lists is `InvalidOptions`, since one the recipient
handles applies to it, and so is `catreplay` in `not_relevant` under
`verify_moqt`, which reads it for MoQ's single-connection rule. Without `verify_moqt`, `moqt` and `moqt-reval` are
looked for under `moqt_claim_labels`, which must then differ, as under
`verify_moqt`. `catr`, `catifdata` and `catif` are still ignored: they carry
information for renewing a token or answering a rejection, so ignoring them
never lets a request through. So are `catm` under `verify_moqt` and claim keys
this library doesn't know. The claims with checks of their own (`aud`, `catv`,
`cnf`, `exp`, `nbf`) keep them, opt-outs included.

Before a claim is refused, its shape is checked as `supported_claims` checks it
(`moqt` and `moqt-reval` as `verify_moqt` reads them), so a malformed one is
`MalformedClaim`, as for the restrictive claims, rather than `UnverifiedClaim`.
That includes a `catreplay` outside 0 to 2, a `geohash` longer than 4
characters, and any `catgeocoord` without `allow_unencrypted_catgeocoord`.
`check_well_formed` checks the same shapes under the option, so its errors are
still only `MalformedClaim`, `UnsupportedVersion` or `InvalidOptions`.

This is stricter than CTA-5007-B §4.3.1.5 allows, which has a recipient ignore
a claim it doesn't support: conformant tokens may be refused. It never accepts
a token the default would refuse, since it only adds rejections.

#### Audience

CTA-5007-B §4.6.2 requires every recipient to check `aud`: a token that has an
`aud` is rejected unless it lists one of the audiences the recipient answers
to. Name them with `expected_audience` (call it again for more) or
`expected_audiences`:

```rust
let options = VerificationOptions::new()
    .expected_audiences(["cdn.example.com", "edge.example.com"]);
```

| Token's `aud` | No expected audiences set | Set, and the `aud` lists one | Set, and it lists none |
|---|---|---|---|
| absent | accepted (`MissingClaim` with `require_aud`) | — | `MissingClaim` (accepted with `allow_missing_aud`) |
| present | `UnverifiedClaim` | accepted | `InvalidAudience` |
| `[]` | `UnverifiedClaim` | — | `InvalidAudience` |

CTA-5007-B §4.6.2 constrains only a present `aud`, so a recipient may accept
tokens without one: `allow_missing_aud(true)` checks the expected audiences
against a present `aud` alone. It's off by default because a token without an
`aud` names no recipient, so every recipient that shares the key accepts it.

Matching is exact and case-sensitive. A recipient that has agreed with its
issuers, out of band, not to enforce `aud` can opt out with
`skip_audience_check(true)`. That isn't CTA-5007-B conformant: it accepts
tokens issued for other recipients.

#### Version (`catv`)

`verify_claims` always checks `catv`, before any other claim. CTA-5007-B
§4.6.8 defines only version 1 and says "A recipient MUST reject a token with an
unsupported version number":

| Token's `catv` | Result |
|---|---|
| absent | accepted (a token without `catv` is version 1) |
| the unsigned integer `1` | accepted |
| another unsigned integer, such as `2` | `UnsupportedVersion` |
| any other value, such as `"1"`, `1.0` or `-1` | `MalformedClaim` |

A recipient whose issuers emit a `catv` other than 1 for tokens that otherwise
follow version 1 can opt out with `skip_catv_check(true)`, which ignores `catv`
entirely. Like `skip_audience_check`, that isn't CTA-5007-B conformant.

`catv` versions CTA-5007-B itself, so claims defined outside it, such as
`catnetprint` and the MoQ `moqt` claims, don't change it. Tokens that carry
them still use `catv` 1, or omit it. Such claims extend a token through their
own claim keys instead. A recipient that doesn't understand a claim ignores it
(CTA-5007-B 4.3.1.5), so it doesn't enforce the restriction either: send these
tokens only to recipients that support the claims, and enable their checks
(`verify_catnetprint`, `verify_moqt`) on the recipient.

#### Proof of possession (`cnf`)

A token with a `cnf` claim (RFC 8747) is bound to a key, and is valid only when
the request proves possession of it. For the `jkt` method that's a DPoP proof
(RFC 9449), which CTA-5007-B §4.8.1 requires recipients to check. This library
doesn't verify proofs of possession, so `verify_claims` rejects every token
with a `cnf` claim (`UnverifiedClaim`, or `MoqtDpopRequired` under
`verify_moqt`) until you verify the proof yourself and say so:

```rust
// After checking the request's DPoP proof against the token's cnf jkt:
let options = VerificationOptions::new().dpop_verified(true);
```

A malformed `cnf` (not a map, no method, or a `jkt` that isn't a 32-byte
thumbprint) is rejected with `MalformedClaim` either way. Tokens without
`cnf` are unaffected.

#### DPoP settings (`catdpop`)

`verify_claims` checks a `catdpop` claim whenever it's present (CTA-5007-B
§4.8.2). It's rejected (`MalformedClaim`) if it isn't a map, if its `crit`
setting lists a setting this crate doesn't understand (it understands only
`window` and `jti`, which `crit` must not list), or if `window` or `jti` isn't
an unsigned integer. Their values are never a reason to reject. The DPoP proof
is verified by the caller, so `token.dpop_settings()` returns the settings for
it to apply: the proof's time `window`, which it must use when present, and
the `jti` mode (a missing or unrecognised `jti` means the proof's `jti` is
ignored).

#### Malformed tokens and requests they exclude

A claim that's malformed, or encodes something CTA-5007-B forbids, fails
with `Error::MalformedClaim { claim, reason }` wherever it's read: when
verifying, parsing (`token.catu_claim()`, `token.moqt_claim()`,
`catnip::parse_strict` ...), building (`catm::create` ...) or signing with
`validate_claims`. `claim` is the claim's name, as `claim_name` gives it
(`"catu"`, `"catnip"`, `"moqt-reval"`, `"cnf"` ...). A request that a
well-formed claim excludes fails with that claim's own error, such as
`InvalidNetworkClaim` or `InvalidUriClaim`, and a claim that can't be judged
for lack of context with `UnverifiedClaim`. So to tell an issuer's malformed
token from a client the token excludes, match on `MalformedClaim`:

```rust
match token.verify_claims(&options) {
    Ok(()) => { /* serve the request */ }
    Err(Error::MalformedClaim { claim, .. }) => { /* malformed token: the issuer's bug, in `claim` */ }
    Err(_) => { /* unauthorized: the request doesn't fit the token */ }
}
```

`verify_claims` reports the first check that fails, and checks `exp`, `nbf`,
`iss` and `aud` before the CAT claims other than `catv`, so an expired token
is `Expired` even if a claim is also malformed. Each claim is checked for its
shape before it's compared with the request, or failed closed for missing
context.

#### Error categories

`Error::category()` sorts every error into an `ErrorCategory`, for mapping
errors to your protocol's responses without listing every variant. Each
category is a kind of failure a recipient usually answers differently:

| Category | Meaning | Typical response |
| --- | --- | --- |
| `Malformed` | the token or a claim is invalid, whatever the request: the issuer's error (`MalformedClaim`, `CborDecode`, `InvalidFormat` ...) | bad token |
| `Untrusted` | not signed with a key and algorithm this recipient accepts (`SignatureVerification`, `InvalidAlgorithm`): forged, or meant for another key | refuse as unauthorized, but log it apart from a garbled token |
| `Unauthorized` | the token excludes this request or recipient: the wrong issuer or audience, a missing required claim, a restrictive claim that doesn't hold | refuse |
| `Expired` | `exp` is in the past | refuse, or have the client renew |
| `NotYetValid` | `nbf` is in the future | refuse |
| `Unverifiable` | the token may be fine, but this recipient can't check or honour it (`UnverifiedClaim`, a proof of possession not confirmed, `MoqtRevalidationUnsupported`, or a request URI that doesn't parse) | refuse as unauthorized, but log it apart from a real mismatch |
| `Recipient` | the recipient's own configuration or a bug (`InvalidOptions`, `InvalidKey` for a key it supplied, an encoding failure) | internal error, not the client's fault; don't cache it |

A category describes the error, not the token. The categories follow
CTA-5007-B §4.3.1.2, which tells a valid token from an acceptable one:

- `Malformed` and `Untrusted` errors mean the token is not valid, and a
  `catif` claim (§4.9.1) never applies to it.
- `Unauthorized`, `Expired`, `NotYetValid` and `Unverifiable` errors are for
  a token that is valid but unacceptable, if it's valid at all.
- `Recipient` is neither: it's the recipient's own configuration or a bug.

So the split tells you whether `catif` may apply only once you know the
token is valid: `verify_with_key` succeeded, and `check_well_formed` passed
with the same options, including their `supported_claims`. `verify_claims`
alone doesn't check the signature, and it reports `exp`, `nbf`, `iss` and
`aud` before claim shapes, so an `Expired` or `Unauthorized` from it doesn't
by itself show the token is well-formed.

`Error` is `#[non_exhaustive]`, so a `match` on it needs a wildcard arm,
where a variant added later would land unnoticed. Every variant has a
category, so matching on the category, a new variant gets the response its
kind deserves:

```rust
use common_access_token::ErrorCategory;

let result = token
    .verify_with_key(key)
    .and_then(|()| token.check_well_formed(&options))
    .and_then(|()| token.verify_claims(&options));
match result {
    Ok(()) => { /* serve the request */ }
    Err(e) => match e.category() {
        ErrorCategory::Malformed => { /* 400: the issuer minted a bad token */ }
        ErrorCategory::Untrusted => { /* 401, logged apart: forged, or the wrong key */ }
        ErrorCategory::Recipient => { /* 500: our configuration; don't cache */ }
        // Unauthorized, Expired, NotYetValid or Unverifiable (logged apart):
        // the signature verified and the token is well-formed, so it's
        // valid, and its catif claim may shape the response
        _ => { /* catif's response, or 401 or 403 */ }
    },
}
```

`ErrorCategory` is `#[non_exhaustive]` as well, so that match still needs
its wildcard arm.

`check_well_formed` runs the token-only part of `verify_claims`, for checking
without a request: it checks each claim `verify_claims` would read with those
options (restrictive claims unless `not_relevant`, the claims recipients MAY
support when their context is given, and `moqt` with `verify_moqt`),
including that every `catu` and `cath` regex compiles and every hash has its
algorithm's length. It doesn't check `exp`, `nbf`, `iss` or `aud`. Its errors
are always `MalformedClaim`, `UnsupportedVersion` or `InvalidOptions`.

#### Non-conformant opt-outs

By default, signing and verification follow CTA-5007-B. Each of these relaxes
one rule, isn't conformant, and is for a deployment whose issuers and
recipients have agreed the exception:

| Option | Use when |
|---|---|
| `skip_audience_check(true)` | the recipient deliberately doesn't enforce `aud` ([Audience](#audience)) |
| `skip_catv_check(true)` | issuers emit a `catv` other than 1 for tokens that otherwise follow version 1 ([Version](#version-catv)) |
| `allow_unencrypted_precise_catnip(true)`, `catnip::create_allowing_precise`, `TokenBuilder::allow_unencrypted_precise_catnip(true)` | tokens are bound to an exact client address ([CATNIP](#catnip-common-access-token-network-ip)) |
| `TokenBuilder::allow_unencrypted_catgeocoord(true)`, `VerificationOptions::allow_unencrypted_catgeocoord(true)` | an issuer signs a `catgeocoord` claim, or a recipient that lists it in `supported_claims` accepts one, which CTA-5007-B §4.6.15 requires to be encrypted |
| `allow_unencrypted_precise_geohash(true)`, `geohash::create_allowing_precise`, `TokenBuilder::allow_unencrypted_precise_geohash(true)` | tokens carry geohashes longer than 4 characters, which §4.6.16 requires to be encrypted |
| `verify_hmac_allowing_legacy_sign1(key)` | an HMAC issuer MACs over the COSE_Sign1 structure ([Multiple Token Formats Support](#multiple-token-formats-support)) |

`not_relevant([...])` isn't one of these: declaring a restrictive claim that
genuinely can't apply to the recipient is conformant (CTA-5007-B §4.3.1.2).
Only declaring one that does apply isn't ([Restrictive claims](#restrictive-claims)).
Nor is `refuse_unchecked_claims(true)`, which goes the other way: stricter
than §4.3.1.5 allows, it may refuse conformant tokens, but never accepts one
the default would refuse ([Refusing unchecked claims](#refusing-unchecked-claims)).

### Multiple Token Formats Support

This library creates HMAC tokens using the COSE_Mac0 structure with proper CBOR tags for compatibility with other CAT implementations, and verifies their MAC over the COSE_Mac0 structure, as RFC 9052 defines:

```rust
token
    .verify_with_key(VerifyingKey::HmacSha256(key))
    .expect("Failed to verify signature");
```

For an issuer known to MAC over the COSE_Sign1 structure instead, verify with this in place of `verify_with_key`. It accepts either form, but isn't RFC 9052 or CTA-5007-B conformant:

```rust
token
    .verify_hmac_allowing_legacy_sign1(key)
    .expect("Failed to verify signature");
```

## CAT-specific Claims

### Claim support

Each CAT claim with an assigned key has a builder. Most builders refuse
values the specification doesn't allow; `catu::*`, `catv::create` and
`catnetprint::create` build values from their arguments without checking
them (`CatuClaim` checks `catu`). `TokenBuilder::validate_claims`, which is
off by default, applies the checks to claims however they were built, for
the claims marked below. The composition claims (`and`, `or`, `nor` and
others, proposed in draft-lemmons-composite-claims, which CTA-5007-B
references but doesn't define) aren't supported, as they have no assigned
keys.

| Claim | Key | Builder | `validate_claims` | Verification |
|---|---|---|---|---|
| `catreplay` | 308 | `catreplay::*` | yes | with `verify_catreplay` and `token_seen_before`; required under MoQ for value 1 |
| `catpor` | 309 | `catpor::create` | yes | ignored (MAY) |
| `catv` | 310 | `catv::create` | yes: only 1 | always: a version other than 1 is rejected |
| `catnip` | 311 | `catnip::create` | yes | restrictive: `client_ip` / `client_asn` |
| `catu` | 312 | `catu::*`, `CatuClaim` | yes, with every regex and hash length | restrictive: `uri` |
| `catm` | 313 | `catm::create` | yes | restrictive: `http_method` (not under MoQ) |
| `catalpn` | 314 | `catalpn::create` | yes | opt-in: `tls_alpn`, `tls_alpn_unknown`, `not_over_tls` |
| `cath` | 315 | `cath::create` | yes | restrictive: `request_header` |
| `catgeoiso3166` | 316 | `catgeoiso3166::create` | yes | opt-in: `client_country`, `client_region` |
| `catgeocoord` | 317 | `catgeocoord::create` | refused, unless `allow_unencrypted_catgeocoord` (not conformant: it must be encrypted) | opt-in: `client_location`; rejected as unencrypted (§4.6.15) unless `VerificationOptions::allow_unencrypted_catgeocoord` |
| `catgeoalt` | 318 | `catgeoalt::create` | yes | opt-in: `client_altitude` |
| `cattpk` | 319 | `cattpk::create` | yes | opt-in: `client_certificate_keys` |
| `catifdata` | 320 | `catifdata::*` | refused outside a `catif` template, unless `catif_response` | ignored |
| `catdpop` | 321 | `catdpop::create` | yes | parsed: a critical setting it doesn't understand rejects the token; `Token::dpop_settings` for the rest |
| `catif` | 322 | `catif::create` | yes | not acted on: a recipient that supports it reads it after rejecting a token |
| `catr` | 323 | `catr::*` | yes | not acted on: a renewal service reads it |
| `geohash` | 282 | `geohash::create` | yes; longer than 4 characters only with `allow_unencrypted_precise_geohash` | opt-in: `client_geohash`, or `client_location` |
| `catnetprint` | -66000 (provisional) | `catnetprint::create` | yes, at the default label | restrictive: `client_fingerprints`, or `fingerprint_type` and `fingerprint_value` |
| `cnf` | 8 | `custom_cbor` | yes | rejected unless `dpop_verified` (see [Proof of possession](#proof-of-possession-cnf)) |
| `moqt`, `moqt-reval` | -65537, -65538 (provisional) | `MoqtClaim`, `TokenBuilder::moqt` | yes; `catreplay` 1 needs `cti` and `exp` | with `verify_moqt` (see [Media over QUIC](#media-over-quic-moq-tokens)) |
| composition (`and`, `or`, ...) | not assigned | none | no | not supported; ignored as unknown claims |

Without `validate_claims`, `sign` checks only the registered claims and the
nesting depth, so `custom_cbor` can build any claim, as negative tests need.
The JavaScript `signToken` always validates.

"Restrictive" claims reject a token when their context isn't passed, unless
declared `not_relevant` (see [Restrictive claims](#restrictive-claims)).
"Opt-in" claims are checked when their context is passed and ignored
otherwise. With `refuse_unchecked_claims(true)`, the opt-in claims,
`catreplay`, `moqt`, `moqt-reval` and `catpor` are refused instead when
unchecked (see [Refusing unchecked claims](#refusing-unchecked-claims)).

Claims marked "ignored" or "not acted on", and the opt-in claims without
their context, are ignored as CTA-5007-B §4.5 has recipients ignore claims
they don't support. A recipient that supports one, handling it itself, lists
it with `supported_claims`, and a malformed copy then fails `verify_claims`
and `check_well_formed` with `Error::MalformedClaim`. Each is checked as a
recipient that supports it must: `catr` only against its CDDL, geographic
claims in WGS84 only, and `catgeocoord` rejected because this crate's tokens
aren't encrypted (§4.6.15), unless the non-conformant
`allow_unencrypted_catgeocoord(true)` is set:

```rust
let options = VerificationOptions::new()
    .supported_claims([cat_keys::CATR, cat_keys::CATIF]);
```

The `cat_claims` module has the builders, among them:

- CATU (Common Access Token URI) - limits the URI to which the token can provide access
- CATM (Common Access Token Methods) - restricts HTTP methods
- CATREPLAY - controls token replay behavior
- CATR (Common Access Token Renewal) - instructions for token renewal
- CATNIP (Common Access Token Network IP) - IP address restrictions
- CATGEOISO3166 - geographic country/region restrictions (ISO 3166 codes)
- CATV (Common Access Token Version) - CAT specification version
- CATDPOP (Common Access Token DPoP Settings) - DPoP configuration (`catdpop::create`)
- CATNETPRINT - network fingerprint restrictions (not part of CTA-5007-B; see below)

The builders refuse values verifiers would reject. Claims written by hand
with `custom_cbor`, `custom_int` or `custom_array` are signed as given, so
tests can build malformed tokens; call `TokenBuilder::validate_claims` to
apply the same checks to them at `sign`:

```rust
use common_access_token::{cat_keys, Algorithm, CborValue, Error, TokenBuilder};

let result = TokenBuilder::new()
    .algorithm(Algorithm::HmacSha256)
    .custom_cbor(cat_keys::CATREPLAY, CborValue::Integer(7)) // not 0, 1 or 2
    .validate_claims()
    .sign(b"my-secret-key-of-at-least-32-bytes");
assert!(matches!(
    result,
    Err(Error::MalformedClaim { claim, .. }) if claim == "catreplay"
));
```

It checks every claim in the table marked "yes", with the checks verifiers
apply: `catnip` precise entries are refused, as this crate's tokens are
unencrypted, unless `allow_unencrypted_precise_catnip(true)` is set, which
isn't conformant. In a token with a `moqt` claim it also checks `moqt-reval`,
and that `catreplay` 1 comes with `cti` and `exp`.
A `moqt` claim under a label other than the default counts when written with
`moqt_at`, or named with `moqt_label`. The JavaScript `signToken` always
applies these checks.

The claims recipients MAY support have builders too. Verification ignores
them, as CTA-5007-B allows; the builders and `validate_claims` check their
shape.

| Builder | Claim | CTA-5007-B | Checks |
|---|---|---|---|
| `catpor::create` | probability of rejection (309) | §4.6.7 | probability 0 to 1; an id that's bytes or names a byte-string claim (checked at sign time); a NumericDate expiration |
| `catalpn::create` | TLS ALPN (314) | §4.6.12 | 1 to 50 distinct protocol IDs of 1 to 255 bytes |
| `catgeocoord::create` | coordinates (317) | §4.6.15 | latitude, longitude and radius ranges. It must be conveyed encrypted, which this crate can't do, so `validate_claims` refuses it unless `allow_unencrypted_catgeocoord(true)` is set (not conformant) |
| `catgeoalt::create` | altitude (318) | §4.6.17 | a finite altitude and a non-negative deviation |
| `cattpk::create` | TLS public key (319) | §4.6.18 | a DER SubjectPublicKeyInfo |
| `catifdata::text`, `list`, `template` | if data (320) | §4.7.3 | text or text arrays; in a `catif` token template, also replacers. §4.7.3 forbids it outside the context of a `catif` claim, so `validate_claims` refuses it except in a template or a token marked `catif_response(true)`, the one a recipient issues in response to a `catif` claim |
| `geohash::create` | geohash (282) | §4.6.16 | at least one geohash, each in the geohash alphabet and at most 4 characters (`create_allowing_precise` and `allow_unencrypted_precise_geohash(true)` for longer, which isn't conformant) |

The geo builders emit WGS84 coordinates without a CRS wrapper (tag 279), as
CTA-5007-B requires for WGS84.

### CATU (Common Access Token URI)

The CATU claim allows you to restrict the URI to which the token can provide access. You can specify restrictions on different components of the URI, such as scheme, host, path, etc.

```rust
use common_access_token::{cat_keys, uri_components, catu, TokenBuilder};
use std::collections::BTreeMap;

// Create a CATU claim
let mut catu_components = BTreeMap::new();

// Restrict to https scheme
catu_components.insert(uri_components::SCHEME, catu::exact_match("https"));

// Restrict to example.com host
catu_components.insert(uri_components::HOST, catu::suffix_match(".example.com"));

// Restrict to paths starting with /content
catu_components.insert(uri_components::PATH, catu::prefix_match("/content"));

// Add the CATU claim to the token
let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(cat_keys::CATU, catu::create(catu_components));
```

The typed `CatuClaim` builds the same claim, and reads one back from a token. A component can hold several matches of different types, which must all hold:

```rust
use common_access_token::{CatuClaim, TokenBuilder, UriComponent, UriMatch};

// A component holds one match of each type: a second one is an error
let claim = CatuClaim::new()
    .with(UriComponent::Scheme, UriMatch::Exact("https".into()))?
    .with(UriComponent::Host, UriMatch::Suffix(".example.com".into()))?
    .with(UriComponent::Path, UriMatch::Prefix("/content".into()))?
    .with(UriComponent::Path, UriMatch::Suffix(".m3u8".into()))?;

let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .catu(claim);

// Reading it back: Ok(None) without the claim, an error if it's malformed
// let claim = token.catu_claim()?;
```

The CATU module provides several match types (`UriMatch` has one variant for each):

- `exact_match` - exact text match
- `prefix_match` - prefix match
- `suffix_match` - suffix match
- `contains_match` - contains match
- `regex_match` - regular expression match (claims requiring capture-group values are rejected; see the CHANGELOG). Patterns are POSIX extended regular expressions, as CTA-5007-B §4.6.10 specifies. Syntax that POSIX and the Rust regex engine read differently is rejected rather than reinterpreted: a backslash inside `[...]`, escapes such as `\d`, `\w` and `\b`, `(?` groups and flags, `{,n}`, and non-POSIX bracket syntax. Repetition operators straight after another (`*?`, `+?`, `**`) or with nothing to repeat, and a `{` that doesn't begin an interval (escape it as `\{`), are rejected too, as IEEE Std 1003.1-2017, which the spec cites, leaves them undefined. Escaped punctuation (`\.`, `\/`) and POSIX classes (`[[:digit:]]`) are accepted. Patterns are compiled within resource limits (`MAX_CATU_REGEX_LEN`, `MAX_CATU_REGEX_SIZE`, `MAX_CATU_REGEX_NEST`), and one over them is rejected. A token's `catu` and `cath` claims may hold at most 32 regexes between them (`VerificationOptions::max_regexes` changes this), since a `cath` claim can list any number of headers.
- `sha256_match` - SHA-256 match
- `sha512_256_match` - SHA-512/256 match

### CATR (Common Access Token Renewal)

The CATR claim provides instructions for token renewal. You can specify different renewal types, such as automatic, cookie, header, or redirect.

```rust
use common_access_token::{cat_keys, catr, TokenBuilder, current_timestamp};

let now = current_timestamp();

// Create an automatic renewal claim
let renewal_params = catr::automatic_renewal(3600, Some((now + 3000) as i64));

// Add the CATR claim to the token
let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(cat_keys::CATR, catr::create(renewal_params).unwrap());
```

The CATR module provides several renewal types:

- `automatic_renewal` - automatic renewal: the renewed token goes back the way it came
- `automatic_renewal_with` - automatic renewal with a cookie name, header name and redirect status code, each used when the token arrived that way (CTA-5007-B §4.9.2.1)
- `cookie_renewal` - cookie renewal
- `header_renewal` - header renewal
- `redirect_renewal` - redirect renewal

### CATIF (Common Access Token If)

The CATIF claim (CTA-5007-B §4.9.1) tells a recipient how to respond when it
rejects a request because of the token: for each claim key, or array of claim
keys, whose failure caused the rejection, a status code, headers to add, and
optionally the ID of a key to sign tokens embedded in those headers. This
library builds the claim; acting on it is up to the recipient, and
`verify_claims` ignores it.

```rust
use common_access_token::{cat_keys, catif, cwt_keys, CborValue, TokenBuilder};

// CTA-5007-B §4.9.1.2: once exp has passed, redirect to an auth service
// with a fresh token, which the recipient completes and signs with "abc123".
let claim = catif::create([(
    cwt_keys::EXP,
    catif::Action::new(307)
        .header(
            "Location",
            vec![
                catif::Part::text("https://auth.example.net/?CAT="),
                catif::Part::token([
                    (cwt_keys::ISS, CborValue::Null), // filled in by the recipient
                    (cwt_keys::IAT, CborValue::Null), // likewise
                ]),
            ],
        )
        .kid("abc123"),
)])
.unwrap();

let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(cat_keys::CATIF, claim);
```

A header value is text, or parts the recipient processes and concatenates:
`Part::Text`, a `Part::Replace` integer (`catif::URI`, `URI_WITHOUT_TOKEN`,
`REJECTED_LABELS`, or a negative one for private use), and `Part::Token`
claim sets, which it signs into tokens. `create` refuses a status outside
100-599, a header name that isn't an RFC 9110 token or that repeats ignoring
case, a control character other than tab in a header value (which could
inject a header line), an empty array of parts, more than 49 array elements in
one action's headers, counting arrays inside token claim sets (recipients need
only process fewer than 50), a key ID with a control character, a null in a
token's claims other than `iss` or `iat`, and a token claim set whose claims
sign-time validation would refuse. `REJECTED_LABELS` tells the client
which claims failed; CTA-5007-B §4.9.1 warns that this can disclose
information. `catif::validate` checks a claim read from a token as `create`
does.

### CATM (Common Access Token Methods)

The CATM claim limits the HTTP methods that can be used with the token.
Methods are compared exactly, as CTA-5007-B §4.6.11 and HTTP (RFC 9110 §9.1)
require, so a claim listing `GET` doesn't match a request method `get`. The
claim must be a non-empty array of text, and a claim with more than
`MAX_CATM_METHODS` (64) members makes the token invalid.

```rust
use common_access_token::{cat_keys, catm, TokenBuilder};

// Create a CATM claim with allowed methods
let allowed_methods = vec!["GET", "HEAD"];

// Add the CATM claim to the token
let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_array(cat_keys::CATM, catm::create(allowed_methods).unwrap());
```

### CATH (Common Access Token Header)

The CATH claim (CTA-5007-B §4.6.13) restricts the request headers: a map from
header names to the same match conditions `catu` uses. Every member must be
satisfied by a header of that name, compared case-insensitively. Pass the
request's header field lines, once per line:

```rust
use common_access_token::VerificationOptions;

let options = VerificationOptions::new()
    .request_header("User-Agent", "Mozilla/5.0")
    .request_header("Accept", "text/html")
    .request_header("Accept", "*/*"); // combined as "text/html, */*"
```

Field lines with the same name are combined before matching (RFC 9110 §5.3),
joined with `", "` in the order given. `Cookie` lines are joined with `"; "`, as
HTTP/2 and HTTP/3 split cookies are (RFC 9113 §8.2.3, RFC 9114 §4.2.1). Each
value is trimmed of surrounding spaces and tabs; empty lines aren't dropped
(`a`, ``, `b` combine to `a, , b`). A member is never satisfied by a missing
header, nor by one whose combined value is empty, even for an exact match on
`""`. If any line of a header isn't valid UTF-8, leave out every line with
that name rather than converting it lossily or dropping only that line, so a
member for it fails instead of matching part of the value.

A request with no headers is still context: pass `request_headers` with
nothing in it. `not_relevant` is for a recipient with no HTTP request at all,
such as MoQ over native QUIC.

Values are matched exactly as `catu` matches URI components, including its
regular-expression rules and limits. Messages name the header but quote
neither its value nor the claim's values and patterns, since either can be a
credential (`Authorization`, `Cookie`). A claim that isn't a map of header
names (RFC 9110 tokens) to match conditions, or that lists a header twice
(compared case-insensitively), is rejected with `Error::MalformedClaim`, and
failed matches with `Error::InvalidHeaderClaim`. An empty claim is
well-formed and restricts nothing.

`cath::create` builds the claim from header names and the `catu` match
helpers. It refuses a claim the verifier would reject, and what CTA-5007-B
§4.6.13 forbids issuing: no headers, names that aren't RFC 9110 tokens or that
repeat ignoring case, and invalid regexes or hashes. `Token::cath_claim`
reads a token's claim back as the verifier parses it: each header name with
its matches.

```rust
use common_access_token::{cat_keys, cath, catu, TokenBuilder};

let claim = cath::create([
    ("User-Agent", catu::contains_match("Mozilla")),
    ("My-Example-Header", catu::exact_match("CustomValue")),
])
.unwrap();
let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(cat_keys::CATH, claim);
```

### CATNIP (Common Access Token Network IP)

The CATNIP claim limits the client networks that can use the token: RFC 9164
IP prefixes and autonomous system numbers. With `verify_catnip(true)`, the
token is accepted if the client's IP is in one of its prefixes or its ASN is
listed. This crate can't look up ASNs, so pass the client's ASN if you know it.

```rust
use common_access_token::{cat_claims::catnip, cat_keys, TokenBuilder, VerificationOptions};

let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_array(cat_keys::CATNIP, catnip::create(vec!["203.0.113.0/24", "64512"]).unwrap());

let options = VerificationOptions::new()
    .verify_catnip(true)
    .client_ip("203.0.113.7".parse().unwrap())
    .client_asn(64512);
```

A client in none of the listed networks is rejected with `InvalidNetworkClaim`.
If it matches nothing that could be checked, but the claim lists ASNs and no
`client_asn` was given (or prefixes and no `client_ip`), it's rejected with
`UnverifiedClaim`. As CTA-5007-B §4.6.9 requires of an unencrypted token, a
claim listing a full IP address, an IPv4 prefix longer than /24, an IPv6 prefix
longer than /56, an ASN range or ASN 0 makes the token invalid
(`MalformedClaim`). `catnip::parse` still decodes those forms, for
inspection.

That rule keeps precise client addresses out of tokens that often travel in
URLs and logs; it doesn't affect security, since a precise entry only narrows
which clients a token allows. A deployment that binds tokens to an exact
client address can opt out with `allow_unencrypted_precise_catnip(true)`, which
accepts full addresses and longer prefixes and matches them normally. Like
`skip_audience_check`, that isn't CTA-5007-B conformant. A prefix whose address bytes end in zero bytes, which RFC 9164
has encoders omit, is accepted as long as no bit past the prefix length is set,
for interoperability with CTA-5007-B's own example.

### CATV (Common Access Token Version)

The CATV claim specifies the version of the CAT specification. Version 1 is
the only one defined, and a token without `catv` is version 1, so issuers can
leave it out. Recipients reject any other version (see
[Version](#version-catv)).

```rust
use common_access_token::{cat_keys, catv, TokenBuilder};

// Add the CATV claim to the token
let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(cat_keys::CATV, catv::create()); // Version 1
```

### CAT-specific Claim Keys Reference

The `cat_keys` module provides constants for all CAT-specific claim keys:

- `GEOHASH` - Geohash (geohash) claim key, defined by CTA-5009
- `CATREPLAY` - Common Access Token Replay (catreplay) claim key
- `CATPOR` - Common Access Token Probability of Rejection (catpor) claim key
- `CATV` - Common Access Token Version (catv) claim key
- `CATNIP` - Common Access Token Network IP (catnip) claim key
- `CATU` - Common Access Token URI (catu) claim key
- `CATM` - Common Access Token Methods (catm) claim key
- `CATALPN` - Common Access Token ALPN (catalpn) claim key
- `CATH` - Common Access Token Header (cath) claim key
- `CATGEOISO3166` - Common Access Token Geographic ISO3166 (catgeoiso3166) claim key
- `CATGEOCOORD` - Common Access Token Geographic Coordinate (catgeocoord) claim key
- `CATGEOALT` - Common Access Token Geographic Altitude (catgeoalt) claim key
- `CATTPK` - Common Access Token TLS Public Key (cattpk) claim key
- `CATIFDATA` - Common Access Token If Data (catifdata) claim key
- `CATDPOP` - Common Access Token DPoP Settings (catdpop) claim key
- `CATIF` - Common Access Token If (catif) claim key
- `CATR` - Common Access Token Renewal (catr) claim key
- `CATNETPRINT` - Common Access Token Network Fingerprint (catnetprint) claim
  key; provisional, see below

`cat_keys::name` and `cat_keys::from_name` map these keys to their names and
back (`cat_keys::name(cat_keys::CATU)` is `Some("catu")`). `cwt_keys`,
`moqt_keys`, `cose_labels` and `replay_values` have the same pair, and
`claim_name` / `claim_label` cover every claim key in `cwt_keys`, `cat_keys`
and `moqt_keys`. Names are matched exactly (case-sensitive), and the names of
provisional keys (`catnetprint`, `moqt`, `moqt-reval`) describe their default
keys.

### CATNETPRINT (Common Access Token Network Fingerprint)

`catnetprint` restricts a token to a client with a given network fingerprint:
JA3 or JA4 for TLS, or another JA4-family fingerprint such as JA4H (HTTP), JA4T
(TCP) or JA4D (DHCP). It isn't part of CTA-5007-B and is intended to be proposed
for a future revision. Until a key is registered, `cat_keys::CATNETPRINT` is
-66000, from the RFC 8392 Private Use range, and may change.

```rust
use common_access_token::{cat_keys, catnetprint, FingerprintType, TokenBuilder, VerificationOptions};

let token_builder = TokenBuilder::new()
    // ... other token configuration ...
    .custom_cbor(
        cat_keys::CATNETPRINT,
        catnetprint::create(FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
    );

let options = VerificationOptions::new()
    .verify_catnetprint(true)
    .fingerprint_type(FingerprintType::JA4)
    .fingerprint_value("t13d1516h2_8daaf6152771_b186095e22b6");
// A deployment that agrees on another key can read the claim there:
// .catnetprint_label(-66001)
```

`fingerprint_type` and `fingerprint_value` check one fingerprint: a claim of
another type is a mismatch (`InvalidNetworkFingerprintClaim`). A recipient that
computes several fingerprints for the client passes them all with
`client_fingerprints`, and the claim is checked against the one of the type it
names:

```rust
use common_access_token::{FingerprintType, VerificationOptions};

let options = VerificationOptions::new().client_fingerprints([
    (FingerprintType::JA3, "e7d705a3286e19ea42f587b344ee6865"),
    (FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
    (FingerprintType::JA4H, "ge11nn05enus_9ed1ff1f7b03_cd8dafe26982_000000000000"),
]);
```

Values are compared case-insensitively, and a different value is
`InvalidNetworkFingerprintClaim`. A claim naming a type that wasn't given can't
be checked, so the token is rejected with `UnverifiedClaim` (§4.3.1.2). An
empty list is the same as none. A type given twice, or `client_fingerprints`
with `fingerprint_type` or `fingerprint_value`, is `InvalidOptions`.

## Media over QUIC (MoQ) Tokens

The `moqt` and `moqt-reval` claims from
[draft-ietf-moq-c4m-02](https://datatracker.ietf.org/doc/draft-ietf-moq-c4m/02/)
authorize MoQ Transport actions on specific Full Track Names (namespace tuple +
track name). Only draft -02 is supported. A `moqt` claim in draft -01's
bare-array form is rejected, because -01 numbered its actions differently.

The claim keys are provisional. IANA has not assigned them, so the library
defaults to -65537 and -65538, the Private Use placeholders from the draft's
test vectors. They're exposed as `moqt_keys::MOQT` and `moqt_keys::MOQT_REVAL`.
To interoperate with an issuer that uses other labels before IANA assignment,
set `VerificationOptions::moqt_claim_labels`, or read a claim with
`Token::moqt_claim_at` / `moqt_reval_at`. Issuers write one under another
label with `TokenBuilder::moqt_at`. A scope's actions are encoded sorted and
without duplicates.

```rust
use common_access_token::{
    current_timestamp, Algorithm, MoqtAction, MoqtClaim, MoqtRequest, MoqtRevalidation,
    MoqtScope, RegisteredClaims, Token, TokenBuilder, VerificationOptions, VerifyingKey,
};

let key = b"shared-secret";

// Issuer: a publisher may announce example.com/alice and publish "video-*" tracks
let token = TokenBuilder::new()
    .algorithm(Algorithm::HmacSha256)
    .registered_claims(
        RegisteredClaims::new().with_expiration(current_timestamp() + 3600),
    )
    .moqt(MoqtClaim::new(vec![MoqtScope::new([
        MoqtAction::PublishNamespace,
        MoqtAction::Publish,
    ])
    .namespace_exact("example.com")
    .namespace_exact("alice")
    .track_prefix("video-")]))
    .moqt_reval(300)
    .sign(key)
    .unwrap();

// Validator (relay, origin, or publisher): signature first, then the request
let token = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
token.verify_with_key(VerifyingKey::HmacSha256(key)).unwrap();

let options = VerificationOptions::new()
    .verify_moqt(true)
    .moqt_revalidation(MoqtRevalidation::MinInterval(60))
    .moqt_request(MoqtRequest::track(
        MoqtAction::Publish,
        ["example.com", "alice"],
        "video-hd",
    ));
token.verify_claims(&options).unwrap();
```

Notes for validators:

- **Same check for every role.** Edge relays validating subscribers or
  publishers, origins validating relays, and publishers validating a relay's
  SUBSCRIBE all use `MoqtRequest` + `verify_claims`. Publishers and origins
  should verify with an ES256/PS256 public key rather than holding an HMAC
  secret. Always use `verify_with_key` with a typed `VerifyingKey`, which
  rejects HMAC forgeries computed over a public key.
- **Which matches apply.** `SETUP` only checks that the action is listed.
  Namespace actions (`PUBLISH_NAMESPACE`, `SUBSCRIBE_NAMESPACE`,
  `SUBSCRIBE_TRACKS`) also check the namespace. Track actions also check the track, and are denied if no track is
  given. A request namespace shorter than the scope's is denied.
- **Filter what namespace actions deliver.** Permitting a namespace action
  checks only the namespace in the request. It doesn't limit what the action
  then delivers. With the scope `[[9], ["live"], "public"]`,
  `SUBSCRIBE_TRACKS ["live"]` is permitted, and it would deliver every track
  under `live`, including `private`. With `[[3], ["example", "com", nil]]`,
  `SUBSCRIBE_NAMESPACE ["example", "com"]` is permitted, and it covers
  `example/com/secret`. Before delivering each namespace or track, check it
  with `MoqtScope::matches_name` on the scopes whose `action_codes()` list the
  action. Re-checking with `permits` doesn't work: the action decides what is
  matched, so `MoqtRequest::track(MoqtAction::SubscribeTracks, ns, track)`
  still ignores the track.
- **Strict parsing.** A malformed `moqt` claim fails verification with
  `Error::MalformedClaim` (claim `"moqt"`, or `"moqt-reval"`). It's never ignored. This includes a claim map with
  any key other than 0, which the draft reserves for future scope restrictions.
- **Default-deny.** With `verify_moqt(true)`, a token with no `moqt` claim
  authorizes no MoQ action, as draft-ietf-moq-c4m §2 requires.
- **Session-held tokens.** To check later actions (such as `REQUEST_UPDATE`)
  against a token from setup, keep the `Token` and call `verify_claims` again, or
  call `MoqtClaim::permits` on the result of `token.moqt_claim()`. The latter
  skips the `exp`/`nbf` checks.
- **Revalidation.** If `moqt-reval` is present and non-zero, re-run
  `verify_claims` at least every `token.moqt_reval()` seconds for ongoing actions.
  Recipients that can't revalidate leave `moqt_revalidation` at its default,
  `Unsupported`, and such tokens are rejected, as the draft requires.
- **DPoP-bound tokens.** This library does not verify DPoP proofs yet. A token
  that has a `cnf` claim is rejected (with `Error::MoqtDpopRequired` under
  `verify_moqt(true)`) unless you have verified the proof yourself (draft -02
  §4.3) and set `dpop_verified(true)`. See
  [Proof of possession](#proof-of-possession-cnf).
- **Replay (`catreplay` 1).** For MoQ, value 1 means single-connection use, and
  the token must carry `cti` and `exp`. The draft says the relay "MUST reject
  the token on any other connection", so with `verify_moqt(true)` such a token
  is rejected (`UnverifiedClaim`) unless you also set `verify_catreplay(true)`
  and `token_seen_before`. Set `token_seen_before(true)` only when the token's
  `cti` was already accepted on a *different* connection; reuse on the same
  connection is allowed.
- **Other restrictive claims.** `catm` is treated as not relevant under
  `verify_moqt`, since a MoQ action has no HTTP method. `cath` isn't: a
  WebTransport session is opened by an HTTP request, whose headers (`Origin`,
  for example) a `cath` claim can restrict, so pass them with
  `request_header`. Over native QUIC there are no request headers, so list
  `cath` in `not_relevant` there. Either way, a token with `cath` is rejected
  (`UnverifiedClaim`) until you've said which.
- **Forwarding upstream.** Forward the raw token bytes you received.
  `to_bytes()` re-encodes the outer COSE structure.

See `examples/moqt.rs` for edge relay, ingest relay, and publisher validation.

## Examples

See the `examples` directory for complete usage examples:

- `basic_usage.rs`: Demonstrates basic token creation and verification
- `cat_specific_claims.rs`: Demonstrates how to use CAT-specific claims (CATU, CATM, CATR, CATREPLAY)
- `cat_validation.rs`: Shows how to validate CAT-specific claims
- `extended_cat_claims.rs`: CATNIP, CATGEOISO3166 and CATV, and the claims that have no builder (built by hand with `custom_cbor`)
- `asymmetric_signing.rs` and `sample_es256_ps256_tokens.rs`: ES256 and PS256 signing and verification
- `moqt.rs`: Media over QUIC tokens validated by an edge relay, an ingest relay, and a publisher

## Benchmarks

The crate ships [Criterion](https://github.com/bheisler/criterion.rs) benchmarks
measuring **signing time**, **verification time**, and **signature/token size**
for every supported algorithm (HS256, ES256, PS256).

Run them the native Rust way:

```bash
cargo bench --bench cat
```

To produce a shareable report with graphs, run the benchmarks and then the
report generator. The markdown report and SVG charts need no third-party Python
packages:

```bash
cargo bench --bench cat
python3 scripts/bench_report.py          # add --pdf to also render a PDF
# or do both at once:
scripts/run_benchmarks.sh                # --quick for a fast run, --pdf for a PDF
```

Outputs are written to `target/bench/`:

- `report.md` — markdown summary table, graphs, and notes
- `report.pdf` — printable PDF (only with `--pdf`)
- `signing_time.svg`, `verification_time.svg`, `signature_size.svg`, `token_size.svg`

The PDF is rendered with [`fpdf2`](https://pypi.org/project/fpdf2/), a pure-Python
package with no native dependencies and no browser. Without `--pdf`, `fpdf2` is
not needed at all.

`scripts/run_benchmarks.sh --pdf` bootstraps a local virtualenv at `.venv` and
installs `fpdf2` into it automatically (Homebrew's system Python is externally
managed, so it can't be installed into directly). In CI, where Python isn't
externally managed, you can skip the venv and just `pip3 install fpdf2` before
running `python3 scripts/bench_report.py --pdf`.

Indicative results (Apple Silicon, release build — your numbers will vary):

| Algorithm | Signing time | Verification time | Signature size | Token size |
| --------- | -----------: | ----------------: | -------------: | ---------: |
| HS256 | ~1.8 µs | ~3.4 µs | 32 B | 150 B |
| ES256 | ~350 µs | ~220 µs | 64 B | 182 B |
| PS256 | ~1.16 ms | ~140 µs | 256 B | 376 B |

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## License

This project is licensed under the MIT License - see the LICENSE file for details.
