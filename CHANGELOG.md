# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.3] - 2026-12-09

0.8.3 checks more of the claims recipients MAY support: `cattpk` against
the client's certificate keys, `catgeocoord` and `catgeoalt` against its
location (which checks `geohash` too), and `catnetprint` against several
fingerprints at once. An opt-in strict mode refuses those claims when they
can't be checked, and `Error::category()` sorts errors by the response they
need. It also limits how many regexes a token's `catu` and `cath` claims may
hold, 32 by default, so some tokens 0.8.2 accepted are now rejected.

### Tokens now rejected

- A token whose `catu` and `cath` claims hold more than 32 regexes between
  them (`DEFAULT_MAX_REGEXES`), counting those in `catif` token templates
  when `catif` is in `supported_claims`, is `Error::MalformedClaim` from
  `verify_claims` and `check_well_formed`, before any of its regexes is
  compiled. A `catu` claim holds at most nine, one per URI component, but a
  `cath` claim can list any number of headers, each with a regex compiled
  on every check. CTA-5007-B 4.6.10 has recipients limit the computation a
  regex claim can consume. Only the claims a verification reads count: not
  one in `not_relevant`, for example. `TokenBuilder::validate_claims`
  refuses to sign such a token.

### Added

- `VerificationOptions::max_regexes` sets that limit.
- `VerificationOptions::client_certificate_keys` checks the `cattpk` claim
  (CTA-5007-B 4.6.18) against the public keys, as DER SubjectPublicKeyInfo,
  of the certificates in the client's TLS or QUIC chain. A token whose
  `cattpk` isn't one of them is rejected with the new
  `Error::InvalidTlsKeyClaim`, compared byte for byte, as is every `cattpk`
  token when no keys are given (no client certificate, or not over TLS). As
  for the other claims recipients MAY support, `cattpk` is ignored without
  the option. A key that isn't an SPKI is `Error::InvalidOptions`. The crate
  doesn't parse certificates or validate the chain.
- `VerificationOptions::client_location(latitude, longitude)` checks the
  `catgeocoord` claim (CTA-5007-B 4.6.15): the client must be within one of
  its circles, measured along the WGS84 geodesic (Vincenty's formula), or
  the token is rejected with `Error::InvalidGeoClaim`. For nearly antipodal
  points, where the formula doesn't converge, the check fails closed. As
  4.6.15 requires `catgeocoord` to be encrypted and this crate's tokens
  aren't, a token carrying one is `Error::MalformedClaim` unless
  `allow_unencrypted_catgeocoord` is set (not conformant), which now also
  applies here, not only to `supported_claims`.
- Without `client_geohash`, `client_location` checks the `geohash` claim
  too (4.6.16, CTA-5009-A 14), so one location serves both claims and they
  can't disagree: the location is encoded as a geohash as long as the
  claim's longest one, and the client must be in one of its cells, or the
  token is rejected with `Error::InvalidGeoClaim`. A point on an edge
  between cells is in the one to its north or east, and latitude 90 and
  longitude 180 in the top and rightmost cells. The encoding is exact up to
  18 characters, and a longer geohash (only with
  `allow_unencrypted_precise_geohash`) matches no location. An explicit
  `client_geohash` wins, the rules for precise and CRS-wrapped geohashes
  are unchanged, and `check_well_formed` reads `geohash` with either
  option.
- `VerificationOptions::client_altitude(meters)` checks the `catgeoalt`
  claim (4.6.17): the altitude must be within the claim's altitude plus or
  minus its deviation, inclusive.
- Both claims are ignored without their option, as for the other claims
  recipients MAY support, and claims in a coordinate system other than WGS84
  (a CRS wrapper) are `Error::MalformedClaim`.
- `Error::category()` returns an `ErrorCategory`: `Malformed`, `Untrusted`,
  `Unauthorized`, `Expired`, `NotYetValid`, `Unverifiable` or `Recipient`.
  A recipient mapping errors to its protocol's responses usually answers a
  malformed token, an excluded request, an expired token and its own
  misconfiguration differently. A category describes the error, not the
  token, and follows CTA-5007-B 4.3.1.2's split between valid and
  acceptable tokens: `Malformed` and `Untrusted` (not signed with a key and
  algorithm the recipient accepts) errors mean the token is not valid, so a
  `catif` claim (4.9.1) never applies to it; `Unauthorized`, `Expired`,
  `NotYetValid` and `Unverifiable` are for a token that is valid but
  unacceptable, if it's valid at all; `Recipient` is the recipient's own
  configuration or a bug. The split tells a recipient whether `catif` may
  apply only once `verify_with_key` has succeeded and `check_well_formed`
  has passed with the same options, including `supported_claims`:
  `verify_claims` alone doesn't check the signature, and reports `exp`,
  `nbf`, `iss` and `aud` before claim shapes. `Untrusted` is kept apart
  from `Malformed` so logs and metrics can tell a forged or wrong-key token
  from a garbled one. A `match` on `Error` needs a wildcard arm, where a
  variant added later would land unnoticed; matching on its category
  instead, a new variant comes with the right one. `ErrorCategory` is
  `#[non_exhaustive]` too.
- `VerificationOptions::client_fingerprints` checks the `catnetprint` claim
  against whichever of the client's fingerprints it names, so a recipient
  that computes several (JA3, JA4, JA4H and so on) passes them all instead of
  reading the claim to learn which type to pass. The value of that type is
  compared case-insensitively, as before, and a different value is
  `Error::InvalidNetworkFingerprintClaim`. A claim naming a type that wasn't
  given can't be checked, so it fails closed with `Error::UnverifiedClaim`
  (CTA-5007-B 4.3.1.2). A type given twice, or the option with
  `fingerprint_type` or `fingerprint_value`, is `Error::InvalidOptions`.
  `fingerprint_type` and `fingerprint_value` are unchanged: a claim of
  another type is still `InvalidNetworkFingerprintClaim`.
- `VerificationOptions::refuse_unchecked_claims(true)`, off by default,
  refuses a token carrying a claim that restricts the request but isn't
  checked, with `Error::UnverifiedClaim` naming the claim and the option
  that checks it: `catalpn`, `cattpk`, `catgeoiso3166`, `geohash`,
  `catgeocoord` and `catgeoalt` without their context, `catreplay` 1 or 2
  without `verify_catreplay` (0 permits replay, restricting nothing, 4.6.6),
  `moqt` and `moqt-reval` without `verify_moqt`, and `catpor` (4.6.7), which
  the crate never applies. A recipient that must not accept a restriction
  it can't enforce no longer needs its own list of claim keys, which went
  stale whenever the crate added a claim. A claim in `not_relevant` (which
  can list these claims under the option) or in `supported_claims` isn't
  refused, and a claim in both is `Error::InvalidOptions`, as is
  `catreplay` in `not_relevant` under `verify_moqt`, which reads it for
  MoQ's single-connection rule. `moqt` and
  `moqt-reval` are looked for under `moqt_claim_labels`, which must differ
  under the option as under `verify_moqt`. `catr`, `catifdata`, `catif`,
  `catm` under `verify_moqt` and
  unknown claim keys are still ignored. Before a claim is refused, its
  shape is checked as `supported_claims` checks it, so a malformed one is
  `Error::MalformedClaim`, and `check_well_formed` checks the same shapes
  under the option. It's stricter than CTA-5007-B 4.3.1.5 allows, so
  conformant tokens may be refused, but it never accepts a token the
  default would refuse. Every claim key the crate names is now classified
  for this, and the build fails for one that isn't.

## [0.8.2] - 2026-12-07

0.8.2 rejects CATU and CATH regex syntax that the POSIX edition CTA-5007-B
cites leaves undefined, so a pattern can't mean one thing here and another
to a different recipient. It adds an option to leave out the CWT tag, as
the spec's example tokens do, and forbids unsafe code in the crate.

### Tokens now rejected

- A CATU or CATH regex with a repetition operator straight after another
  (`*?`, `+?`, `??`, `**`, `a{2}*`, `{m,n}?`), or with nothing to repeat
  (first in the pattern, or right after `(`, `|` or `^`). CTA-5007-B 4.6.10
  specifies the ERE syntax of IEEE Std 1003.1-2017, whose section 9.4.6
  leaves these undefined. 0.8.1 accepted them with the Rust engine's
  meanings, such as `a+?` for a shortest match of one or more `a`, where
  other recipients could read `(a+)?`. Also rejected: a `{` that doesn't
  begin an interval `{m}`, `{m,}` or `{m,n}`, which POSIX leaves undefined
  too, and which the Rust engine read as one when spaced (`{1, 2}`); a
  literal brace is `\{`. They're now `Error::MalformedClaim`
  ("Unsupported CATU regex syntax") from `verify_claims`,
  `check_well_formed`, the claim builders and `TokenBuilder::sign` with
  `validate_claims`.

### Added

- `TokenBuilder::cwt_tag(false)` signs a token whose encoding leaves out the
  CWT tag (61), so it starts with the COSE_Mac0 (17) or COSE_Sign1 (18) tag,
  as the CTA-5007-B Annex A example tokens do. The tag is optional
  (RFC 8392 §6), and some recipients reject tokens that carry it.
  `Token::with_cwt_tag` does the same for a decoded token, and
  `Token::cwt_tag` reports the setting. The default is unchanged: tokens
  start with the CWT tag, and decoding accepts either form.

### Changed

- The crate is `#![forbid(unsafe_code)]`. It had no unsafe code; now it
  can't gain any.

## [0.8.1] - 2026-12-06

0.8.1 makes `verify_claims` faster for tokens with `catu` or `cath` regexes,
and changes no behaviour.

### Changed

- `verify_claims` compiles each `catu` and `cath` regex once. Since 0.8.0
  it compiled each twice: once when checking every claim's shape, and again
  when matching the claim against the request. The shape check's parsed
  claims are now reused for matching. It also no longer repeats the `cnf`,
  `catdpop` and `supported_claims` checks after the shape check has made
  them. Errors, their messages, and which tokens are accepted are unchanged.

## [0.8.0] - 2026-12-06

0.8 separates a malformed token from a request it doesn't allow: a malformed
claim is now `Error::MalformedClaim`, wherever it's found, and the per-claim
errors mean only a mismatch. Signing with `validate_claims` refuses more of
the tokens verifiers would reject, a recipient can opt in to checking the
claims it supports beyond those `verify_claims` acts on, and the APIs
deprecated in 0.4 and 0.6 are removed. `cath` error messages no longer quote
parts of the claim that could hold a credential. See "Migrating from 0.7" for
the changes code may need.

### Security

- Error messages for a malformed `cath` claim no longer quote any part of
  it that could hold a credential: a regex group value, a match key that
  isn't a match type code, the part of a regex pattern its syntax check
  objected to (a POSIX class name, an escaped character), or a claim key
  that isn't a header name (text inside a non-text key, or a text key that
  isn't a valid name, such as `"Authorization: Bearer ..."`). A `cath` value
  can be built around a credential, and 0.7.0 and 0.7.1 quoted these in
  `Error::InvalidHeaderClaim` messages from `verify_claims` and
  `check_well_formed`, which callers may log. They're now described by kind,
  length or position only, in what is now `Error::MalformedClaim` (see
  Changed). `catu` messages still quote them.

### Tokens now rejected

With default options, `verify_claims` rejects no token 0.7.1 accepted, apart
from one edge case: a `cath` claim keyed by a name that isn't an RFC 9110
header name, which 0.7.1 matched if the caller passed a request header with
that same invalid name. Errors change type, though (see Changed). The new
rejections are:

- at signing: `TokenBuilder::validate_claims` and the JavaScript `signToken`
  refuse a malformed `catv`, `catu`, `catnetprint`, `cnf`, `moqt` or
  `moqt-reval` claim (see Changed);
- when opted in: a malformed claim listed in
  `VerificationOptions::supported_claims`, and any listed `catgeocoord`
  unless `allow_unencrypted_catgeocoord` is set (see Added).

### Added

- `Token::cath_claim()`: parses the `cath` claim as the verifier does,
  returning each header name with its matches (`cath::Headers`), so a caller
  can read a token's header restriction without re-parsing the CBOR. It
  fails with `Error::MalformedClaim` (claim `"cath"`), whose reasons quote no
  value or pattern. The JavaScript binding has `Token.cathClaim()`.
- `catif::validate` is public: it checks a `catif` claim, such as one read
  from a token, as `catif::create` does, failing with `Error::MalformedClaim`
  (claim `"catif"`). The JavaScript binding's `Token.catifClaim()` uses it.
- `TokenBuilder::moqt_reval_label`: tells `validate_claims` which label a
  `moqt-reval` claim is under, as `moqt_label` does for `moqt`. A label named
  for `moqt-reval` isn't read as `moqt`. The JavaScript `signToken` passes
  `moqtLabels.reval`.
- `VerificationOptions::supported_claims`: a recipient lists claims it
  supports beyond those `verify_claims` acts on (`catr`, `catif`,
  `catifdata`, `catpor`, `cattpk`, `catgeocoord`, `catgeoalt`, and `catalpn`,
  `catgeoiso3166`, `geohash` and `catreplay` without their context), and a
  malformed copy then fails `verify_claims` and `check_well_formed` with
  `Error::MalformedClaim`. Unlisted claims are still ignored, as CTA-5007-B
  4.5 has recipients ignore claims they don't support. `catifdata` may be
  outside a `catif` claim, a rule for issuers only; `catr` is checked only
  against 4.9.2's CDDL, as unsuitable parameters mean the token isn't
  renewed, not that it's invalid; and geographic claims with a CRS wrapper
  are rejected, as this crate supports only WGS84. A listed `catgeocoord`
  is rejected, since 4.6.15 has recipients treat one that isn't encrypted as
  invalid and this crate's tokens aren't encrypted, unless the new,
  non-conformant `VerificationOptions::allow_unencrypted_catgeocoord` is set.
  Listing any other claim fails with `Error::InvalidOptions`. The JavaScript
  binding has `supportedClaims` and `allowUnencryptedCatgeocoord`.

### Changed

- **Breaking (signing):** `TokenBuilder::validate_claims`, and so the
  JavaScript `signToken`, which always validates, now also check `catv`
  (only 1), `catu` (its structure, every regex as verifiers compile it, and
  every hash's length), `catnetprint` at the default label, the shape of
  `cnf`, and in a MoQ token the `moqt` and `moqt-reval` claims. A token
  verifiers would reject for any of these is no longer signed. Code that signs
  such tokens on purpose, for negative tests, can leave `validate_claims` off
  in Rust; JavaScript tests need to encode those tokens by hand.
- **Breaking (errors):** a malformed claim now has its own error,
  `Error::MalformedClaim { claim, reason }`, so a recipient can tell a token
  its issuer shouldn't have minted from a request the token doesn't allow
  (to answer "malformed token" rather than "unauthorized", or to count issuer
  errors). `claim` is the claim's name as `claim_name` gives it (`"catu"`,
  `"cath"`, `"catnip"`, `"moqt"`, `"moqt-reval"`, `"cnf"`, `"catv"` ...). It's
  raised wherever a claim is read or built: `verify_claims`,
  `check_well_formed`, `TokenBuilder::sign` with `validate_claims`, the claim
  builders (`catm::create`, `cath::create`, `catnip::create`, `catr::create`,
  `catif::create` and the others), and the accessors and parsers
  (`Token::catu_claim`, `CatuClaim::from_cbor`, `UriComponent::from_str`,
  `CatuClaim::with`, `Token::moqt_claim(_at)`, `Token::moqt_reval_at`,
  `parse_moqt_reval`, `Token::dpop_settings`, `catnip::parse_strict`,
  `catnip::parse_allowing_precise`, `catnip::parse` and
  `NetworkIdentifier`'s parsers). Its reasons no longer start with the
  claim's name (`"catr: "`, `"catif: "` ...), which the message now gives.
  - `InvalidUriClaim`, `InvalidHeaderClaim`, `InvalidMethodClaim`,
    `InvalidNetworkClaim`, `InvalidNetworkFingerprintClaim`,
    `InvalidAlpnClaim` and `InvalidGeoClaim` now mean only that the request
    doesn't satisfy a well-formed claim. Each used to cover a malformed claim
    too.
  - `InvalidClaimValue` was the error for most other malformed claims
    (`catv`, `cnf`, `catreplay`, `catdpop`, `catif`, `catifdata`, the MAY
    claims, catnip entries, MoQ single-connection use without `cti` and
    `exp`). Those are `MalformedClaim` now. A check enabled without the
    request detail it needs (`verify_catu` without `uri`, `verify_catm`
    without `http_method`, `verify_catnip` without `client_ip` or
    `client_asn`, `verify_catnetprint` without the fingerprint, `verify_moqt`
    without `moqt_request`) was `InvalidClaimValue` too, and is now
    `UnverifiedClaim`, the error for a restrictive claim given no context.
    `InvalidClaimValue` remains only for a `uri` that doesn't parse.
  - `verify_claims` checks every claim's shape, as `check_well_formed`
    does, before it matches any claim against the request or reports one
    as missing its context. So a malformed claim is `MalformedClaim`
    whatever the other claims are: it isn't hidden behind an earlier
    claim's `UnverifiedClaim` or mismatch, or behind a `cnf` without a
    verified proof. `exp`, `nbf`, `iss` and `aud` are still checked first.
  - A `cath` key that isn't an RFC 9110 header name (a token) is now
    malformed when verifying too, as it already was when building or
    signing: `verify_claims`, `check_well_formed` and `cath_claim` reject it
    with `MalformedClaim`. Before, `check_well_formed` accepted it and
    `verify_claims` reported `InvalidHeaderClaim`, as no request has such a
    header. An empty `cath` is still well-formed (4.6.13's CDDL is
    `{ * text => match }`), and still refused only by `cath::create` and
    `validate_claims`.
  - `check_well_formed` now fails only with `MalformedClaim`,
    `UnsupportedVersion` or `InvalidOptions`.
  - The JavaScript `CatError` has the code `"MalformedClaim"` and a `claim`
    property naming the claim (`undefined` for other codes).

#### Migrating from 0.7

- Errors: match `Error::MalformedClaim { claim, .. }` where you matched a
  claim's variant, or `InvalidClaimValue`, for a malformed claim; match the
  claim's own variant for a request it excludes; and match `UnverifiedClaim`
  for a check enabled without its request detail. Code matching
  `InvalidMoqtClaim` or `InvalidRenewalClaim` matches `MalformedClaim` with
  `claim` `"moqt"`, `"moqt-reval"` or `"catr"`. `check_well_formed` is still
  there to check a token without a request. In JavaScript, check
  `e.code === "MalformedClaim"` and `e.claim`.
- `Token::verify(key)` becomes
  `Token::verify_with_key(VerifyingKey::HmacSha256(key))` for an HMAC
  secret, or the `VerifyingKey` for the token's algorithm.
- `VerificationOptions::moqt_dpop_verified` becomes `dpop_verified`.
- An issuer that signs with `validate_claims` and puts a `moqt-reval` claim
  under a label other than the default sets `moqt_reval_label`, as it sets
  `moqt_label` for `moqt`.
- Tests that sign malformed tokens on purpose leave `validate_claims` off in
  Rust; JavaScript tests encode those tokens by hand.
- A recipient that supports claims beyond those `verify_claims` acts on, and
  wants a malformed one rejected, lists them in `supported_claims`.

### Removed

- **Breaking:** `Token::verify(&[u8])`, deprecated since 0.4.1. It took the
  algorithm from the token's own `alg` header, so given a public key it
  accepted an HMAC token forged with that key. Use `Token::verify_with_key`
  with a `VerifyingKey`, which pins the algorithm to the key; for an HMAC
  secret, `VerifyingKey::HmacSha256(key)` (or the length-checked
  `VerifyingKey::hmac_sha256(key)?`) does what `verify` did.
- **Breaking:** `VerificationOptions::moqt_dpop_verified`, the field and the
  builder method, deprecated since 0.6.0. Use `dpop_verified`, which applies
  to every token with a `cnf` claim, MoQ or not.
- **Breaking:** `Error::InvalidMoqtClaim` and `Error::InvalidRenewalClaim`,
  and their JavaScript codes. A malformed `moqt`, `moqt-reval` or `catr`
  claim is `Error::MalformedClaim`, and neither error had another use: a
  request the `moqt` claim doesn't allow is `MoqtNotAuthorized`, and `catr`
  is only built and parsed, never checked against a request.

## [0.7.1] - 2026-12-05

0.7.1 adds two things for recipients, and changes no default. A recipient can
accept tokens without an `aud` while still checking a present one, and can
tell a malformed token from a request the token doesn't allow.

### Added

- `VerificationOptions::allow_missing_aud`: accept a token without an `aud`
  while still matching a present one against the expected audiences.
  CTA-5007-B 4.6.2 constrains only a present `aud`, so this is conformant.
  It's off by default, since a token without an `aud` names no recipient and
  every recipient that shares the key accepts it. Setting it together with
  `require_aud` fails with `Error::InvalidOptions`.
- `Token::check_well_formed(&options)`: checks the claims `verify_claims`
  reads with the same options, without the request, the time or the
  recipient's identity. Each claim's error type covers both a malformed claim
  and a request it doesn't allow; an error from this check means the token is
  malformed, and once it passes a `verify_claims` error means the request
  doesn't fit. The JavaScript binding has `Token.checkWellFormed(options)`.

### Changed

- `verify_claims` now compiles every `catu` regex, and checks every `catu`
  and `cath` hash's length, before matching any, so a malformed claim is
  reported as malformed whatever the URI. It used to report a request
  mismatch when an earlier match failed first. The error type
  (`InvalidUriClaim`, `InvalidHeaderClaim`) is unchanged.
- `verify_claims` checks a `catnetprint` claim's whole shape before comparing
  it with the request's fingerprint, for the same reason.

## [0.7.0] - 2026-12-04

0.7 completes CTA-5007-B's claim set. Map keys can be text and arrays, so
`cath` and `catif` tokens decode; `cath`, which recipients MUST support, is
enforced; every CAT claim has a builder; and the claims recipients MAY
support can be checked on request. See "Migrating from 0.6" for the changes
code may need.

### Security

- CATU regular expressions were compiled with the regex engine's own, much
  larger limits. They're now compiled within limits sized for URI matching,
  as CTA-5007-B 4.6.10 requires of recipients.

### Tokens now rejected by default

Each of these was accepted by 0.6 and is rejected by `verify_claims` in 0.7;
see [Migrating from 0.6](#migrating-from-06):

- a CATU regex longer than `MAX_CATU_REGEX_LEN`, or over the compiled-size or
  nesting limits;
- an empty `cath` claim (`{}`), when no request headers are given and the
  claim isn't declared `not_relevant`.

0.6 couldn't decode text or array map keys, or unassigned CBOR simple
values, so it rejected tokens holding them, including any `cath` claim with
members. 0.7 decodes them. A `cath` claim is then checked against the
request headers, and the token is rejected when none are given (unless
`cath` is declared `not_relevant`). The `catalpn`, `catgeoiso3166` and
`geohash` checks run only when their context is given, so they reject
nothing by default.

### Changed

- **Breaking:** map keys can be text, or arrays of integers and text, as well
  as integers. CWT and COSE labels are integers or text (RFC 8392, RFC 9052),
  `cath` keys are header names (CTA-5007-B §4.6.13), and `catif` keys can be
  text or arrays (§4.9.1). Maps are keyed by the new
  `MapKey` type: `CborValue::Map`, `ClaimsMap` (so `Claims::custom`) and
  `HeaderMap` (so `Header::protected` and `unprotected`) are now
  `BTreeMap<MapKey, CborValue>`. Before, a token with any non-integer map key
  failed to decode, including CTA-5007-B's own example A.2 (a `catif` claim
  with a `Location` header) and any token with a `cath` claim.
  - Claims and header parameters with text labels decode into `custom` and
    the header maps, and are ignored by verification like any unknown claim.
    They're never registered claims: a text `"aud"` isn't `aud` (3).
  - A text header label listed in `crit` is not understood, so the token is
    rejected, as for any unknown critical label.
  - Map keys of any other type (byte strings, floats, booleans, null, maps,
    tags, and arrays nested in an array key) are rejected with
    `Error::InvalidFormat`. An array key counts as one nesting level toward
    `MAX_NESTING_DEPTH`.
  - Maps encode with integer keys first (numerically), then text keys
    (bytewise), then array keys, so integer-keyed maps encode as before.
- **Breaking:** CATU regular expressions are compiled within resource limits,
  as CTA-5007-B 4.6.10 requires of recipients: a pattern longer than
  `MAX_CATU_REGEX_LEN` (1024 bytes), whose compiled form exceeds
  `MAX_CATU_REGEX_SIZE` (64 KiB), or nested deeper than
  `MAX_CATU_REGEX_NEST` (32) is rejected with `Error::InvalidUriClaim`.
  Before, patterns compiled with the regex engine's much larger defaults.
- **Breaking:** `MoqtScope::new` and `MoqtScope::from_action_codes` sort a
  scope's action codes in ascending order and drop duplicates, so a `moqt`
  claim has one encoding. Tokens built from unsorted or repeated actions encode differently
  than before, but authorize the same requests: the actions are a set.
  Decoding is unchanged, and still accepts any order and duplicates.
- The claim helpers and the verifier share their `catm` and `catreplay`
  checks, so their error messages now match: `catm::create` reports the
  verifier's (`CATM claim lists no methods`, for example), and the verifier
  reports `catreplay::create`'s (`catreplay 7 isn't defined; use 0, 1 or 2`).
  The error variants are unchanged.
- `verify_claims` parses the `catu` claim with `CatuClaim::from_cbor` before
  evaluating any match, so a malformed claim is reported as malformed even
  when an earlier match also fails. Before, verification stopped
  at the first failure in claim order. Which tokens are accepted is
  unchanged, and so are the error variant (`InvalidUriClaim`) and messages.
- **Breaking:** the `cath` claim (CTA-5007-B §4.6.13, which recipients MUST
  support) is enforced. 0.6 couldn't decode one with members, as its keys are
  text, and ignored an empty one. Now that such tokens decode, `cath` is a
  restrictive claim like `catu`: checked against the request headers passed with
  `VerificationOptions::request_header` / `request_headers`, and rejected
  (`UnverifiedClaim`) when none are passed, unless listed in `not_relevant`.
  Every member needs a header of that name (compared case-insensitively) whose
  combined value matches as `catu` values do; a missing or empty header never
  satisfies one. Field lines are combined with `", "`, `Cookie` lines with
  `"; "`. A malformed claim, including one listing a header twice, is
  rejected with the new `Error::InvalidHeaderClaim`, as is a mismatch.
  Its messages quote neither header values nor the claim's values and
  patterns, which can be credentials. Under `verify_moqt`, `cath` isn't
  exempt, unlike `catm`.

#### Migrating from 0.6

- The claim accessors and builder methods take `impl Into<MapKey>`, so calls
  with integer labels compile unchanged: `get_custom_claim`,
  `get_custom_string`, `get_custom_int`, `get_custom_binary`,
  `has_custom_claim`, `Claims::with_custom_*`, and `TokenBuilder::custom_*`.
  `custom_map` and `with_custom_map` take any iterator of `(impl
  Into<MapKey>, CborValue)` pairs, so a `BTreeMap<i32, CborValue>` still
  works.
- Direct map lookups need a `MapKey`:
  `claims.custom.get(&100)` becomes `claims.custom.get(&MapKey::from(100))`
  (or `token.get_custom_claim(100)`), and `header.protected.get(&labels::KID)`
  becomes `header.protected.get(&MapKey::from(labels::KID))`. Inserting takes
  `.into()`: `map.insert(labels::KID.into(), value)`.
- Building a nested map: `CborValue::Map(btree_map_of_i32)` becomes
  `CborValue::map(btree_map_of_i32)`, which takes any iterator of
  `(impl Into<MapKey>, CborValue)` pairs.
- Reading a nested map: `CborValue::get(key)` looks up a key in a map value,
  so `if let CborValue::Map(m) = v { m.get(&1) }` can become `v.get(1)`.
- Matching on a key: `match *key { 1 => .. }` becomes
  `match key.as_int() { Some(1) => .. }`, or match on `MapKey::Int(1)`.
- The `catu`, `catr`, `catdpop` and `catnetprint` builders still take
  integer-keyed maps.
- An issuer whose CATU regexes exceed these limits must simplify them.
  Ordinary path, host and extension patterns are far below them.
- A verifier that may see tokens with `cath` passes the request's header
  field lines (`request_header`, once per line; `request_headers` with none
  for a request that has no headers). It lists `cath` in `not_relevant` only
  where there's no HTTP request at all (for example, MoQ over native QUIC).
- An issuer that compares `moqt` claims byte for byte, or hard-codes their
  encoding, should expect scope actions sorted and deduplicated.
- The new verification options are builder methods on `VerificationOptions`,
  which is `#[non_exhaustive]`, so adding them breaks no caller.

### Added

- `MapKey`, with `as_int`, `as_text`, `From` conversions from integers,
  strings and `Vec<MapKey>`, and `Display`.
- `CborValue::map` and `CborValue::get`.
- `CborValue::Undefined` and `CborValue::Simple(u8)`: CBOR's `undefined` and
  unassigned simple values (0-19 and 32-255) decode and re-encode, so an
  unknown claim holding one no longer makes the token undecodable. The
  reserved values 24-31 are still rejected. `Simple(20)` to `Simple(23)`
  encode as `false`, `true`, `null` and `undefined`.
- `MAX_CATU_REGEX_LEN`, `MAX_CATU_REGEX_SIZE` and `MAX_CATU_REGEX_NEST`.
- `TokenBuilder::validate_claims`, an opt-in check at `sign` of the claims
  verifiers would reject for their format, whatever wrote them, including
  `custom_cbor`, `custom_int` and `custom_array`. It applies the claim
  helpers' and the verifier's own checks: `catreplay` must be 0, 1 or 2;
  `catm`, `catr`, `catdpop` and `catnip` must be what `catm::create`,
  `catr::create`, `catdpop::parse` and `catnip::parse_strict` accept (so no
  precise `catnip` entries); and, in a token with a `moqt` claim, `catreplay`
  1 needs both `cti` and `exp`. The errors are the variants the helpers and
  verifier return. It's off by default, because `custom_*` is how negative
  tests and test vectors build malformed tokens.
- `TokenBuilder::moqt_at`, which writes the `moqt` claim under another label,
  as `VerificationOptions::moqt_claim_labels` reads it, so `validate_claims`
  knows the token is for MoQ. `TokenBuilder::moqt_label` names such a label
  for a `moqt` claim written another way, such as with `custom_cbor`.
- `TokenBuilder::allow_unencrypted_precise_catnip`, the issuing side of
  `VerificationOptions::allow_unencrypted_precise_catnip`: with
  `validate_claims`, `catnip` is checked with `catnip::parse_allowing_precise`,
  so a claim built with `catnip::create_allowing_precise` can be signed. **Not
  CTA-5007-B conformant**, as for the verifier option. ASN ranges and ASN 0
  are still refused.
- Names for codes: `cwt_keys`, `cat_keys`, `moqt_keys`, `cose_labels` and
  `replay_values` each have `name(code)` and `from_name(name)`
  (`cat_keys::name(312)` is `Some("catu")`), and the crate-level
  `claim_name(label)` and `claim_label(name)` cover every claim key in
  `cwt_keys`, `cat_keys` and `moqt_keys`. Names are the spec spellings
  (`moqt-reval`; `reuse_detection` for catreplay 2, as the `catreplay`
  builder spells it), and `from_name` is exact and case-sensitive. The names
  of `catnetprint`, `moqt` and `moqt-reval` describe their provisional
  default keys, not a label a verifier overrides. `MoqtAction::from_name`
  reads the draft's names (`"SUBSCRIBE_NAMESPACE"`), as `Display` writes
  them.
- A typed `catu` (URI) claim, `CatuClaim`, with `UriComponent` (`code`,
  `from_code`, `as_str`, `FromStr`, `Display`) and `UriMatch` (`Exact`,
  `Prefix`, `Suffix`, `Contains`, `Regex`, `Sha256`, `Sha512_256`, with
  `match_type` and `type_name`). Build one with `CatuClaim::new().with(..)`
  and set it with `TokenBuilder::catu`; read one back with
  `Token::catu_claim`. `CatuClaim::from_cbor` applies the verifier's shape
  rules with its messages, and `to_cbor` encodes as the `catu::*` builders
  do, which still work. A component holds at most one match of each type, so
  `with` fails with `Error::InvalidUriClaim` for a second match of a type
  the component already has, rather than dropping a restriction.
  `with_unrestricted` lists a component with no match, as a decoded claim
  can, so it re-encodes as signed.
- `VerificationOptions::request_header` and `request_headers`, the request
  headers for the `cath` check, and `Error::InvalidHeaderClaim`.
- `cath::create`, a builder for the `cath` claim from header names and
  `catu`-style match conditions. It refuses an empty claim, names that aren't
  RFC 9110 tokens or that repeat ignoring case (CTA-5007-B §4.6.13 forbids
  issuing those), and conditions the verifier rejects, including regexes and
  hashes that aren't 32 bytes. `TokenBuilder::validate_claims`, and so the JS
  `signToken`, checks a hand-built `cath` the same way.
- `catif`, a builder for the `catif` claim (CTA-5007-B §4.9.1): `Action`
  (status, headers, kid), `HeaderValue` and `Part` (text, an integer replacer
  such as `catif::URI`, or a claim set for the recipient to sign, with null
  `iss` / `iat` for it to fill in). `catif::create` refuses a status outside
  100-599, invalid or repeated header names, control characters in header
  text or the kid, empty part arrays, more than `MAX_HEADER_VALUE_ELEMENTS`
  (49) array elements in one action's headers (arrays inside token claim sets
  included), nulls other than `iss` and `iat`, and token claim sets that
  `validate_claims` would refuse. It reproduces
  CTA-5007-B's A.2 claim. `TokenBuilder::validate_claims`, and so the JS
  `signToken`, checks a hand-built `catif` the same way.
- Builders for the claims recipients MAY support, each checked by
  `TokenBuilder::validate_claims` (and so the JS `signToken`) the same way:
  - `catpor::create` (§4.6.7): a probability from 0 to 1, an id that's a byte
    string or names another claim (which must be a byte string, such as
    `cti`), and an optional expiration. It reproduces §4.6.7.1's example.
  - `catalpn::create` (§4.6.12): 1 to 50 distinct ALPN protocol IDs.
  - `catgeocoord::create` (§4.6.15): WGS84 locations. The claim MUST be
    conveyed encrypted and this crate's tokens aren't, so `validate_claims`
    refuses it unless `TokenBuilder::allow_unencrypted_catgeocoord(true)` is
    set, which isn't conformant.
  - `catgeoalt::create` (§4.6.17): an altitude and a non-negative deviation.
  - `cattpk::create` (§4.6.18): a DER SubjectPublicKeyInfo, parsed to check.
  - `catifdata::text`, `list` and `template` (§4.7.3): text for the token a
    recipient signs when acting on `catif`, and a template, with replacers,
    for a `catif` token's claim set, as in §4.9.1.2. Issuers "MUST NOT" use
    it elsewhere, so `validate_claims` refuses it in a token unless
    `TokenBuilder::catif_response(true)` marks it as one issued in response
    to a `catif` claim.
- Opt-in verification of three claims recipients MAY support, each checked
  only when its context is given and ignored otherwise:
  - `catalpn` (§4.6.12): `VerificationOptions::tls_alpn`, `tls_alpn_unknown`
    and `not_over_tls`. The ALPN must be listed, byte for byte; an unknown
    ALPN or a request not over TLS is rejected. New `Error::InvalidAlpnClaim`.
  - `catgeoiso3166` (§4.6.14): `client_country` and `client_region`. A
    country code matches any of its regions; a region code needs that region.
    A claim with an invalid code is rejected. New `Error::InvalidGeoClaim`.
  - `geohash` (§4.6.16): `client_geohash`, matched by prefix. A geohash
    longer than 4 characters (which must be encrypted) or wrapped in a CRS
    tag (only WGS84 is supported) makes the token invalid;
    `allow_unencrypted_precise_geohash` is the non-conformant opt-out.
- `geohash::create`, and the non-conformant `create_allowing_precise` with
  `TokenBuilder::allow_unencrypted_precise_geohash`. `validate_claims` also
  checks `geohash` and `catgeoiso3166`.
- `catr::automatic_renewal_with`, automatic renewal with the parameters
  §4.9.2.1 allows it: a cookie name (3), a header name (4) and a redirect
  status code (7), each used when the token arrived that way.
  `catr::automatic_renewal` is unchanged.

### Fixed

- `VerificationOptions` with `verify_moqt` on and `moqt_claim_labels` whose
  `moqt` and `reval` labels are equal are rejected as contradictory
  (`Error::InvalidOptions`). Before, `moqt-reval` was read from the `moqt`
  claim: verification of any token with a `moqt` claim failed with a
  misleading `InvalidMoqtClaim`.
- Signing or encoding a token whose claim or header values nest deeper than
  the decoder accepts (`MAX_NESTING_DEPTH`, counted the same way) fails with
  `Error::InvalidFormat`. Before, such a token signed but could never be
  decoded, and encoding recursed without a bound. The depth is checked
  before the claims are copied or encoded, so neither recurses past the
  limit.

## [0.6.0] - 2026-12-04

### Security

Verification failed open in several places, accepting tokens it should have
rejected. Upgrading is recommended; see "Migrating from 0.5" for the changes a
verifier may need.

- A token with an `aud` claim was accepted by any recipient that didn't set
  an expected audience. It's now rejected unless the audience matches.
- A token bound to a key with `cnf` was accepted outside MoQ without any
  proof of possession. It's now rejected unless the caller confirms one.
- Restrictive claims (`catu`, `catm`, `catnip`, `catnetprint`) were ignored
  unless the caller opted in to each check. A token carrying one is now
  rejected unless the request context to check it is given.
- An HMAC token was accepted when its MAC was computed over the COSE_Sign1
  structure rather than COSE_Mac0.

### Tokens now rejected by default

Each of these was accepted by 0.5 and is rejected by `verify_claims` (or
`verify_with_key`) in 0.6, unless the caller passes what it needs; see
[Migrating from 0.5](#migrating-from-05) for each:

- an `aud` claim, when no expected audience is set;
- a `catv` claim other than 1;
- a `cnf` claim, when `dpop_verified` isn't set;
- a `catu`, `catm`, `catnip` or `catnetprint` claim, when its request context
  isn't given (or the claim isn't declared `not_relevant`);
- an HMAC computed over the COSE_Sign1 structure;
- a `catnip` claim with a full address or a prefix longer than /24 or /56;
- a CATU regex using syntax that isn't POSIX ERE;
- a `catm` claim whose methods differ from the request's only in case, or
  that is empty or has a member that isn't text;
- a `catdpop` claim of the wrong shape, or whose `crit` lists a setting this
  crate doesn't understand;
- under MoQ, `catreplay` 1 without `verify_catreplay` and `token_seen_before`.

### Changed

- **Breaking:** `RegisteredClaims.aud` is an `Option<Audience>`. The new
  `Audience` enum is `One(String)` for a text `aud` or `Many(Vec<String>)` for
  an array, which RFC 8392 allows. Before, `aud` was an `Option<String>`, an
  array `aud` was held outside `Claims`, and modifying a decoded token's
  claims dropped it on re-encoding (see Fixed). `Audience` has `iter()` and
  `contains()`, and converts from `&str`, `String` and `Vec`.
- **Breaking:** `Token::audience()` returns `Option<&Audience>`, the `aud`
  claim in the form it's encoded. It returned `Option<&str>`, which was `None`
  for any array, so a caller treating `None` as "no audience restriction"
  skipped the check for array-form tokens. For matching, use
  `Token::audiences()` (unchanged: every audience, in either form),
  `Audience::contains`, or `VerificationOptions::expected_audience`.
- **Breaking:** `verify_claims` rejects a token that has an `aud` claim
  unless the verifier names an audience it lists. CTA-5007-B 4.6.2 requires
  every recipient to support `aud` and identify with one of its entries
  (RFC 8392 3.1.3, RFC 7519 4.1.3). Before, `aud` was compared only when
  `expected_audience` was set, so a token issued for one recipient was
  accepted by another that didn't set it. Now a present `aud` with no
  expected audience fails with the new `Error::UnverifiedClaim`, and an empty
  `aud` array (which lists no recipient) is always rejected. `require_aud`
  alone no longer accepts a present `aud`: it still has to match. A token
  with no `aud` is accepted as before, unless an audience is expected or
  required.
- **Breaking:** `VerificationOptions::expected_audience` (the field) is now
  `expected_audiences: Vec<String>`, for recipients that answer to several
  names. The `expected_audience(..)` builder method appends to it.
- **Breaking:** `VerificationOptions` and `RegisteredClaims` are
  `#[non_exhaustive]`, so options and registered claims can be added without
  another breaking change. Construct them with `new()` and the builder
  methods; their public fields can still be read and assigned.
- **Breaking:** `verify_claims` rejects a token whose `catv` claim isn't the unsigned
  integer 1, before checking any other claim. CTA-5007-B 4.6.8 defines only
  version 1 and requires recipients to reject a token with an unsupported
  version. Before, `catv` was never checked, so a token from another version
  of the spec, whose claims may mean something else, was accepted. Another
  unsigned integer fails with the new `Error::UnsupportedVersion`, and any
  other value (text `"1"`, a float, a negative number, a tagged value) with
  `Error::InvalidClaimValue`. A token without `catv` is version 1, and is
  accepted as before.
- **Breaking:** `verify_claims` rejects a token with a `cnf` (proof-of-possession) claim
  unless `VerificationOptions::dpop_verified` is set, for every token, not
  only under `verify_moqt`. CTA-5007-B 4.8.1 requires recipients to reject a
  `cnf` with a `jkt` member that isn't backed by a verifiable DPoP proof (RFC
  9449), and this library verifies no proof of possession. Before, outside
  MoQ, a token bound to a client key was accepted from anyone who held it.
  The error is `Error::UnverifiedClaim`, or `Error::MoqtDpopRequired` under
  `verify_moqt` as before. A malformed `cnf` (not a map, no confirmation
  method, or a `jkt` that isn't a 32-byte thumbprint) is rejected with
  `Error::InvalidClaimValue`, even when the proof is confirmed.
- `VerificationOptions::moqt_dpop_verified` (the field and the method) is
  deprecated in favour of `dpop_verified`, which it's now equivalent to.
- **Breaking:** builders that produced claim values of the wrong shape or
  meaning are removed. The claim keys stay in `cat_keys`, so most of these
  claims can still be built by hand with `custom_cbor`, following
  CTA-5007-B. `cath` and `catif` can't be yet: they need text map keys (and
  `catif` array map keys), which `CborValue` doesn't support.
  - `catpor::*` wrote an integer; the claim is `[probability, id, ?exp]`
    (4.6.7).
  - `catalpn::*` wrote text strings; the claim is an array of byte strings
    (4.6.12).
  - `cath::*`: the claim is a text-keyed map of header names to match maps
    (4.6.13), which needs text map keys, not yet supported.
  - `catgeocoord::*` wrote a map with values scaled by 10^7; the claim is an
    array of `[latitude, longitude, radius]` in decimal degrees (4.6.15).
  - `catgeoalt::*`: the claim is `[altitude, deviation]` (4.6.17).
  - `cattpk::*` wrote a hash; the claim is a byte string holding the DER
    SubjectPublicKeyInfo (4.6.18).
  - `catifdata::*`: the claim is a text string or an array of them (4.7.3).
  - `catif::*`: its keys are labels or arrays of labels, and its header maps
    are text-keyed (4.9.1).
  - `catdpop::required` set the `window` setting to 1 second; CTA-5007-B
    4.8.2 has no "required" setting. `catdpop::create` remains.
  - `catv::with_version`: recipients reject any version but 1, so the only
    useful value was 1. Use `catv::create()`, or leave `catv` out.

  Correct builders for these claims may return in a 0.6.x release, which
  would be non-breaking. `catu`, `catm`, `catreplay`, `catr`, `catv::create`,
  `catnip`, `catgeoiso3166`, `catnetprint` and `catdpop::create` remain.
- **Breaking:** the TLS fingerprint claim `cattprint` is now `catnetprint`
  (Network Fingerprint), since its fingerprint types include HTTP, TCP, DHCP
  and SSH fingerprints, not only TLS. Its claim key moves from 324 to -66000.
  324 is unassigned, but it's the next key in the CTA-5007 block and likely to
  be registered for another claim; `catnetprint` isn't part of CTA-5007-B, so
  it now uses a provisional key from the RFC 8392 Private Use range, clear of
  the MoQ placeholders. Tokens carrying the claim under 324 are no longer
  checked. Renamed, with no deprecated aliases: `cat_keys::CATTPRINT` to
  `CATNETPRINT`, the `cattprint` module to `catnetprint`, `tprint_params` to
  `netprint_params`, `VerificationOptions::verify_cattprint` (field and
  method) to `verify_catnetprint`, and `Error::InvalidTLSFingerprintClaim` to
  `InvalidNetworkFingerprintClaim`. `FingerprintType` is unchanged.
- **Breaking:** CATU regular-expression matching uses `regex-lite` instead of `regex`, which
  roughly halves the WebAssembly build (515 to 261 KiB gzipped) and shrinks
  native builds too. Patterns are limited to POSIX ERE syntax, as CTA-5007-B
  specifies (see the CATU regex entry above), so the Unicode features
  `regex-lite` lacks (`\p{…}` classes, Unicode case folding) were already
  rejected, and CATU matches run on normalized URI components, which are
  ASCII. The linear-time guarantee and the compiled-size limit are unchanged.

- **Breaking:** CATM methods are compared case-sensitively, as CTA-5007-B 4.6.11 (and
  RFC 9110 9.1) require. Before, both sides were uppercased, so a claim
  listing `GET` matched a request method `get`. A CATM claim that is empty,
  has a member that isn't text, or has more than the new `MAX_CATM_METHODS`
  (64) members is rejected with `Error::InvalidMethodClaim`; before,
  non-text members were skipped.
- **Breaking:** `verify_claims` checks a `catdpop` claim whenever it's present, as
  CTA-5007-B 4.8.2 requires of every recipient. A claim that isn't a map, a
  `crit` that isn't an array of integers or lists -1, 0 or 1, a `crit`
  listing any setting this crate doesn't understand (anything but `window`
  and `jti`), or a `window` or `jti` that isn't an unsigned integer is
  rejected with `Error::InvalidClaimValue`. Before, `catdpop` was never
  checked, so a critical setting the recipient didn't understand was
  silently ignored. `window` and `jti` values are never a reason to reject.
- **Breaking:** Under `verify_moqt`, a token with `catreplay` 1 (single-connection use) is
  rejected with `Error::UnverifiedClaim` unless `verify_catreplay` is set, so
  that the relay states whether the token was seen on another connection
  (`token_seen_before`). draft-ietf-moq-c4m-02 §3 says the relay "MUST reject
  the token on any other connection"; before, the binding went unchecked
  unless the caller opted in. Outside MoQ, `catreplay` stays opt-in, as
  CTA-5007-B 4.6.6 allows.
- **Breaking:** CATU regular expressions must use POSIX ERE syntax, which CTA-5007-B
  4.6.10 specifies, where it differs from the Rust regex syntax they're
  compiled with. A pattern is rejected (`Error::InvalidUriClaim`) if it has
  a backslash inside a bracket expression (POSIX reads `[\d]` as a
  backslash or `d`; Rust read it as any digit), a `[` inside a bracket
  expression other than a POSIX class, a set operation (`&&`, `--`, `~~`),
  an escape before a letter, digit or space (`\d`, `\w`, `\s`, `\b`,
  `\p{..}`, back-references, ...), a `(?` group or flag (`(?i)`,
  `(?:..)`), or `{,n}`. Before, these compiled with Rust's meaning and could
  match URIs the issuer didn't intend. Escaped punctuation (`\.`, `\/`)
  and POSIX classes (`[[:digit:]]`) are unaffected.
- **Breaking:** `KeyId::String` is written as the byte string of its UTF-8
  bytes. RFC 9052 3.1 makes `kid` a byte string, and the crate wrote a text
  string, so its tokens differed from other COSE implementations (and from
  the JavaScript bindings) for the same key ID. A decoded byte-string `kid`
  is `KeyId::Binary`, so a key ID set with `KeyId::string` now reads back as
  `Binary`. To keep lookups working, `KeyId` equality and hashing compare the
  bytes, whichever the variant: `KeyId::string("k1") ==
  KeyId::binary(b"k1".to_vec())`. A text `kid` from an older token still
  decodes, as `KeyId::String`.
- **Breaking:** `verify_with_key(VerifyingKey::HmacSha256(..))` verifies the MAC over the
  COSE_Mac0 structure (context `"MAC0"`, RFC 9052 6.3) only. Before, it also
  accepted a MAC computed over the COSE_Sign1 structure (context
  `"Signature1"`), which RFC 9052 doesn't define for COSE_Mac0. The
  deprecated `verify` follows, since it calls `verify_with_key`. Tokens this
  crate signs use MAC0, as do the CTA-5007-B and draft-ietf-moq-c4m HMAC
  examples.

- **Breaking:** `verify_claims` rejects a token carrying a restrictive claim
  (`catu`, `catm`, `catnip` or `catnetprint`) unless the context to check it
  is given (`uri`, `http_method`, `client_ip`/`client_asn`,
  `fingerprint_type` and `fingerprint_value`), with `Error::UnverifiedClaim`.
  CTA-5007-B 4.3.1.2 accepts a claim only if what it asserts is "true or not
  relevant to the recipient", and 4.3.1.4 grants access only to an
  acceptable token; this library can't see the request, so it can't judge
  such a claim true. Before, these claims were checked only when their
  `verify_*` flag was set, so a verifier that didn't set it accepted a token
  for any URI, method or network. Passing the context now runs the check
  without the flag; the flags still work. The new
  `VerificationOptions::not_relevant` declares claims that can't apply to
  the recipient. Under `verify_moqt`, `catm` is treated as not relevant (a
  MoQ action has no HTTP method); `catu` isn't. `catreplay` outside MoQ is
  unchanged, and claims the crate doesn't implement are still ignored.

- **Breaking:** claim builders refuse values CTA-5007-B defines as invalid, or
  that this crate's verifier rejects, so issuers find out when building
  rather than when a recipient rejects the token. These now return `Result`:
  - `catm::create`: an empty list, or more than `MAX_CATM_METHODS`, is
    refused (`Error::InvalidMethodClaim`).
  - `catreplay::create`: only 0, 1 and 2 are accepted (`Error::InvalidClaimValue`).
  - `catgeoiso3166::create` (4.6.14): an empty list, a country code that
    isn't one of the 249 assigned ISO 3166-1 alpha-2 codes or the
    user-assigned `XK` (Kosovo), which the EU and IP geolocation databases
    use (matched
    case-insensitively, as the spec's own `fr` example needs), or a region
    that isn't 1-3 letters or digits is refused (`Error::InvalidClaimValue`).
    Codes are kept as given, and regions are checked for format, not
    existence. The assigned codes are `catgeoiso3166::ISO_3166_1_ALPHA_2`.
  - `catdpop::create`: checked with `catdpop::parse`, the verifier's check
    (`Error::InvalidClaimValue`).
  - `catr::create`: checked against CTA-5007-B 4.9.2
    (`Error::InvalidRenewalClaim`): the renewal type and expiration extension
    are required, the extension and deadline must be non-negative,
    parameters must suit the renewal type, cookie and header names must be
    tokens, cookie parameters must not contain control characters or `;`
    (RFC 6265), header parameters must be RFC 8941 parameters, and redirect
    status codes must be 300-399. Unknown renewal types and negative labels
    are left alone. The `catr::*_renewal` helpers still return the
    parameter map, checked when passed to `catr::create`.

  `catnip::create`, `single` and `from_identifiers` (which already returned
  `Result`) now refuse full addresses, prefixes longer than /24 or /56, ASN
  ranges and ASN 0 (`Error::InvalidNetworkClaim`), using the verifier's own
  parser. The new `catnip::create_allowing_precise` and
  `from_identifiers_allowing_precise` allow precise entries, matching the
  verifier's `allow_unencrypted_precise_catnip`. `NetworkIdentifier::to_cbor`
  still encodes any entry. An empty CATNIP claim (CTA-5007-B requires at least
  one entry) is refused when building, and named as such when verifying.

- **Breaking:** `verify_claims` rejects `require_exp(true)` together with
  `verify_exp(false)` with `Error::InvalidOptions`. The requirement was
  checked only as part of the `exp` check, so the pair silently accepted a
  token without `exp`.

#### Migrating from 0.5

- `claims.registered.aud == Some("api".to_string())` becomes
  `claims.registered.aud == Some(Audience::from("api"))`, or
  `claims.registered.aud.as_ref().is_some_and(|aud| aud.contains("api"))`.
- `token.audience() == Some("api")` becomes
  `token.audiences().contains(&"api")`.
- A struct literal such as `VerificationOptions { verify_exp: false, ..
  Default::default() }` becomes `VerificationOptions::new().verify_exp(false)`.
- An array audience no longer needs `custom_cbor(cwt_keys::AUD, ..)`:
  use `RegisteredClaims::with_audiences`.
- A verifier that checks tokens carrying `aud` without setting
  `expected_audience` now gets `Error::UnverifiedClaim`. Name the audiences
  it answers to with `expected_audience(..)` or `expected_audiences([..])`.
  If it deliberately doesn't enforce `aud` (agreed with its issuers out of
  band), set `skip_audience_check(true)`, which isn't CTA-5007-B conformant.
- Reading the field `options.expected_audience` (an `Option<String>`) becomes
  `options.expected_audiences` (a `Vec<String>`).
- A verifier whose issuers emit a `catv` other than 1 now gets
  `Error::UnsupportedVersion` or `Error::InvalidClaimValue`. Have the issuers
  emit `catv` 1 or leave it out. Until they do, `skip_catv_check(true)`
  ignores `catv`, which isn't CTA-5007-B conformant.
- A verifier that accepts tokens with a `cnf` claim now gets
  `Error::UnverifiedClaim`. Verify the request's proof of possession (for
  `jkt`, its DPoP proof) and then set `dpop_verified(true)`. MoQ verifiers
  replace `moqt_dpop_verified(true)` with `dpop_verified(true)`.
- `cattprint`, `CATTPRINT`, `tprint_params`, `verify_cattprint` and
  `InvalidTLSFingerprintClaim` become `catnetprint`, `CATNETPRINT`,
  `netprint_params`, `verify_catnetprint` and `InvalidNetworkFingerprintClaim`.
  Issuers and verifiers must upgrade together, since the claim's key changes
  from 324 to -66000. A deployment that needs another key can read it with
  `VerificationOptions::catnetprint_label`.
- A verifier using `verify_catm` must pass the request method exactly as
  received: `GET` and `get` are different methods. Issuers should list
  methods in the case clients send them (standard methods are uppercase).
- Issuers must not mark private DPoP settings critical in `catdpop`
  (`crit`), since this crate rejects any critical setting other than the
  ones it understands. Non-critical private settings are ignored.
- A MoQ relay that accepts tokens with `catreplay` 1 now gets
  `Error::UnverifiedClaim` unless it sets `verify_catreplay(true)` and
  `token_seen_before(..)`: `true` when the token's `cti` was already
  accepted on another connection.
- Issuers whose CATU regexes use Rust- or PCRE-only syntax must rewrite them
  in POSIX ERE: `[0-9]` for `\d`, `[[:alnum:]_]` for `\w`, and a capturing
  `(..)` for `(?:..)` (check how any group values line up). POSIX ERE has no
  case-insensitive flag, so drop `(?i)` and give each letter both cases:
  `(?i)^/api$` becomes `^/[Aa][Pp][Ii]$`.
- Code that matches on `KeyId::String(..)` to read a decoded key ID gets
  `KeyId::Binary` for tokens this version signs. Read it with
  `header.key_id_text()` or `KeyId::as_text()`, or compare `KeyId` values,
  which match across variants. Verifiers that pick keys by key ID keep
  accepting tokens from older issuers, whose text `kid` still decodes.
- A verifier whose HMAC issuer MACs over the `"Signature1"` structure gets
  `Error::SignatureVerification`. Move the issuer to COSE_Mac0, or verify with
  `token.verify_hmac_allowing_legacy_sign1(key)` meanwhile, which isn't
  conformant.
- Code using a removed builder must change:
  - `catv::with_version(1)` becomes `catv::create()`, or omit `catv`. Tokens
    it made with version 1 are valid; any other version was always rejected.
  - `catpor`, `catalpn`, `catgeocoord`, `catgeoalt`, `cattpk` and `catifdata`:
    build the claim with `custom_cbor(cat_keys::..., value)` in the shape the
    CTA-5007-B section above defines. Tokens these builders made carry values
    conformant recipients reject or misread, so reissue them.
  - `catdpop::required`: its tokens set a 1-second DPoP proof window. Build
    the settings you mean with `catdpop::create`.
  - `cath` and `catif` can't be built until text map keys are supported.
- A verifier that checks tokens carrying `catu`, `catm`, `catnip` or
  `catnetprint` without passing the request context now gets
  `Error::UnverifiedClaim`. Pass the request's URI, method, client IP (and
  ASN, if known) and fingerprint. Declare a claim with
  `not_relevant([cat_keys::...])` only where it genuinely can't apply to
  the recipient, which otherwise isn't CTA-5007-B conformant.
- `catm::create`, `catr::create`, `catreplay::create`, `catdpop::create` and
  `catgeoiso3166::create`
  return `Result`: add `?` (or handle the error). A call that now fails was
  building a claim recipients reject. Code that issues CATNIP full
  addresses or long prefixes on purpose switches to
  `catnip::create_allowing_precise`.
- Options with `verify_exp(false)` and `require_exp(true)` now fail with
  `Error::InvalidOptions`: drop `require_exp`, or keep `verify_exp` on.

### Added

- A `js` feature for browsers and Node.js on `wasm32-unknown-unknown`. It takes
  the PS256 salt randomness from `crypto.getRandomValues` (through
  `getrandom`'s `wasm_js` backend) and the clock from `Date.now()`. The crate
  didn't build on that target before, and once built, `exp`/`nbf` checks would
  have panicked in `SystemTime::now()`. The feature has no effect on other
  targets, including `wasm32-wasip1`.
- JavaScript and TypeScript bindings (`bindings/wasm/`, not published to
  crates.io) and an npm package, `@fastly/common-access-token` (`npm/`), for
  browsers and Node.js 22+. The npm package has its own versioning, starting at
  0.1.0, and isn't published yet.
- `RegisteredClaims::with_audiences`, which sets an array `aud`.
- `VerificationOptions::expected_audiences`, which names several audiences a
  recipient answers to.
- `VerificationOptions::skip_audience_check`, an explicit, non-conformant
  opt-out for deployments that have agreed not to enforce `aud`. It's off by
  default, and combining it with an expected audience is rejected as
  contradictory (`Error::InvalidOptions`).
- `Error::UnverifiedClaim`, for a claim the verifier is required to check but
  wasn't configured for.
- `Error::InvalidOptions`, for verification options that contradict each
  other. `verify_claims` checks the options before any claim, so a
  misconfigured verifier gets this error whatever the token holds.
- `VerificationOptions::skip_catv_check`, an explicit, non-conformant
  opt-out that ignores `catv`. It's off by default.
- `Error::UnsupportedVersion`, for a `catv` naming a version other than 1.
- `VerificationOptions::dpop_verified`, and `cnf_methods` with the CWT
  confirmation-method labels, including `JKT` (323).
- `VerificationOptions::catnetprint_label`, the key under which the
  `catnetprint` claim is read, for deployments that agree on another key or
  adopt a registered one before this crate's default changes.
- CATNIP verification (CTA-5007-B 4.6.9): `VerificationOptions::verify_catnip`,
  with `client_ip` and `client_asn`. The client must be in one of the
  claim's IP prefixes or ASNs (`Error::InvalidNetworkClaim` otherwise, or
  `Error::UnverifiedClaim` when the claim lists ASNs or prefixes that the
  missing `client_asn` or `client_ip` would be needed to check). Before,
  CATNIP was never checked.
- `catnip::parse_strict`, which accepts only what CTA-5007-B 4.6.9 allows
  in an unencrypted token: RFC 9164 prefixes no longer than /24 (IPv4) or
  /56 (IPv6), and positive ASNs. Full addresses, ASN ranges (used by
  draft-ietf-moq-c4m-02's test vectors) and ASN 0 are rejected. `catnip::parse`
  still decodes them. Also `NetworkIdentifier::contains` and
  `Error::InvalidNetworkClaim`.
- `VerificationOptions::allow_unencrypted_precise_catnip` and
  `catnip::parse_allowing_precise`, an explicit, non-conformant opt-out that
  accepts CATNIP full addresses and prefixes longer than /24 or /56, for
  deployments that bind tokens to an exact client address (and for
  draft-ietf-moq-c4m-02's example tokens, which list one). Off by default.
- Decoding a CATNIP prefix accepts trailing zero bytes in its address (for
  example `52([16, h'0a00'])` for 10.0.0.0/16), as long as no bit past the
  prefix length is set. RFC 9164 has encoders omit them and decoders check
  for them, but CTA-5007-B's own catnip example includes one, so they're
  accepted for interoperability. Before, they were rejected. Encoding still
  omits them.
- `cat_keys::GEOHASH` (282), the CTA-5009 geohash claim that CTA-5007-B
  4.6.16 uses.
- `Token::dpop_settings` and `catdpop::parse`, which return a checked
  `catdpop` claim's `window` and `jti` mode (`catdpop::DpopSettings`,
  `catdpop::JtiMode`) for the caller that verifies the DPoP proof, and the
  setting keys `catdpop::CRIT`, `WINDOW` and `JTI`.
- `KeyId::as_text` and `Header::key_id_text`, the key ID as text when it's
  valid UTF-8, and a `Hash` implementation for `KeyId`.
- `Token::verify_hmac_allowing_legacy_sign1`, an explicit, non-conformant
  opt-in for HMAC tokens MACed over the COSE_Sign1 structure.
- `VerificationOptions::not_relevant`, which declares restrictive claims that
  can't apply to the recipient. Listing a claim other than `catu`, `catm`,
  `catnip` or `catnetprint`, or one whose context is also given, is rejected
  with `Error::InvalidOptions`.
- `catnip::create_allowing_precise` and
  `catnip::from_identifiers_allowing_precise`.

### Fixed

- Modifying a decoded token's claims (for example, extending `exp` to
  renew it) no longer drops an array-valued `aud`. Before, the re-encoded
  token had no `aud` at all, so a verifier that didn't set
  `expected_audience` accepted it for any recipient.

## [0.5.2] - 2026-12-03

### Security

- CATU verification no longer skips parts of the claim it doesn't handle,
  which accepted URIs the issuer meant to exclude. Per CTA-5007-B 4.6.10:
  - The values after a regex pattern are no longer ignored. A text value,
    which requires its capture group to have captured exactly that text,
    rejects the claim as unsupported: the spec's POSIX EREs capture
    leftmost-longest, the `regex` crate captures leftmost-first, and the two
    can disagree (`(a|ab)(bc|c)` on `abc`), so comparing against the wrong
    capture could accept an excluded URI. Null values, which match anything,
    still work, but a claim listing more values than the pattern has groups
    is rejected.
  - A match type other than exact, prefix, suffix, contains, regex, SHA-256
    and SHA-512/256 rejects the claim. It was ignored before.
  - A match value of the wrong CBOR type (for example, a byte string for an
    exact match, or a regex array without a text pattern) rejects the claim.
    It was ignored before.
  - A URI component key other than 0-8 rejects the claim. It was ignored
    before.

  Tokens that relied on any of these being ignored are now rejected. This is
  a deliberate behaviour change in a patch release: the ignored restrictions
  let tokens through for URIs the issuer meant to exclude.

### Added

- `CborValue::Bool`. CBOR booleans are decoded and encoded anywhere in
  header and claim values. Before, a token with any boolean, even in a claim
  the recipient doesn't use, failed to decode with "Unsupported CBOR type:
  Bool", although CTA-5007-B 4.3.1.5 requires recipients to ignore claims
  they don't understand.
- `Token::claims_map`, every claim exactly as encoded, by label. Unlike the
  typed `claims` field, registered claims keep their encoded form (an array
  `aud` stays an array, a floating-point `exp` stays a float). For an
  unmodified decoded token it's the map that was signed.

### Fixed

- CATU matching follows CTA-5007-B 4.6.10 where it differed. Most of these
  rejected valid tokens:
  - SHA-512/256 matches (-2) compute SHA-512/256 as FIPS 180-4 defines it.
    Before, they compared the first 32 bytes of SHA-512, a different value,
    so no correctly issued hash matched.
  - The URI is percent-encoding normalized (RFC 3986 6.2.2): escapes of
    unreserved characters are decoded and other escapes uppercased, so
    `/%63ontent` matches `/content`. The host is lowercased for every scheme.
  - The parent path, filename, stem and extension follow the spec's
    definitions. The extension is taken from the filename, not the whole
    path, so `/v1.2/file` has no extension (it was `.2/file`), and keeps its
    full stop, so `file.` has extension `.`. A path ending in `/` has an
    empty filename, so a filename match no longer accepts a directory of the
    same name (this one was too permissive). A file at the root has an empty
    parent path (it was `/`), and `.bashrc` has stem `""` and extension
    `.bashrc`. These no longer use `std::path`, whose rules vary by
    platform.

  The spec's stem example contradicts its definition (it gives `content` as
  the stem of `content.tar.gz`); this follows the definition, `content.tar`.
  Claims written against the old derivations, such as a root file's parent
  path matched as `/`, need updating.
- `VerificationOptions::uri` documents that callers must remove the token
  from the URI first, if it's carried there, as the spec requires.

## [0.5.1] - 2026-12-02

### Security

- `verify_claims` rejects a token without an `iss` claim when
  `expected_issuer` is set, and one without an `aud` claim when
  `expected_audience` is set, with `Error::MissingClaim`. Before, a token that
  simply omitted the claim passed the check unless `require_iss` /
  `require_aud` was also set. `require_iss(true)` and `require_aud(true)` now
  also take effect on their own; before, they did nothing without an expected
  value. This is a deliberate behaviour change in a patch release: verifiers
  that name an issuer or audience expect tokens to carry it.
- `Token::from_bytes` rejects a token whose protected and unprotected headers
  both contain the same header parameter label (RFC 9052 §3), with
  `Error::InvalidFormat`. With a `kid` or `alg` in both, two implementations
  could pick different values from the same signed token. `TokenBuilder::sign`
  refuses to sign such a header, for example when both `protected_key_id` and
  `unprotected_key_id` are set.

## [0.5.0] - 2026-12-02

### Added

- `VerificationOptions::now` sets the current time (Unix seconds) used by
  `verify_claims` for the `exp` and `nbf` checks, so callers can inject a
  clock. By default the system clock is used, as before.
- `CborValue::Tag(u64, Box<CborValue>)`. CBOR tags (major type 6) are now decoded
  and encoded anywhere in header and claim values. Previously, any token whose
  claims contained a tag failed with an "Unsupported CBOR type" error. That
  included every RFC 9164 tagged `catnip` claim, and the draft-ietf-moq-c4m-02
  test vectors `token_hmac_full` and `composite_and`.
- `catnip::NetworkIdentifier` (address, prefix, ASN, ASN range), with `parse`,
  `prefix`, `to_cbor` and `from_cbor`, plus `catnip::from_identifiers` and
  `catnip::parse` for reading a whole claim. `catnip::TAG_IPV4` (52) and
  `catnip::TAG_IPV6` (54) are the RFC 9164 tags. `from_cbor` rejects a prefix
  that is longer than its address or has host bits set, the RFC 9164
  interface form, and a reversed ASN range. `to_cbor` and `from_identifiers` reject entries that decoding would
  reject: a prefix longer than its address or with host bits set, and a
  reversed ASN range.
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

- `Token::from_bytes` rejects malformed registered claims (RFC 8392 §3.1) with
  the new `Error::InvalidRegisteredClaim`, instead of silently dropping them.
  Previously a negative `exp` was cast to a far-future time, so the token never
  expired, and an `iss`, `sub` or `aud` of the wrong type was dropped, so it
  passed `expected_issuer` / `expected_audience` unless the claim was required.
  NumericDates (`exp`, `nbf`, `iat`) must be numbers. A negative NumericDate,
  which CTA-5007-B allows, is before the epoch and clamps to 0.
- **BREAKING:** `cti` must be a byte string (RFC 8392 §3.1.7). A text `cti`,
  previously tolerated, is now rejected with `Error::InvalidRegisteredClaim`.
- An array-valued `aud` is now checked: `expected_audience` must match one of
  its entries, so an empty array matches nothing. Previously such tokens passed
  any expected audience. Use the new `Token::audiences()` to read all entries.
- **BREAKING:** `TokenBuilder::sign` reads the claims back from the payload it
  signs, as `Token::from_bytes` would. A `custom_cbor` entry for a registered
  claim key now takes precedence in the built token too, as it already did in
  the signed payload, so the built token and the decoded token agree.
  Previously the built token kept the typed value, e.g. a text `aud` that the
  signed array `aud` did not contain. `sign` returns
  `Error::InvalidRegisteredClaim` for a malformed registered claim set with
  `custom_cbor`, instead of signing a token that `from_bytes` rejects.
- `RegisteredClaims::to_map` encodes a NumericDate above `i64::MAX` as
  `i64::MAX` instead of wrapping it to a negative integer, which would decode
  as before the epoch. `with_not_before(u64::MAX)` stays not yet valid, and
  `with_expiration(u64::MAX)` never expires. A signed token reports the
  saturated value.
- `RegisteredClaims::from_map` no longer casts a negative NumericDate to a
  far-future time; it clamps it to 0. The new
  `RegisteredClaims::try_from_map` and `Claims::try_from_map` are the strict
  variants.
- **BREAKING:** `VerificationOptions::default()` now matches
  `VerificationOptions::new()`, so it checks `exp` and `nbf`. The derived
  `Default` left both checks off, so a struct literal ending in
  `..Default::default()` silently accepted expired and not-yet-valid tokens.
  To turn the checks off, set `verify_exp` and `verify_nbf` to `false`
  explicitly.
- **BREAKING:** `VerificationOptions` has new public fields (`now` and the MoQ
  options), so struct literals must end in `..VerificationOptions::new()` or
  `..Default::default()` (which now match), or use the builder methods.
- **BREAKING:** `catnip::create` and `catnip::single` now encode IP addresses and
  prefixes as RFC 9164 tagged values (for example `52([8, h'0a'])` for
  `10.0.0.0/8`), and ASNs as integers. This matches other CAT implementations
  and the draft-ietf-moq-c4m-02 test vectors. Before, they emitted text strings
  such as `"10.0.0.0/8"`. Both functions now return `Result`, because input is
  parsed and validated. Prefix host bits are cleared.
- **BREAKING:** `CborValue` is now `#[non_exhaustive]` and gained `Tag` and
  `Float` variants.
- The array and map decoders share one value decoder, so the same CBOR types
  are accepted in both. Each tag counts toward the decoder's nesting limit, so
  a long run of tags is rejected instead of overflowing the stack.

## [0.4.2] - 2026-12-02

### Added

- Checked `VerifyingKey` constructors that validate key material up front:
  `VerifyingKey::es256_spki` and `VerifyingKey::ps256_spki` parse the SPKI DER
  key, and the PS256 one enforces the 2048-bit minimum.
  `VerifyingKey::hmac_sha256` requires at least 32 bytes (RFC 7518 §3.2). They
  return `Error::InvalidKey`. The enum variants remain available unchecked.

### Changed

- PS256 signing and verification now set the RFC 8230 §2 salt length
  (32 bytes) explicitly instead of relying on the `rsa` crate's default.
  Behaviour is unchanged: 0.4.1 already used and required a 32-byte salt.
- PS256 verification accepts RSA public keys up to 8192 bits (the `rsa` 0.10
  limit; 0.4.1 stopped at 4096), and SPKI keys that use the `id-RSASSA-PSS`
  algorithm identifier without parameters as well as `rsaEncryption`.

### Security

- ES256 verification accepts high-S signatures again; 0.4.1 rejected them.
  COSE doesn't require low-S, and many signers emit unnormalized RFC 6979
  output (the draft-ietf-moq-c4m-02 `token_es256` test vector is high-S).
  Signing still produces low-S signatures. This withdraws 0.4.1's statement
  that signature bytes are a stable token identity: ECDSA signatures are
  malleable (for a valid `(r, s)`, the pair `(r, n - s)` also verifies), so
  anyone holding a token can produce a second valid encoding. If you key a
  replay or deduplication cache on signature bytes, key it on `cti` or a hash
  of the payload instead.
- `Token::from_bytes` hardens COSE structure decoding (RFC 9052):
  - Bytes after the COSE structure, or after the map inside the protected
    header or payload byte strings, are rejected. Appended data isn't covered
    by the signature and was silently ignored.
  - A `crit` header parameter (§3.1) is enforced. It must be a non-empty array
    in the protected header, and every listed label must be one this library
    processes (`alg`, `kid`) and be present in the protected header; otherwise
    decoding fails with the new `Error::UnsupportedCriticalHeader`.
  - An out-of-range `alg` no longer truncates onto a valid identifier (for
    example `2^32 + 5` was read as HMAC 256/256). The same fix applies to the
    `catreplay` value, where `2^32` was read as "replay permitted".
  - Unsigned integers above `i64::MAX` are rejected with `Error::InvalidFormat`
    instead of wrapping to negative values (an `alg` of `2^64 - 7` read as
    ES256).
- `Token::from_bytes` rejects CBOR maps with duplicate keys, in the protected
  and unprotected headers, the claims and nested claim values, with
  `Error::InvalidFormat`. RFC 8949 §5.6 makes such maps invalid and RFC 9052 §3
  requires unique header labels. Previously the last value won, so a parser
  that keeps the first one could read a different `exp` or `alg` from the same
  signed bytes.
- `Token::from_bytes` bounds how it decodes untrusted CBOR. Before, a crafted
  token could abort the process: a huge declared array length panicked with a
  capacity overflow, and deep nesting overflowed the stack.
  - An array or map whose declared length the remaining input can't hold is
    rejected before anything is allocated.
  - Containers may nest at most 32 levels deep, counting the top-level map.
  - Indefinite-length maps for the protected header, unprotected header and
    payload are rejected instead of being read as empty.
  - Arrays reserve at most 16 items up front, so nested arrays can't each
    reserve memory for the whole input.
  These cases return `Error::InvalidFormat` in the protected header, the
  unprotected header, the payload and nested claim values. Valid tokens are
  unaffected.
- `Token::from_bytes` rejects tokens whose COSE structure tag disagrees with
  the protected header's algorithm. A COSE_Mac0 (17) tag with ES256 or PS256,
  or a COSE_Sign1 (18) tag with HMAC, now fails with the new
  `Error::StructureTagMismatch { tag, algorithm, expected }`.
  Untagged and CWT-tag-only tokens are accepted as before.
- `Token::from_bytes` only accepts these leading-tag layouts: no tags, a COSE
  structure tag (17 or 18; optional per RFC 9052 §2), or the CWT tag (61)
  followed by 17 or 18 (RFC 8392 §6). A bare CWT tag is still accepted for
  compatibility with existing tokens, although RFC 8392 §6 requires a COSE tag
  after it. Other tags, tags in the wrong order, and more than two tags are
  rejected with `Error::InvalidFormat`. Previously any
  0–2 tags were skipped, so for example `[17, 61]` or `[24, 17]` decoded, and
  with two structure tags the last one won.
- PS256 uses `rsa` 0.10, which fixes RUSTSEC-2023-0071 (the Marvin attack: a
  private-key timing side channel present in every `rsa` 0.9 release). `sha2`
  and `rand_core` are no longer direct dependencies.
- ES256 uses `p256` 0.14 (with `ecdsa` 0.17 and `elliptic-curve` 0.14), which
  moves off `crypto-bigint` 0.5. `crypto-bigint` before 0.7.6 has timing
  variability in operations meant to be constant-time (RUSTSEC-2026-0387), so
  the crate now requires `crypto-bigint` 0.7.11 or later. `p256` isn't part of
  the public API, so this doesn't affect callers.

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

[Unreleased]: https://github.com/fastly/rust-cat/compare/0.8.3...HEAD
[0.8.3]: https://github.com/fastly/rust-cat/compare/0.8.2...0.8.3
[0.8.2]: https://github.com/fastly/rust-cat/compare/0.8.1...0.8.2
[0.8.1]: https://github.com/fastly/rust-cat/compare/0.8.0...0.8.1
[0.8.0]: https://github.com/fastly/rust-cat/compare/0.7.1...0.8.0
[0.7.1]: https://github.com/fastly/rust-cat/compare/0.7.0...0.7.1
[0.7.0]: https://github.com/fastly/rust-cat/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/fastly/rust-cat/compare/0.5.2...0.6.0
[0.5.2]: https://github.com/fastly/rust-cat/compare/0.5.1...0.5.2
[0.5.1]: https://github.com/fastly/rust-cat/compare/0.5.0...0.5.1
[0.5.0]: https://github.com/fastly/rust-cat/compare/0.4.2...0.5.0
[0.4.2]: https://github.com/fastly/rust-cat/compare/0.4.1...0.4.2
[0.4.1]: https://github.com/fastly/rust-cat/compare/0.2.7...0.4.1
[0.2.7]: https://github.com/fastly/rust-cat/compare/0.2.6...0.2.7
[0.2.6]: https://github.com/fastly/rust-cat/releases/tag/0.2.6
