# Changelog

All notable changes to `@fastly/common-access-token` are documented in this
file. Its versions match the `common-access-token` crate's: each release of
the crate is also released here, under the same version.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.3] - 2026-12-09

Built from `common-access-token` 0.8.3, with ecdsa 0.17.1 (0.17.0 was
yanked from crates.io).

### Changed

- A token whose `catu` and `cath` claims hold more than 32 regexes between
  them, counting `catif` token templates when `catif` is in
  `supportedClaims`, throws `MalformedClaim` from `verifyToken`,
  `verifyClaims` and `checkWellFormed`, and `signToken` refuses it. A
  `cath` claim can list any number of headers, each with a regex compiled
  on every check.

### Added

- The `maxRegexes` verify option sets that limit.
- The `clientCertificateKeys` verify option checks the `cattpk` claim
  against the public keys (DER SPKI) of the client's certificate chain. A
  token whose `cattpk` isn't one of them, or any `cattpk` token with `[]`,
  throws the new `InvalidTlsKeyClaim`.
- The `clientLocation` (`{ latitude, longitude }`) and `clientAltitude`
  verify options check the `catgeocoord` and `catgeoalt` claims. Unencrypted
  `catgeocoord` needs `allowUnencryptedCatgeocoord` (not conformant), which
  now applies to `clientLocation` too.
- A `CatError` has a `category`: `"Malformed"`, `"Untrusted"`,
  `"Unauthorized"`, `"Expired"`, `"NotYetValid"`, `"Unverifiable"` or
  `"Recipient"` (the new `CatErrorCategory` type). A recipient choosing a
  response, such as a bad token, a refusal or an internal error, can switch
  on it instead of listing codes, and a code added later comes with a
  category rather than falling into a catch-all. A category describes the
  error, not the token: the first two mean the token isn't valid, so
  `catif` never applies; the next four are for a token that is valid but
  unacceptable, if it's valid at all. So `catif` may apply only once
  `verifySignature` has succeeded and `checkWellFormed` has passed with the
  same options, including `supportedClaims`: `verifyClaims` alone doesn't
  check the signature, and reports `exp`, `nbf`, `iss` and `aud` before
  claim shapes.
- The `clientFingerprints` verify option, an object from `FingerprintType`
  values to the client's fingerprints
  (`{ [FingerprintType.JA4]: "t13d..." }`), checks the `catnetprint` claim
  against the one of the type it names. A claim naming a type that isn't
  there throws `UnverifiedClaim`. Passing it with `fingerprint` is a
  `TypeError`.
- Without `clientGeohash`, `clientLocation` checks the `geohash` claim
  too: the client must be in the cell of one of its geohashes, or the token
  throws `InvalidGeoClaim`. An explicit `clientGeohash` wins.
- The `refuseUncheckedClaims` verify option, off by default, throws
  `UnverifiedClaim` for a token carrying a claim that restricts the request
  but isn't checked: `catalpn`, `cattpk`, `catgeoiso3166`, `geohash`,
  `catgeocoord` and `catgeoalt` without their option, `catreplay` 1 or 2
  without `tokenSeenBefore`, `moqt` and `moqt-reval` without `moqt`, and
  `catpor`. A claim in `notRelevant` or `supportedClaims` isn't refused,
  and a malformed one throws `MalformedClaim`, from `checkWellFormed` too.
  A claim in both lists throws a `TypeError`, as does `Catreplay` in
  `notRelevant` with `moqt`, which reads it. `moqtLabels` can be given
  with this option and no `moqt`, to say where it looks for the MoQ claims
  (`moqtRevalidation` still needs `moqt`). Stricter than CTA-5007-B
  allows: conformant tokens may be refused, but none the default would
  refuse is accepted.

## [0.8.2] - 2026-12-07

Built from `common-access-token` 0.8.2, and the first version published
from CI, with npm provenance.

### Added

- `signToken` takes `cwtTag: false` to leave out the CWT tag (61), so the
  token starts with the COSE_Mac0 or COSE_Sign1 tag, as the CTA-5007-B
  Annex A example tokens do. The default is unchanged.

### Changed

- A `catu` or `cath` regex with a repetition operator straight after
  another (`*?`, `+?`, `??`, `**`), with nothing to repeat, or with a `{`
  that doesn't begin an interval (`{1, 2}`; a literal brace is `\{`) is
  rejected (`MalformedClaim`) by `signToken`, `verifyToken`, `verifyClaims`
  and `checkWellFormed`. CTA-5007-B cites the 2017 edition of POSIX, which
  leaves these undefined.

## [0.8.1] - 2026-12-07

Built from `common-access-token` 0.8.1. The first version published to npm.

### Changed

- `verifyToken` and `verifyClaims` compile each `catu` and `cath` regex
  once, not twice. Errors and which tokens are accepted are unchanged.

## [0.8.0] - 2026-12-06

Built from `common-access-token` 0.8.0. It isn't published yet.

### Security

- A malformed `cath` claim's error messages no longer quote any part of it
  that could hold a credential (a regex group value, an unknown match key,
  the part of a pattern its syntax check objected to, or a key that isn't a
  header name). 0.7.0 and 0.7.1 quoted these from `verifyToken`,
  `verifyClaims` and `checkWellFormed`.

### Added

- A typed `cath` (request header) claim: `TokenSpec.cath`, keyed by header
  name, with the matches `catu` takes
  (`{ "User-Agent": { contains: "Mozilla" } }`), and `Token.cathClaim()`,
  which reads it back in the same shape. An empty array requires only that
  the header be present and non-empty, and a decoded claim signs back to the
  same bytes. `signToken` refuses what `cath::create` refuses, and
  `cathClaim()` throws for a claim verifiers reject (both `MalformedClaim`,
  with `claim` `"cath"`). Neither quotes a match's value or pattern in an
  error, as a header can carry a credential. New types: `CathSpec` and
  `CathClaim`.
- A typed `catif` claim (CTA-5007-B 4.9.1): `TokenSpec.catif`, a `Map` (or
  plain object) from claim keys, or arrays of them, to
  `{ status, headers?, kid? }` actions, whose header values are text or parts
  (text, an integer to replace, or `{ token: claims }`), and
  `Token.catifClaim()`, which reads it back as a `Map`. `headers` and `kid`
  are read and written exactly as the claim lists them, and integral floats
  in a token part's claims read back as `{ float: n }`, so a decoded claim
  signs back to the same bytes. `signToken` refuses what the core crate's
  catif builder refuses, and `catifClaim()` throws for the same claims (both
  `MalformedClaim`, with `claim` `"catif"`). New types: `CatifSpec`, `CatifActionSpec`,
  `CatifHeaderValueSpec`, `CatifPartSpec`, `CatifClaim`, `CatifAction`,
  `CatifHeaderValue` and `CatifPart`.
- The `CatifReplace` enum: the integers a `catif` header part can hold for
  the recipient to replace (`Uri`, `UriWithoutToken`, `RejectedLabels`).
- For both, unknown fields, values of the wrong type, and the typed field
  together with the same claim in `claims` throw a `TypeError`, as for
  `catu`.
- The `supportedClaims` verification option: claims you support beyond
  those `verifyClaims` acts on; a malformed copy of one then throws
  `MalformedClaim`, and unlisted ones are ignored. Any other claim throws a
  `TypeError`. A listed catgeocoord throws `MalformedClaim` unless the new,
  non-conformant `allowUnencryptedCatgeocoord` is set (CTA-5007-B 4.6.15).

### Changed

- **Breaking:** `signToken` now refuses a `catv` other than 1, a malformed
  `catu` (including a regex verifiers refuse, text group values, or a hash of
  the wrong length), a malformed `catnetprint` or `cnf`, and a malformed
  `moqt` or `moqt-reval` claim in a MoQ token: tokens verifiers would reject.
- **Breaking:** a malformed claim now throws a `CatError` with the new code
  `"MalformedClaim"` and a new `claim` property naming the claim (`"catu"`,
  `"catnip"`, `"moqt"` ...; `undefined` for every other code), wherever it's
  read: `signToken`, `verifyToken`, `verifyClaims`, `checkWellFormed`,
  `catuClaim`, `moqtClaim`, `moqtReval` and `dpopSettings`. The codes
  `InvalidUriClaim`, `InvalidHeaderClaim`, `InvalidMethodClaim`,
  `InvalidNetworkClaim`, `InvalidNetworkFingerprintClaim`, `InvalidAlpnClaim`
  and `InvalidGeoClaim` now mean only that the request doesn't satisfy a
  well-formed claim, and `InvalidClaimValue` is no longer thrown for a
  malformed claim (it's left for a `uri` that doesn't parse). A restrictive
  claim checked without its request detail (`uri`, `method`, `clientIp` or
  `clientAsn`, `fingerprint`, `moqt`) throws `UnverifiedClaim`.
  `checkWellFormed` throws only `MalformedClaim` or `UnsupportedVersion`.
  A `cath` key that isn't an RFC 9110 header name is now `MalformedClaim`
  when verifying too (`checkWellFormed`, `verifyClaims`, `cathClaim`), as it
  already was in `signToken`.
  Migration: check `e.code === "MalformedClaim"` (and `e.claim`) for a
  malformed token.

### Removed

- **Breaking:** the `CatErrorCode` values `"InvalidMoqtClaim"` and
  `"InvalidRenewalClaim"`. A malformed `moqt`, `moqt-reval` or `catr` claim
  throws `"MalformedClaim"`.

## [0.7.1] - 2026-12-05

Built from `common-access-token` 0.7.1. It isn't published yet.

### Added

- The `allowMissingAud` verification option: accept a token without an `aud`
  even when `audience` is given; a present `aud` must still match. With
  `requireAud` it throws a `TypeError`.
- `Token.checkWellFormed(options)`: throws only for a malformed token, so a
  later `verifyClaims` error with the same options means the request doesn't
  fit the token.

## [0.7.0] - 2026-12-04

The first version, built from `common-access-token` 0.7.0. It isn't
published yet. Its version follows the crate's: 0.7.x wraps crate 0.7.

### Added

- A typed `catu` (URI) claim: `TokenSpec.catu`, keyed by URI component name
  (`{ host: { suffix: ".example.com" }, path: [{ prefix: "/a" }] }`), and
  `Token.catuClaim()`, which reads it back in the same shape. An empty
  array lists a component with no match, which restricts nothing, so a
  decoded claim signs back to the same bytes. Each match's value is read
  once. Unknown
  components and match kinds, a repeated kind on a component, and `catu`
  together with `claims[ClaimKey.Catu]` throw a `TypeError`. New types:
  `CatuSpec`, `CatuClaim`, `UriComponentName`, `UriMatchSpec` and `UriMatch`.
- The first version: `signToken`, `verifyToken`, `decodeToken` and the `Token`
  class for HS256, ES256 and PS256 tokens; `CatError` codes; claim-label and
  claim-value enums; `base64UrlEncode`, `base64UrlDecode`, `pemToDer` and
  `currentTimestamp`. Typed Media over QUIC (draft-ietf-moq-c4m-02) support:
  `moqt` / `moqtReval` when signing, `moqt` requests and their options when
  verifying, and `Token.moqtClaim`, `moqtReval` and `moqtMatchesName`.
  A token that has an `aud` is rejected (`UnverifiedClaim`) unless
  `verifyToken` is given the `audience` (a string or several) the recipient
  answers to, as CTA-5007-B 4.6.2 requires; `skipAudienceCheck` is an explicit,
  non-conformant opt-out. A `catv` other than 1 is rejected
  (`UnsupportedVersion`, or `InvalidClaimValue` for another type), as
  CTA-5007-B 4.6.8 requires; `skipCatvCheck` is the non-conformant opt-out.
  `ClaimKey.Catnetprint` (network fingerprint) uses the provisional
  private-use key -66000, and `catnetprintLabel` reads it under another key.
  Tokens carrying `catu`, `catm`, `catnip` or `catnetprint` are checked
  against the request context passed (`uri`, `method`, `clientIp` /
  `clientAsn`, `fingerprint`) and rejected (`UnverifiedClaim`) without it,
  unless listed in `notRelevant`; `catm` is exact and doesn't apply under
  `moqt`. `allowUnencryptedPreciseCatnip` is the non-conformant opt-out for
  precise `catnip` entries. A `cnf`-bound token is rejected unless
  `dpopVerified` is set, and `Token.dpopSettings()` returns its `catdpop`
  settings. Under `moqt`, `catreplay` 1 needs `tokenSeenBefore`. New codes:
  `InvalidNetworkClaim`. `ClaimKey.Geohash` (282). Contradictory verify
  options (`skipAudienceCheck` with `audience`, `notRelevant` with that
  claim's context, or a claim `notRelevant` can't list) throw a `TypeError`.
  So does a `moqtLabels`, when signing or verifying, whose `moqt` and `reval`
  are the same label (an omitted one counts as its default).
  Byte arguments (keys and token bytes) must be `Uint8Array`s (a Node.js
  `Buffer` is one); anything else throws a `TypeError`, rather than being
  copied as zero bytes. A string with a lone surrogate, which has no UTF-8
  form, throws a `TypeError` rather than being signed with U+FFFD in its
  place. An empty `audience` array, and `requireExp` with
  `verifyExp: false`, throw a `TypeError` rather than silently disabling the
  check. Map keys (`MapKey`) are integers, text or arrays of those
  (RFC 8392, RFC 9052; CTA-5007-B §4.6.13 and §4.9.1): a `Map`'s `string` keys are text, and a plain
  object's canonical integer keys (`/^(0|-?[1-9][0-9]*)$/`, within
  ±`Number.MAX_SAFE_INTEGER`) are integers and its other keys text. Decoded
  array keys are frozen arrays. `Token.claim` takes any `MapKey`. CBOR's
  `undefined` and other simple values are `{ simple: n }` (undefined is 23).
  `Token.audience` is the `aud` claim as encoded (a string or an array) and
  `Token.audiences` is every audience in either form. `Token.payload()`
  returns every claim as encoded, and CBOR booleans map to
  JS booleans. A string `kid` is written as UTF-8 bytes (COSE requires a byte
  string), and `Token.keyIdText` reads a key ID back as text. One package
  serves Node.js (22+; tested on 22, 24 and 26) and browsers, with
  TypeScript declarations. Built from `common-access-token` 0.7.0, including
  the `js` feature.
- `cath` (request headers) is checked against the new `headers` verify
  option: a fetch `Headers` object, `[name, value]` pairs or a record of
  names to values. A token with `cath` is rejected (`UnverifiedClaim`)
  without it unless `cath` is listed in `notRelevant`, and a mismatch or
  malformed claim throws the new `InvalidHeaderClaim` code. `Headers` values
  are decoded as UTF-8. `signToken` refuses a `cath` in `spec.claims` that the
  crate's `cath::create` would: no headers, invalid or repeated names, or
  invalid match conditions.
- `signToken` checks a `catif` claim in `spec.claims` as the crate's
  `catif::create` does (a status from 100 to 599, valid header names, no
  control characters in header text or the kid, fewer than 50 array elements
  in one action's headers, nulls only for `iss` and `iat`, and valid claims in
  embedded token claim sets), and throws `InvalidClaimValue` otherwise.
- `signToken` also checks `catpor`, `catalpn`, `catgeoalt`, `cattpk` and
  `catifdata` in `spec.claims` as the crate's builders do (`catifdata` only
  with `catifResponse: true`, for a token issued in response to a `catif`
  claim), and refuses
  `catgeocoord`, which CTA-5007-B requires to be encrypted
  (`InvalidClaimValue`), unless `allowUnencryptedCatgeocoord` is set, which
  isn't conformant.
- Opt-in checks of `catalpn` (`alpn`), `catgeoiso3166` (`clientCountry`,
  `clientRegion`) and `geohash` (`clientGeohash`), each ignored without its
  option. New codes `InvalidAlpnClaim` and `InvalidGeoClaim`.
  `allowUnencryptedPreciseGeohash` (sign and verify) is the non-conformant
  opt-out for geohashes longer than 4 characters.
- `signToken` checks the claims in `spec.claims` the way verifiers check
  them, and throws a `CatError` rather than sign a token they'd reject:
  `catreplay` other than 0, 1 or 2, a malformed `catm`, `catr`, `catdpop` or
  `catnip` (including full addresses and prefixes longer than /24 or /56,
  unless `allowUnencryptedPreciseCatnip` is set), and, with a `moqt` claim
  (given as `spec.moqt`, or in `spec.claims` under `moqtLabels.moqt`),
  `catreplay` 1 without both `cti` and `exp`. There's no other opt-out.
- `TokenSpec.allowUnencryptedPreciseCatnip`, the signing side of the verify
  option of the same name: `signToken` then signs `catnip` full addresses and
  prefixes longer than /24 or /56. **Not CTA-5007-B conformant** in an
  unencrypted token; only verifiers that opt in accept it.
- `moqt` scopes are encoded with their actions sorted and deduplicated.
- Name lookups: `claimName(label)` and `claimLabel(name)` for every
  `ClaimKey` (`claimName(ClaimKey.MoqtReval)` is `"moqt-reval"`),
  `headerParamName` / `headerParamLabel` for the COSE header parameters
  (`alg`, `crit`, `kid`), and `replayValueName` / `replayValueFromName` for
  `catreplay` values (`permitted`, `prohibited`, `reuse_detection`). Each
  returns `undefined` for a code or name it doesn't know; names are matched
  exactly, case-sensitively.
