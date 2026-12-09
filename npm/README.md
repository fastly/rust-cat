# @fastly/common-access-token

Create and verify [Common Access Tokens](https://github.com/fastly/rust-cat)
(CAT: CBOR, COSE and CWT tokens for HTTP authorization) from JavaScript and
TypeScript, in browsers and Node.js 22 or later. It's the
[`common-access-token`](https://crates.io/crates/common-access-token) Rust
crate compiled to WebAssembly, so the two produce and accept the same tokens.

Supports HS256 (HMAC-SHA256), ES256 (ECDSA P-256) and PS256 (RSASSA-PSS).

Its versions match the crate's: version 0.8.1 is built from
`common-access-token` 0.8.1. A fix to the JavaScript side alone is released
as a new version of both.

**Fastly Compute:** JavaScript on Fastly Compute can't load WebAssembly modules
(its runtime has no `WebAssembly` global), so this package doesn't run there.
Fastly Compute services written in Rust can use the `common-access-token`
crate directly.

## Installation

```sh
npm install @fastly/common-access-token
```

## Usage

```js
import { signToken, verifyToken, base64UrlEncode } from "@fastly/common-access-token";

const key = new TextEncoder().encode("a-shared-secret-of-at-least-32-bytes");

const bytes = signToken(
  { alg: "HS256", kid: "key-1", iss: "https://auth.example.com", expiresIn: 3600 },
  key,
);
const header = base64UrlEncode(bytes); // to send in a URL or header

// Checks the signature, then the claims: exp and nbf, plus any you ask for.
const token = verifyToken(bytes, "HS256", key, { issuer: "https://auth.example.com" });
console.log(token.issuer, token.expiration);
```

The same import works in Node.js (ESM or `require`) and in browsers and
bundlers. There is no `init()` to call: the browser build loads the
WebAssembly module before its exports are used.

### Signing

`signToken(spec, key)` returns the token's CBOR bytes. `spec` fields:

| Field | Type | |
|---|---|---|
| `alg` | `"HS256" \| "ES256" \| "PS256"` | required |
| `kid`, `unprotectedKid` | `string \| Uint8Array` | key ID in the protected or unprotected header (not both); a string is written as UTF-8 bytes, as COSE requires |
| `iss`, `sub` | `string` | |
| `aud` | `string \| string[]` | |
| `exp`, `nbf`, `iat` | `number` | Unix seconds |
| `expiresIn` | `number` | seconds from now; instead of `exp` |
| `cti` | `Uint8Array` | |
| `claims` | `Map` or object | other claims by label (usually an integer), such as the CAT claims; checked as verifiers check them (see below) |
| `catu` | object | the URI restriction, by component name (see [URI restrictions](#uri-restrictions-catu)) |
| `cath` | object | the request header restriction, by header name (see [Header restrictions](#header-restrictions-cath)) |
| `catif` | `Map` or object | how a recipient responds when it rejects the token (see [Responses to rejection](#responses-to-rejection-catif)) |
| `catifResponse` | `boolean` | this token is one issued in response to a `catif` claim, so it may carry `catifdata`, which is otherwise refused (CTA-5007-B §4.7.3) |
| `cwtTag` | `boolean` | `false` leaves out the CWT tag (61) at the start of the token, which is optional (RFC 8392 §6), for recipients that accept only tokens starting with the COSE_Mac0 or COSE_Sign1 tag, like the CTA-5007-B Annex A examples. Default `true` |
| `allowUnencryptedCatgeocoord` | `boolean` | sign a `catgeocoord` claim — **not CTA-5007-B conformant**, as it must be encrypted (§4.6.15) |
| `allowUnencryptedPreciseGeohash` | `boolean` | sign `geohash` claims with geohashes longer than 4 characters — **not CTA-5007-B conformant**, as they must be encrypted (§4.6.16) |
| `allowUnencryptedPreciseCatnip` | `boolean` | sign `catnip` full addresses and prefixes longer than /24 or /56 — **not CTA-5007-B conformant** in an unencrypted token; only verifiers with the same option accept it |

### Verifying

`verifyToken(bytes, alg, key, options?)` decodes the token, checks that its
`alg` is the one you expect, verifies the signature, and checks the claims. It
returns a `Token`, or throws.

`decodeToken(bytes)` decodes without verifying. Treat what you read from it as
untrusted until `token.verifySignature(alg, key)` and
`token.verifyClaims(options)` pass.

A malformed claim, one the issuer shouldn't have minted, throws a
`CatError` with code `MalformedClaim` and a `claim` naming it (`"catnip"`,
`"catu"` ...), wherever it's read. A request a well-formed claim excludes
throws that claim's own code, such as `InvalidNetworkClaim` or
`InvalidUriClaim`. So to answer "malformed token" rather than "unauthorized",
match on `MalformedClaim`. `token.checkWellFormed(options)` checks the claims
`verifyClaims` would read with the same options without a request, and
throws only `MalformedClaim` (or `UnsupportedVersion` for a `catv` naming
another version).

Options:

| Option | |
|---|---|
| `now` | the current time in Unix seconds (default `Date.now()`) |
| `verifyExp`, `verifyNbf` | check `exp` / `nbf` when present (default `true`) |
| `requireExp` | reject tokens without `exp` |
| `issuer` | expected `iss`; tokens without one are rejected |
| `audience` | the audience, or audiences (`string[]`), this recipient answers to; a token whose `aud` lists none of them, or that has no `aud`, is rejected |
| `allowMissingAud` | accept a token without an `aud` even when `audience` is given; a present `aud` must still match (conformant: CTA-5007-B §4.6.2 constrains only a present `aud`) |
| `skipAudienceCheck` | accept a token's `aud` without matching it — **not CTA-5007-B conformant**, for deployments that have agreed with their issuers not to enforce `aud` |
| `skipCatvCheck` | accept a token whatever its `catv` holds — **not CTA-5007-B conformant**, for issuers known to emit a `catv` other than 1 |
| `requireIss`, `requireAud` | reject tokens without `iss` / `aud`, even with no expected value |
| `uri` | request URI, checked against `catu`; if the token travels in the URI, remove it first (CTA-5007-B §4.6.10) |
| `method` | HTTP method, checked against `catm` (exactly: `GET` isn't `get`) |
| `headers` | request headers, checked against `cath`: a fetch `Headers` object, `[name, value]` pairs (one per field line), or an object of names to a value or array of values |
| `alpn` | the TLS ALPN, checked against `catalpn` (which is ignored without it): a string or `Uint8Array`, `null` if over TLS but unknown, `false` if not over TLS. Unknown and no-TLS reject a `catalpn` token (`InvalidAlpnClaim`) |
| `clientCountry`, `clientRegion` | the client's ISO 3166 country (`"US"`) and region (`"CA"`), checked against `catgeoiso3166` (ignored without them). A country code matches any of its regions; a region code needs that region (`InvalidGeoClaim`) |
| `clientCertificateKeys` | the public keys (DER SubjectPublicKeyInfo, `Uint8Array`s) of the certificates in the client's TLS chain, checked against `cattpk` (ignored without it) byte for byte; `[]` for no certificate or no TLS. A mismatch throws `InvalidTlsKeyClaim` |
| `clientLocation` | `{ latitude, longitude }`, the client's WGS84 location, checked against `catgeocoord` (ignored without it): the client must be within one of its circles (`InvalidGeoClaim`). Unencrypted `catgeocoord` throws `MalformedClaim` unless `allowUnencryptedCatgeocoord`. Without `clientGeohash`, it checks `geohash` too, so the two claims can't disagree: the client must be in one of its geohashes' cells (`InvalidGeoClaim`), and a point on an edge between cells is in the one to its north or east |
| `clientAltitude` | the client's altitude in meters, checked against `catgeoalt` (ignored without it): within altitude ± deviation (`InvalidGeoClaim`) |
| `clientGeohash` | the client's geohash, checked against `geohash` by prefix, winning over `clientLocation` (without either, `geohash` is ignored). Claim geohashes longer than 4 characters, or CRS-wrapped, are rejected (`MalformedClaim`); a client outside the claim with `InvalidGeoClaim` |
| `allowUnencryptedPreciseGeohash` | accept `geohash` claims longer than 4 characters — **not CTA-5007-B conformant** |
| `clientIp`, `clientAsn` | the client's IP address and ASN, checked against `catnip` |
| `allowUnencryptedPreciseCatnip` | accept `catnip` full addresses and prefixes longer than /24 or /56 — **not CTA-5007-B conformant** in an unencrypted token |
| `notRelevant` | restrictive claims that can't apply to this recipient (`ClaimKey.Catu`, `Catm`, `Catnip`, `Catnetprint`), and with `refuseUncheckedClaims` the claims it refuses |
| `refuseUncheckedClaims` | refuse a token carrying a claim that restricts the request but isn't checked (`UnverifiedClaim`): `catalpn`, `cattpk`, `catgeoiso3166`, `geohash`, `catgeocoord` and `catgeoalt` without their option, `catreplay` 1 or 2 without `tokenSeenBefore` (0 permits replay), `moqt` and `moqt-reval` without `moqt`, and `catpor`, which isn't applied. A claim in `notRelevant` or `supportedClaims` isn't refused, and `catr`, `catif`, `catifdata` and unknown claims stay ignored. A malformed claim it would refuse throws `MalformedClaim`, from `checkWellFormed` too. `moqtLabels` says where it looks for `moqt` and `moqt-reval`, with or without `moqt`. Stricter than CTA-5007-B §4.3.1.5 allows: conformant tokens may be refused, but none is accepted that the default would refuse |
| `supportedClaims` | claims you support beyond those `verifyClaims` acts on (`ClaimKey.Catr`, `Catif`, `Catifdata`, `Catpor`, `Cattpk`, `Catgeocoord`, `Catgeoalt`, and `Catalpn`, `Catgeoiso3166`, `Geohash`, `Catreplay`), so a malformed copy throws `MalformedClaim`; unlisted ones are ignored, as CTA-5007-B §4.5 has recipients ignore claims they don't support. A listed `Catgeocoord` throws unless `allowUnencryptedCatgeocoord` is set |
| `allowUnencryptedCatgeocoord` | accept an unencrypted `catgeocoord` when it's in `supportedClaims` — **not CTA-5007-B conformant** (§4.6.15) |
| `dpopVerified` | set once you've verified the proof of possession a `cnf`-bound token requires (for `jkt`, its DPoP proof) |
| `maxRegexes` | the most regexes the `catu` and `cath` claims may hold between them, counting `catif` templates when `catif` is in `supportedClaims` (default 32); a token with more throws `MalformedClaim` before any is compiled |
| `tokenSeenBefore` | whether you've seen this token, checked against `catreplay` |
| `fingerprint` | `{ type: FingerprintType, value }`, checked against `catnetprint`; a claim of another type throws `InvalidNetworkFingerprintClaim` |
| `clientFingerprints` | the client's fingerprints by type, `{ [FingerprintType.JA3]: "...", [FingerprintType.JA4]: "..." }`, for `catnetprint` to be checked against the one of its type (case-insensitively). A claim naming a type that isn't there throws `UnverifiedClaim`. Not with `fingerprint` |
| `catnetprintLabel` | the key to read `catnetprint` under, if not `ClaimKey.Catnetprint` (-66000, a provisional private-use key); needs `fingerprint` or `clientFingerprints` |

`aud` is different: CTA-5007-B requires every recipient to check it, so a
token that has an `aud` is rejected (`UnverifiedClaim`) unless you pass
`audience` (or opt out with `skipAudienceCheck`). A token without an `aud`
is accepted unless `audience` or `requireAud` is set. Setting
`allowMissingAud` accepts it even when `audience` is set.

`catv` is always checked too, before any other claim. A token without one is
version 1. A `catv` other than the unsigned integer 1 is rejected:
another version with `UnsupportedVersion`, and any other value with
`MalformedClaim`. `skipCatvCheck` opts out.

A token that restricts the request (`catu`, `catm`, `cath`, `catnip`,
`catnetprint`) is checked against the context you pass: `uri`, `method`,
`headers`, `clientIp` and `clientAsn`, `clientFingerprints` or `fingerprint`. If you don't pass it, the token is rejected
(`UnverifiedClaim`), since CTA-5007-B accepts a claim only if what it asserts
is true or not relevant to the recipient. Pass every piece of request context
you have; list a claim that genuinely can't apply to you (such as `catm` for a
recipient that serves no HTTP methods) in `notRelevant`, which otherwise isn't
conformant. `catreplay` is checked when you pass `tokenSeenBefore`.

`cath` (CTA-5007-B §4.6.13) maps header names to the match conditions `catu`
uses, and every member must hold (`InvalidHeaderClaim` if not). Names compare
case-insensitively. Repeated field lines are combined in order, joined with
`", "`, and `Cookie` lines with `"; "`. A fetch `Headers` object has already
joined repeated lines with `", "`, `Cookie` included, so a split cookie
arrives as `a=1, b=2`; pass `[name, value]` pairs when you have the lines
separately. `Headers` values are decoded as UTF-8, and a header that isn't
valid UTF-8 is left out, so a member for it fails. A missing or empty header
never satisfies a member. Error messages name the header but quote neither
its value nor the claim's. Under
`moqt`, `cath` still applies: pass the headers of the request that opened the
WebTransport session, or list `cath` in `notRelevant` over native QUIC.

```js
verifyToken(bytes, "HS256", key, {
  uri: request.url,
  method: request.method,
  headers: request.headers, // a fetch Headers object
});
```

A token with a `cnf` claim is bound to a key, and this library doesn't verify
proofs of possession: it's rejected unless you verify the proof (for `jkt`, a
DPoP proof) yourself and pass `dpopVerified: true`. `token.dpopSettings()`
returns the token's `catdpop` settings (`window`, `jti`) to apply when you do.

Contradictory options (`skipAudienceCheck` with `audience`, or a `notRelevant`
claim whose context you also pass) throw a `TypeError`.

Unknown option names throw a `TypeError`, so a typo can't silently turn a
check off.

### Keys

- **HS256**: the raw shared secret, at least 32 bytes.
- **ES256 / PS256**: a PKCS#8 DER private key to sign, and an SPKI DER public
  key to verify. `pemToDer` converts `PRIVATE KEY` and `PUBLIC KEY` PEM blocks.
  WebCrypto exports these formats directly
  (`crypto.subtle.exportKey("pkcs8" | "spki", key)`).

Don't sign HS256 tokens in a browser: anyone who can read the page can read
the secret. Verify ES256 or PS256 tokens there, and sign on a server.

### CAT claims and constants

Claim labels and claim-value codes are exported as enums: `ClaimKey`,
`UriComponent`, `MatchType`, `ReplayValue`, `RenewalType`, `RenewalParam`,
`NetprintParam`, `FingerprintType`, `CatifReplace` and `MoqtAction`.

```js
import { ClaimKey, MatchType, ReplayValue, UriComponent, signToken } from "@fastly/common-access-token";

signToken(
  {
    alg: "HS256",
    expiresIn: 300,
    claims: {
      [ClaimKey.Catu]: {
        [UriComponent.Scheme]: { [MatchType.Exact]: "https" },
        [UriComponent.Host]: { [MatchType.Suffix]: ".example.com" },
      },
      [ClaimKey.Catm]: ["GET", "HEAD"],
      [ClaimKey.Catreplay]: ReplayValue.Prohibited,
    },
  },
  key,
);
```

`signToken` checks the CAT claims the way verifiers do, and throws a
`CatError` (`MalformedClaim`, with `claim` naming the claim) instead of
signing a token they would reject: a `catreplay` other than 0, 1 or 2, or a
malformed `catm`, `cath`, `catr`, `catif`, `catdpop` or `catnip` (full
addresses and
prefixes longer than /24 or /56 included, unless
`allowUnencryptedPreciseCatnip` is set). With a `moqt` claim, given as
`moqt` or in `claims` under `moqtLabels.moqt`, `catreplay` 1 (single
connection) also needs `cti` and `exp`. Other claims are signed as given.

`claimName` and `claimLabel` map claim labels to the names the specifications
use and back, so a decoded payload can be shown by name. `headerParamName` /
`headerParamLabel` do the same for COSE header parameters (`alg`, `crit`,
`kid`), and `replayValueName` / `replayValueFromName` for `catreplay` values
(`permitted`, `prohibited`, `reuse_detection`). Unknown codes and names give
`undefined`, and names are matched exactly (case-sensitive). The names of
`catnetprint`, `moqt` and `moqt-reval` describe their provisional default
labels, not ones passed as `catnetprintLabel` or `moqtLabels`.

```js
import { ClaimKey, claimLabel, claimName, decodeToken, replayValueName } from "@fastly/common-access-token";

claimName(ClaimKey.MoqtReval); // "moqt-reval"
claimLabel("catu"); // 312 (ClaimKey.Catu)
replayValueName(2); // "reuse_detection"

for (const [label, value] of decodeToken(bytes).payload()) {
  console.log(claimName(label) ?? label, value);
}
```

### URI restrictions (catu)

`catu` (CTA-5007-B §4.6.10) has a typed field, keyed by URI component name:
`scheme`, `host`, `port`, `path`, `query`, `parent_path`, `filename`, `stem`
or `extension`. Each component takes one match, or an array of matches of
different kinds, and every match on every component must hold.

```js
import { signToken, verifyToken } from "@fastly/common-access-token";

const bytes = signToken(
  {
    alg: "HS256",
    expiresIn: 300,
    catu: {
      scheme: { exact: "https" },
      host: { suffix: ".example.com" },
      path: [{ prefix: "/videos/" }, { suffix: ".m3u8" }],
      // also { contains }, { regex, groups }, { sha256 } and { sha512_256 }
    },
  },
  key,
);

const token = verifyToken(bytes, "HS256", key, {
  uri: "https://cdn.example.com/videos/master.m3u8",
});
token.catuClaim();
// { scheme: [{ exact: "https" }], host: [{ suffix: ".example.com" }],
//   path: [{ prefix: "/videos/" }, { suffix: ".m3u8" }] }
```

`catuClaim()` returns `undefined` without the claim, and throws a `CatError`
(`MalformedClaim`) if it's malformed. It lists every component's matches in
an array, so its result can be passed back as `catu` and signs to the same
bytes; a component listed with no match (`path: []`) restricts nothing. The text matches take
strings, and `sha256` and `sha512_256` take a `Uint8Array` digest. A `regex`
is a POSIX extended regular expression; each `groups` entry stands for a
capture group, and `null` matches anything. Verifiers reject a string group
value, since POSIX capture semantics aren't implemented. Repetition operators
straight after another (`*?`, `+?`, `**`) are rejected, as POSIX leaves them
undefined.

Unknown component names and match kinds, more than one match of a kind on a
component, and `catu` together with `claims[ClaimKey.Catu]` throw a
`TypeError`. The raw form above, by `UriComponent` and `MatchType` codes,
still works.

### Header restrictions (cath)

`cath` (CTA-5007-B §4.6.13) has a typed field too, keyed by header name. Each
header takes the matches `catu` does: one, or an array of matches of
different kinds, all of which must hold. An empty array requires only that
the header be present and non-empty. Names compare case-insensitively when
verifying (see [Verifying](#verifying)).

```js
const bytes = signToken(
  {
    alg: "HS256",
    expiresIn: 300,
    cath: {
      "User-Agent": { contains: "Mozilla" },
      "X-Tenant": [{ prefix: "t-" }, { regex: "^t-[0-9]+$" }],
      "X-Session": [], // must be present and non-empty
    },
  },
  key,
);

verifyToken(bytes, "HS256", key, { headers: request.headers });
decodeToken(bytes).cathClaim();
// { "User-Agent": [{ contains: "Mozilla" }],
//   "X-Session": [],
//   "X-Tenant": [{ prefix: "t-" }, { regex: "^t-[0-9]+$", groups: [] }] }
```

`cathClaim()` returns `undefined` without the claim, and throws a `CatError`
(`MalformedClaim`) if it's malformed, as `checkWellFormed` would: a name
that isn't an RFC 9110 token, a header listed twice (ignoring case), or a
regex or hash verifiers refuse. It
lists each header's matches in an array, under the name as the claim gives
it, so its result can be passed back as `cath` and signs to the same bytes.

`signToken` refuses what verifiers would reject or CTA-5007-B forbids
issuing, with a `CatError` (`MalformedClaim`): no headers, a name that
isn't an RFC 9110 token, two names equal ignoring case, a regex verifiers
refuse (including any string `groups` value), and a hash that isn't 32 bytes.
Unknown match kinds, more than one match of a kind on a header, a value
that isn't a match or an array of them, and `cath` together with
`claims[ClaimKey.Cath]` throw a `TypeError`. A header's value can be a
credential (`Authorization`, `Cookie`), and so can a match built around one,
so error messages name the header but never quote a match's value or
pattern.

### Responses to rejection (catif)

`catif` (CTA-5007-B §4.9.1) tells a recipient how to respond when it rejects
a request because of the token: for each claim key, or array of claim keys,
whose failure caused the rejection, an HTTP status code, headers to add, and
optionally the ID of the key it signs embedded tokens with. This library
builds and reads the claim; acting on it is up to the recipient, and
`verifyClaims` ignores it.

It's a `Map`, or a plain object keyed as `claims` is, from keys to actions,
`{ status, headers?, kid? }`. A header value is a string, or an array of
parts the recipient processes and concatenates: a string, used as it is; an
integer it replaces, `CatifReplace.Uri`, `UriWithoutToken` or
`RejectedLabels` (or a negative integer for private use); or
`{ token: claims }`, a claim set it signs into a token, filling in a `null`
`iss` or `iat`.

```js
import { CatifReplace, ClaimKey, decodeToken, signToken } from "@fastly/common-access-token";

const bytes = signToken(
  {
    alg: "HS256",
    expiresIn: 300,
    catif: new Map([
      // CTA-5007-B §4.9.1.2: once exp has passed, redirect to an auth
      // service with a fresh token, which the recipient signs with "abc123".
      [
        ClaimKey.Exp,
        {
          status: 307,
          headers: {
            Location: [
              "https://auth.example.net/?CAT=",
              { token: { [ClaimKey.Iss]: null, [ClaimKey.Iat]: null } },
            ],
          },
          kid: "abc123",
        },
      ],
      // An array of claim keys needs a Map.
      [[ClaimKey.Catnip, ClaimKey.Catgeoiso3166], { status: 451 }],
      [ClaimKey.Catu, { status: 403, headers: { "X-Request": [CatifReplace.UriWithoutToken] } }],
    ]),
  },
  key,
);

const actions = decodeToken(bytes).catifClaim(); // a Map, keyed as above
actions.get(ClaimKey.Exp).status; // 307
```

`catifClaim()` returns `undefined` without the claim, and throws a `CatError`
(`MalformedClaim`) for a claim `signToken` would refuse. Its result is a
`Map` keyed as `token.claims()` is (array keys are frozen arrays, so look one
up by iterating), and token parts' claim sets are `Map`s whose integral
floats, unlike `token.claims()`'s, stay `{ float: n }`. An action has
`headers` and `kid` exactly when the claim lists them (`headers: {}` is an
empty header map, which a `kid` needs before it), so the result can be passed
back as `catif` and signs to the same bytes.

`signToken` refuses, with a `CatError` (`MalformedClaim`), a status
outside 100–599, a header name that isn't an RFC 9110 token or that repeats
ignoring case, a control character other than tab in a header value, an
empty array of parts, more than 49 array elements in one action's headers
(counting arrays inside token claim sets), a `null` in a token's claims other
than `iss` or `iat`, a token claim set whose claims would be refused if
signed, a `kid` with a control character, and an empty array key.
`RejectedLabels` tells the client which claims failed; CTA-5007-B §4.9.1
warns that this can disclose information. Unknown fields, a value of the
wrong type, two keys that name the same claim key (`4` and `4n`), and
`catif` together with `claims[ClaimKey.Catif]` throw a `TypeError`.

### Media over QUIC

`moqt` and `moqt-reval` claims from
[draft-ietf-moq-c4m-02](https://datatracker.ietf.org/doc/draft-ietf-moq-c4m/02/)
have typed fields. Namespace fields and track names are strings (UTF-8) or
`Uint8Array`s, and matching is bytewise.

```js
import { MoqtAction, signToken, verifyToken } from "@fastly/common-access-token";

const bytes = signToken(
  {
    alg: "HS256",
    expiresIn: 3600,
    moqt: [
      {
        actions: [MoqtAction.PublishNamespace, MoqtAction.Publish],
        namespace: ["example.com", "alice"], // exact matches
        track: { prefix: "video-" },          // or { exact }, { suffix }
      },
    ],
    moqtReval: 300, // recipients must revalidate every 300 s
  },
  key,
);

// A relay authorizing one action:
const token = verifyToken(bytes, "HS256", key, {
  moqt: { action: MoqtAction.Publish, namespace: ["example.com", "alice"], track: "video-hd" },
  moqtRevalidation: 60, // omit if you can't revalidate; such tokens are then rejected
});
```

With `moqt` set, tokens without a `moqt` claim are denied, as are tokens with
`catreplay` 1 unless you pass `tokenSeenBefore` (whether the token was already
accepted on another connection). `catm` doesn't apply to a MoQ action, but
`catu` does: pass the connection URI (for WebTransport, the session URL) as
`uri`.

Approving a namespace action (`SubscribeNamespace`, `SubscribeTracks`) checks
only the request's namespace, not what the action then delivers. Check each
namespace or track before delivering it:

```js
if (token.moqtMatchesName(MoqtAction.SubscribeTracks, ["live"], trackName)) {
  deliver(trackName);
}
```

`token.moqtClaim()` and `token.moqtReval()` read the claims. IANA hasn't
assigned their labels yet, so the defaults are the draft's placeholders
(`ClaimKey.Moqt`, `ClaimKey.MoqtReval`); pass `moqtLabels` when signing or
verifying, or a label to the readers, to use others.

### Claim values

| CBOR | JavaScript |
|---|---|
| integer | `number`, or `bigint` beyond ±(2^53 − 1) |
| float | `number`, or `{ float: n }` to encode an integral value as a float |
| text / byte string | `string` / `Uint8Array` (a Node.js `Buffer` works) |
| array | `Array` |
| map | `Map`, or a plain object (see below for keys) |
| tag | `{ tag, value }` |
| null | `null` |
| boolean | `boolean` |
| undefined, other simple values | `{ simple: n }` (undefined is 23) |

Decoded maps are always `Map`s, and decoded floats are plain numbers. JS
`undefined` isn't a claim value; write CBOR's undefined as `{ simple: 23 }`.
Simple values 20–22 are `false`, `true` and `null`, and 24–31 are reserved
and throw a `TypeError`.

Map keys (the `MapKey` type) are integers, text, or arrays of those. CWT and
COSE labels can be integers or text (RFC 8392, RFC 9052), `cath` is keyed by
header names (CTA-5007-B §4.6.13), and `catif` by text and arrays (§4.9.1):

- A `Map`'s `number` and `bigint` keys are integers, its `string` keys are
  text (even `"12"`), and its array keys (`[322, "Location"]`) are arrays.
- A plain object's keys are always strings. A canonical integer
  (`/^(0|-?[1-9][0-9]*)$/`, within ±`Number.MAX_SAFE_INTEGER`) is an integer
  key, and anything else is a text key, so `{ 12: x }` is keyed by the integer
  12 and `{ "01": x }` by the text `"01"`. Use a `Map` for a text key that
  looks like an integer, or for a text key named `tag`, `float` or `simple`:
  an object with one of those keys is a special form above, never a map.
- Decoded integer keys are numbers (bigints beyond ±(2^53 − 1)), text keys
  strings, and array keys frozen arrays. `Map.get` finds an array key only by
  identity, so look one up by iterating:
  `[...map].find(([k]) => Array.isArray(k) && k[0] === 322)`.

`token.claim(label)` takes any `MapKey`, so `token.claim("note")` reads a claim
with a text label. Claims with text labels are never registered claims: a text
`"aud"` isn't `aud`, and verification ignores it like any unknown claim.

`token.audience` is the `aud` claim as encoded: a string, or an array of
strings. To match audiences use `token.audiences`, which is every audience in
either form, or the `audience` verify option.

`token.claims()` returns the claims other than the registered ones (1–7),
which have their own getters (`issuer`, `audiences`, `expiration`, …).
`token.payload()` returns every claim exactly as encoded, so an array `aud`
stays an array. `token.keyId` is the key ID as encoded (usually a
`Uint8Array`); `token.keyIdText` reads it as UTF-8 text.

### Errors

Tokens that fail to decode, sign or verify throw an `Error` with
`name === "CatError"` and a `code`, such as `"Expired"`,
`"SignatureVerification"` or `"InvalidUriClaim"` (the `CatErrorCode` type
lists them all). A malformed claim has the code `"MalformedClaim"` and a
`claim` property naming the claim; `claim` is `undefined` for every other
code. A restrictive claim checked without the request detail it needs
(`uri`, `method` ...) throws `"UnverifiedClaim"`. Bad arguments throw a
`TypeError`.

Each `CatError` also has a `category`, for choosing a response without
listing every code (the `CatErrorCategory` type lists them):

| `category` | Meaning | Typical response |
| --- | --- | --- |
| `"Malformed"` | the token or a claim is invalid, whatever the request: the issuer's error | bad token |
| `"Untrusted"` | not signed with a key and algorithm this recipient accepts (`SignatureVerification`, `InvalidAlgorithm`): forged, or for another key | refuse as unauthorized, but log it apart from a garbled token |
| `"Unauthorized"` | the token excludes this request or recipient | refuse |
| `"Expired"` | `exp` is in the past | refuse, or have the client renew |
| `"NotYetValid"` | `nbf` is in the future | refuse |
| `"Unverifiable"` | the token may be fine, but this recipient can't check or honour it, such as a claim checked without its context or a proof of possession not confirmed | refuse as unauthorized, but log it apart from a real mismatch |
| `"Recipient"` | the recipient's own key or configuration, or a bug | internal error, not the client's fault; don't cache it |

A category describes the error, not the token. `"Malformed"` and
`"Untrusted"` errors mean the token is not valid (CTA-5007-B §4.3.1.2), so a
`catif` claim (§4.9.1) never applies to it. `"Unauthorized"`, `"Expired"`,
`"NotYetValid"` and `"Unverifiable"` errors are for a token that is valid
but unacceptable, if it's valid at all. `"Recipient"` is neither: it's the
recipient's own configuration or a bug. So the split tells you whether
`catif` may apply only once you know the token is valid: `verifySignature`
succeeded, and `checkWellFormed` passed with the same options, including
their `supportedClaims`. `verifyClaims` alone doesn't check the signature,
and it reports `exp`, `nbf`, `iss` and `aud` before claim shapes, so an
`"Expired"` or `"Unauthorized"` from it doesn't by itself show the token is
well-formed. A new code comes with one of these categories, so a `switch`
on `category` keeps working when codes are added.

```js
// CTA-5007-B §4.6.10: if the token came in the URL, remove it without
// re-encoding the rest of the URL. TOKEN_PARAM is whatever name your issuers
// use; the spec's examples use "CAT". A path-style parameter (;CAT=...) needs
// the same treatment.
const TOKEN_PARAM = "CAT";
const uri = request.url.replace(
  new RegExp(`([?&])${TOKEN_PARAM}=[^&#]*(&|(?=#)|$)`),
  (_, before, after) => (after === "&" ? before : ""),
);
try {
  verifyToken(bytes, "ES256", publicKey, { uri, method: request.method });
} catch (e) {
  if (e.name === "CatError" && e.code === "Expired") {
    // ask for a new token
  }
  if (e.name === "CatError" && e.code === "MalformedClaim") {
    // the issuer minted a bad token: e.claim names the claim
  }
  if (e.name === "CatError" && e.category === "Recipient") {
    // our own configuration: answer with an internal error
  }
  throw e;
}
```

## Bundlers

The browser build finds its `.wasm` file with
`new URL("…_bg.wasm", import.meta.url)` and uses top-level await. Vite and
webpack 5 handle both without configuration (the tests bundle an app with
each and run it in Chromium). Other tools may need to be told to copy the
`.wasm` file next to the JavaScript.

## Building from source

From this directory, with the `wasm32-unknown-unknown` Rust target and
`wasm-bindgen-cli` at the version of the `wasm-bindgen` crate in `Cargo.lock`
(the build prints the install command if it's missing):

```sh
npm install
npm run build        # or build:dev for a faster, unoptimized build
npm test             # Node.js tests, type checks, and headless Chromium tests
                     # (the web build directly, and bundled by Vite and webpack)
```

Set `CAT_BROWSER_CHANNEL=chrome` to run the browser test in an installed
Chrome instead of Playwright's Chromium (`npx playwright install chromium`).

## License

MIT
