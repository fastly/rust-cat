//! JavaScript/TypeScript bindings for [`common_access_token`], built with
//! wasm-bindgen and published to npm as `@fastly/common-access-token` (see
//! `npm/` at the repository root).
//!
//! The API is shaped for JavaScript rather than mirroring the Rust builders:
//! tokens are signed from one options object, `verifyToken` checks the
//! signature and the claims in one call, and claim values use native JS types
//! (see [`cbor`]). Every options object rejects unknown keys, so a misspelled
//! check (`expectedIssur`) fails loudly instead of being skipped.

mod cath;
mod catif;
mod catu;
mod cbor;
mod constants;
mod error;
mod fields;
mod moqt;

use common_access_token as cat;
use common_access_token::{
    cwt_keys, Algorithm, Audience, CborValue, KeyId, MapKey, RegisteredClaims, TokenBuilder,
    VerificationOptions, VerifyingKey,
};
use js_sys::{Array, Map, Uint8Array};
use wasm_bindgen::prelude::*;

use crate::error::{cat_error, type_error, Result};
use crate::fields::Fields;

pub use crate::constants::*;

#[wasm_bindgen(typescript_custom_section)]
const TS_TYPES: &'static str = r#"
/** A COSE algorithm: HMAC-SHA256 (MAC), ECDSA P-256 or RSASSA-PSS (signatures). */
export type Algorithm = "HS256" | "ES256" | "PS256";

/**
 * A CBOR claim value.
 *
 * - integers are `number`, or `bigint` beyond ±(2^53 - 1)
 * - floats are `number`; wrap an integral value as `{ float: 2 }` to encode it as a float
 * - maps are a `Map`, or a plain object such as `{ [UriComponent.Host]: ... }` (see `CborMap`)
 * - tags are `{ tag, value }`
 * - undefined and other CBOR simple values are `{ simple: n }` (undefined is 23)
 *
 * Decoded maps are always `Map`s.
 */
export type CborValue =
  | number
  | bigint
  | string
  | Uint8Array
  | null
  | boolean
  | CborValue[]
  | CborMap
  | { tag: number | bigint; value: CborValue }
  | { float: number }
  | { simple: number };

/**
 * A map key: an integer (`number`, or `bigint`), text
 * (`string`), or an array of those. Decoded array keys are frozen arrays,
 * which `Map.get` only finds by identity: look them up by iterating.
 */
export type MapKey = number | bigint | string | readonly (number | bigint | string)[];

/**
 * A map. A `Map`'s keys are read as `MapKey`s. A plain object's keys are
 * strings: a canonical integer (`/^(0|-?[1-9][0-9]*)$/`, within
 * ±`Number.MAX_SAFE_INTEGER`) is an integer key, and any other string a text
 * key. A text key that looks like an integer, or a text-keyed map with a key
 * named `tag`, `float` or `simple` (the special forms of `CborValue`), needs
 * a `Map`.
 */
export type CborMap = Map<MapKey, CborValue> | { [label: string | number]: CborValue };

/** What to put in a token. Times are Unix seconds. */
export interface TokenSpec {
  alg: Algorithm;
  /**
   * Key ID in the protected (signed) header. A string is written as its UTF-8
   * bytes, since COSE (RFC 9052) makes `kid` a byte string.
   */
  kid?: string | Uint8Array;
  /** Key ID in the unprotected header, written like `kid`. Can't be combined with `kid`. */
  unprotectedKid?: string | Uint8Array;
  iss?: string;
  sub?: string;
  /** One audience, or several (encoded as a CBOR array). */
  aud?: string | string[];
  exp?: number;
  /** Seconds from now until expiry; sets `exp`. Can't be combined with `exp`. */
  expiresIn?: number;
  nbf?: number;
  iat?: number;
  cti?: Uint8Array;
  /**
   * Other claims, by integer label (see `ClaimKey`). Registered claims 1-7
   * go in the fields above instead.
   *
   * CAT claims are checked the way verifiers check them, and a token they'd
   * reject isn't signed: it throws a `CatError` with code `MalformedClaim`
   * and `claim` naming the claim (`UnsupportedVersion` for a catv naming
   * another version). catreplay must be 0, 1 or 2; catm one to 64 text
   * methods; catr a renewal map CTA-5007-B 4.9.2 allows; catif well-formed
   * actions with a status from 100 to 599, valid header names and values,
   * and fewer than 50 array elements in each action's headers; catpor a
   * probability from 0 to 1 and an id that's bytes or names a byte-string
   * claim; catalpn 1 to 50 distinct byte strings; catgeoalt an altitude and
   * a non-negative deviation; cattpk a DER SubjectPublicKeyInfo; catifdata
   * text or an array of text, and only with `catifResponse`; and
   * catgeocoord is refused, as it must be encrypted, unless
   * `allowUnencryptedCatgeocoord` is set; catdpop must list no critical
   * setting and have unsigned `window` and `jti`; catnip must list IPv4
   * prefixes up to /24, IPv6 prefixes up to /56 or positive ASNs, not full
   * addresses, unless `allowUnencryptedPreciseCatnip` is set. With a `moqt`
   * claim, under its default label or `moqtLabels.moqt`, catreplay 1 also
   * needs `cti` and `exp`. Other claims are signed as given.
   */
  claims?: CborMap;
  /**
   * The `catu` claim (CTA-5007-B 4.6.10), keyed by URI component name: the
   * URI the token may be used for. Every match on every component must hold.
   * Can't be combined with `claims[ClaimKey.Catu]`.
   */
  catu?: CatuSpec;
  /**
   * The `cath` claim (CTA-5007-B 4.6.13), keyed by header name: the request
   * headers the token may be used with. Every match on every header must
   * hold. Checked as `cath` claims in `claims` are (`MalformedClaim`):
   * at least one header, names that are RFC 9110 tokens and don't repeat
   * ignoring case, and regexes and hashes verifiers accept. Can't be
   * combined with `claims[ClaimKey.Cath]`.
   */
  cath?: CathSpec;
  /**
   * The `catif` claim (CTA-5007-B 4.9.1): how a recipient responds when it
   * rejects a request because of the token. Checked as `catif` claims in
   * `claims` are (`MalformedClaim`). Can't be combined with
   * `claims[ClaimKey.Catif]`.
   */
  catif?: CatifSpec;
  /** A Media over QUIC (draft-ietf-moq-c4m-02) `moqt` claim: the permitted scopes. */
  moqt?: MoqtScopeSpec[];
  /**
   * The `moqt-reval` claim: how often, in seconds, recipients must revalidate.
   * Any non-negative number; 0 means no revalidation.
   */
  moqtReval?: number;
  /**
   * Labels to write `moqt` and `moqt-reval` under, instead of the draft's
   * defaults. A `moqt` claim given in `claims` under `moqtLabels.moqt` is
   * checked as one.
   */
  moqtLabels?: MoqtClaimLabels;
  /**
   * Allow full IP addresses and prefixes longer than /24 (IPv4) or /56
   * (IPv6) in a `catnip` claim. **Not CTA-5007-B conformant**, as these
   * tokens are unencrypted (4.6.9): only verifiers that set
   * `allowUnencryptedPreciseCatnip` accept the token. ASN ranges and ASN 0
   * are still refused.
   */
  allowUnencryptedPreciseCatnip?: boolean;
  /**
   * Sign a `catgeocoord` claim, which is otherwise refused. **Not CTA-5007-B
   * conformant**: 4.6.15 requires it to be conveyed encrypted, and these
   * tokens aren't, so only recipients that have agreed the exception accept
   * it.
   */
  allowUnencryptedCatgeocoord?: boolean;
  /**
   * Sign a `geohash` claim with geohashes longer than 4 characters, which is
   * otherwise refused. **Not CTA-5007-B conformant**: 4.6.16 requires such a
   * claim to be encrypted, so only verifiers that set
   * `allowUnencryptedPreciseGeohash` accept it.
   */
  allowUnencryptedPreciseGeohash?: boolean;
  /**
   * This token is one issued in response to a `catif` claim (such as the
   * token in a catif redirect), so it may carry `catifdata`. CTA-5007-B 4.7.3
   * forbids `catifdata` in any other token, so `signToken` otherwise refuses
   * it.
   */
  catifResponse?: boolean;
  /**
   * Start the token with the CWT tag (61), as it does by default. The tag is
   * optional (RFC 8392 §6) and the CTA-5007-B Annex A example tokens don't
   * carry it; with `false` the token starts with the COSE_Mac0 (17) or
   * COSE_Sign1 (18) tag, for recipients that accept only that form. The tag
   * isn't signed, and `decodeToken` and `verifyToken` accept either form.
   */
  cwtTag?: boolean;
}

/** A URI component a `catu` claim can restrict (see `UriComponent` for the codes). */
export type UriComponentName =
  | "scheme"
  | "host"
  | "port"
  | "path"
  | "query"
  | "parent_path"
  | "filename"
  | "stem"
  | "extension";

/**
 * A `catu` match, exactly one kind. Text matches compare the normalized
 * component; the hash matches compare its SHA-256 or SHA-512/256 digest.
 *
 * `regex` is a POSIX extended regular expression, unanchored. Each `groups`
 * entry stands for a capture group: `null` matches anything. Verifiers reject
 * a claim whose pattern uses non-POSIX syntax, that lists more groups than the
 * pattern has, or that gives a string for any group (POSIX capture semantics
 * aren't implemented).
 */
export type UriMatchSpec =
  | { exact: string }
  | { prefix: string }
  | { suffix: string }
  | { contains: string }
  | { regex: string; groups?: (string | null)[] }
  | { sha256: Uint8Array }
  | { sha512_256: Uint8Array };

/** A decoded `catu` match. A regex always has `groups`. */
export type UriMatch =
  | { exact: string }
  | { prefix: string }
  | { suffix: string }
  | { contains: string }
  | { regex: string; groups: (string | null)[] }
  | { sha256: Uint8Array }
  | { sha512_256: Uint8Array };

/**
 * A `catu` claim to sign: one match, or several of different kinds (all must
 * hold), per component.
 */
export type CatuSpec = { [C in UriComponentName]?: UriMatchSpec | UriMatchSpec[] };

/** A decoded `catu` claim. Each component's matches are in an array. */
export type CatuClaim = { [C in UriComponentName]?: UriMatch[] };

/**
 * A `cath` claim to sign: for each request header, by name, one match or
 * several of different kinds (all must hold), compared with the header's
 * combined value. An empty array requires only that the header be present
 * and non-empty.
 */
export type CathSpec = { [header: string]: UriMatchSpec | UriMatchSpec[] };

/** A decoded `cath` claim. Each header's matches are in an array, under the name as the claim gives it. */
export type CathClaim = { [header: string]: UriMatch[] };

/**
 * A `catif` claim to sign: an action for each claim key, or array of claim
 * keys, whose failure it responds to. A `Map`, or a plain object keyed as
 * `CborMap` is (`{ [ClaimKey.Exp]: ... }`); an array key needs a `Map`.
 */
export type CatifSpec =
  | Map<MapKey, CatifActionSpec>
  | { [label: string | number]: CatifActionSpec };

/**
 * How to respond: an HTTP status code (100-599), response headers, and the
 * ID of the key the recipient signs `{ token }` parts with. `headers: {}` is
 * written as an empty header map; leave `headers` out to write none.
 */
export interface CatifActionSpec {
  status: number;
  headers?: { [name: string]: CatifHeaderValueSpec };
  kid?: string;
}

/** A header value: text, or parts the recipient processes and concatenates. */
export type CatifHeaderValueSpec = string | CatifPartSpec[];

/**
 * A header value part: text, used as it is; an integer the recipient
 * replaces (`CatifReplace`, or a negative integer for private use); or a
 * claim set the recipient signs into a token. A `null` `iss` or `iat` in it
 * is filled in by the recipient.
 */
export type CatifPartSpec = string | number | bigint | { token: CborMap };

/**
 * A decoded `catif` claim, keyed as `Token.claims()` is: array keys are
 * frozen arrays, so look them up by iterating.
 */
export type CatifClaim = Map<MapKey, CatifAction>;

/** A decoded action. `headers` and `kid` are present when the claim lists them. */
export interface CatifAction {
  status: number;
  headers?: { [name: string]: CatifHeaderValue };
  kid?: string;
}

/** A decoded header value. */
export type CatifHeaderValue = string | CatifPart[];

/**
 * A decoded part. Integers beyond ±(2^53 - 1) are bigints. In a token's
 * claims, integral floats (such as `2.0`) are `{ float: n }`, unlike
 * `Token.claims()`, so the claim set signs back as it was.
 */
export type CatifPart = string | number | bigint | { token: Map<MapKey, CborValue> };

/** A namespace field or track name. Strings are encoded as UTF-8. */
export type MoqtName = string | Uint8Array;

/** A name to match: exact when given bare. */
export type MoqtMatchSpec = MoqtName | { exact: MoqtName } | { prefix: MoqtName } | { suffix: MoqtName };

/** A decoded match. */
export type MoqtMatch = { exact: Uint8Array } | { prefix: Uint8Array } | { suffix: Uint8Array };

/** One `moqt` scope to sign: actions, plus the names they apply to. */
export interface MoqtScopeSpec {
  actions: MoqtAction[];
  /** Matches for the leading namespace fields, in order. */
  namespace?: MoqtMatchSpec[];
  /** The namespace must have exactly these fields (the draft's trailing nil). */
  namespaceEnd?: boolean;
  track?: MoqtMatchSpec;
}

/** One decoded `moqt` scope. `actions` keeps codes this library doesn't know. */
export interface MoqtScope {
  actions: number[];
  namespace: MoqtMatch[];
  namespaceEnd: boolean;
  track?: MoqtMatch;
}

/**
 * A MoQ action to authorize. Session actions (SETUP) take no names, namespace
 * actions take `namespace`, and track actions take `namespace` and `track`.
 */
export interface MoqtRequest {
  action: MoqtAction;
  namespace?: MoqtName[];
  track?: MoqtName;
}

/**
 * Claim labels for `moqt` and `moqt-reval`. IANA hasn't assigned them; the
 * defaults (`ClaimKey.Moqt`, `ClaimKey.MoqtReval`) are the draft's placeholders.
 * The two must differ (an omitted one counts as its default), and neither can
 * be a registered claim (1-7); otherwise a `TypeError` is thrown.
 */
export interface MoqtClaimLabels {
  moqt?: number;
  reval?: number;
}

/**
 * Claim checks for `verifyToken` and `Token.verifyClaims`. `exp` and `nbf`
 * are checked when present. A token that restricts the request (catu, catm,
 * cath, catnip, catnetprint) is checked against what you pass: `uri`,
 * `method`, `headers`, `clientIp`/`clientAsn`, `clientFingerprints` or
 * `fingerprint`. If you don't pass it, the token is rejected
 * (`UnverifiedClaim`), since its restriction can't be judged; pass
 * every piece of request context you have, and list a claim that genuinely
 * can't apply to you in `notRelevant`. catreplay is checked when you pass
 * `tokenSeenBefore`. The claims recipients MAY support are ignored without
 * their context, unless `refuseUncheckedClaims` is set.
 */
export interface VerifyOptions {
  /** Current time in Unix seconds. Defaults to `Date.now()`. */
  now?: number;
  /** Check `exp` when present (default true). */
  verifyExp?: boolean;
  /** Reject tokens without `exp` (default false). */
  requireExp?: boolean;
  /** Check `nbf` when present (default true). */
  verifyNbf?: boolean;
  /** Expected `iss`. Tokens without an `iss` are rejected too. */
  issuer?: string;
  /** Reject tokens without an `iss`, even when no `issuer` is given. */
  requireIss?: boolean;
  /**
   * The audience, or audiences, this recipient answers to. A token whose `aud`
   * lists none of them is rejected, as is one without an `aud` (unless
   * `allowMissingAud` is set). CTA-5007-B
   * 4.6.2 requires recipients to check `aud`, so a token that has an `aud` is
   * rejected (`UnverifiedClaim`) unless this is given or `skipAudienceCheck`
   * is set. Matching is exact and case-sensitive.
   */
  audience?: string | string[];
  /**
   * Reject tokens without an `aud`. A present `aud` still has to match
   * `audience`.
   */
  requireAud?: boolean;
  /**
   * Accept a token without an `aud` even when `audience` is given; a present
   * `aud` must still match. CTA-5007-B 4.6.2 constrains only a present `aud`,
   * so this is conformant, but a token without one names no recipient: every
   * recipient sharing the key accepts it. Can't be combined with `requireAud`
   * (that throws a `TypeError`).
   */
  allowMissingAud?: boolean;
  /**
   * Accept a token's `aud` without matching it. **Not CTA-5007-B conformant**:
   * it accepts tokens issued for other recipients. Only for deployments that
   * have agreed with their issuers not to enforce `aud`. Can't be combined
   * with `audience` (that throws a `TypeError`).
   */
  skipAudienceCheck?: boolean;
  /**
   * Accept a token whatever its `catv` holds. **Not CTA-5007-B conformant**:
   * 4.6.8 says "A recipient MUST reject a token with an unsupported version
   * number". By default, `catv` is checked before any other claim: a token
   * without one is version 1, another version is rejected with
   * `UnsupportedVersion`, and a value that isn't an unsigned integer with
   * `MalformedClaim`. Only for issuers known to emit another `catv` for
   * tokens that otherwise follow version 1.
   */
  skipCatvCheck?: boolean;
  /** Request URI to check the catu claim against. */
  uri?: string;
  /** HTTP method to check the catm claim against (compared exactly). */
  method?: string;
  /**
   * The request's headers, to check the cath claim against: a fetch
   * `Headers` object, any iterable of `[name, value]` pairs (one per field
   * line), or an object from names to a value or an array of values. Names
   * compare case-insensitively. Repeated names are combined in order, joined
   * with `", "` (`Cookie` with `"; "`). A fetch `Headers` object has already
   * joined repeated lines with `", "`, `Cookie` included, so pass pairs when
   * line boundaries matter. Its values are decoded as UTF-8, and a header
   * that isn't valid UTF-8 is left out. A missing or empty header never
   * satisfies a cath member. Passing `headers`, even empty, says the request
   * has no others.
   */
  headers?: Iterable<readonly [string, string]> | Record<string, string | readonly string[]>;
  /** The client's IP address, to check the catnip claim against. */
  clientIp?: string;
  /**
   * The client's autonomous system number, to check the catnip claim against.
   * This library can't look it up.
   */
  clientAsn?: number;
  /**
   * Accept catnip full addresses and prefixes longer than /24 (IPv4) or /56
   * (IPv6). **Not CTA-5007-B conformant** for an unencrypted token, which
   * these entries make invalid (to keep precise client addresses out of
   * tokens); they only narrow access, so this doesn't widen it.
   */
  allowUnencryptedPreciseCatnip?: boolean;
  /**
   * The request's TLS ALPN, to check the catalpn claim against: the protocol
   * ID (a string is UTF-8 encoded), `null` if the request is over TLS but
   * the ALPN isn't known, or `false` if it isn't over TLS. Without it,
   * catalpn is ignored, as recipients MAY support it; with it, a token whose
   * catalpn doesn't list the ALPN is rejected (`InvalidAlpnClaim`), as is
   * any catalpn token when the ALPN is unknown or there's no TLS. A malformed
   * catalpn throws `MalformedClaim`.
   */
  alpn?: string | Uint8Array | null | false;
  /**
   * The public keys of the certificates in the client's TLS or QUIC chain,
   * each a DER SubjectPublicKeyInfo, to check the cattpk claim against;
   * ignored without it. Pass `[]` for a client with no certificate, or a
   * request not over TLS. A token whose cattpk isn't one of them throws
   * `InvalidTlsKeyClaim`, compared byte for byte; a malformed cattpk throws
   * `MalformedClaim`, and a key that isn't an SPKI a `TypeError`. This
   * library doesn't parse certificates or validate the chain.
   */
  clientCertificateKeys?: Uint8Array[];
  /**
   * The client's ISO 3166-1 alpha-2 country (`"US"`), to check the
   * catgeoiso3166 claim against; ignored without it. A code in the claim
   * matches any region of its country; one with a region (`"US-CA"`) needs
   * `clientRegion`. Mismatches throw `InvalidGeoClaim`, and a malformed
   * claim `MalformedClaim`.
   */
  clientCountry?: string;
  /** The client's ISO 3166-2 region within `clientCountry`, without the country (`"CA"`). */
  clientRegion?: string;
  /**
   * The client's geohash, to check the geohash claim against; without it,
   * the geohash of `clientLocation` is used, and without either the claim
   * is ignored. The client matches a geohash in the claim that its own
   * starts with. A claim geohash longer than 4 characters, or in a
   * coordinate system other than WGS84, makes the token invalid
   * (`MalformedClaim`); a client outside the claim throws `InvalidGeoClaim`.
   */
  clientGeohash?: string;
  /**
   * The client's WGS84 latitude and longitude, in decimal degrees, to check
   * the catgeocoord claim against; ignored without it. The client must be
   * within one of the claim's circles, measured along the WGS84 geodesic,
   * or the token throws `InvalidGeoClaim`. An unencrypted catgeocoord, as
   * every token from this library is, throws `MalformedClaim` unless
   * `allowUnencryptedCatgeocoord` is set, as does one in another coordinate
   * system. Out-of-range coordinates throw a `TypeError`.
   *
   * Without `clientGeohash`, it checks the geohash claim too, so the two
   * claims can't disagree about where the client is: the client must be in
   * the cell of one of the claim's geohashes (a point on an edge between
   * cells is in the one to its north or east), or the token throws
   * `InvalidGeoClaim`. `allowUnencryptedCatgeocoord` isn't needed for
   * that.
   */
  clientLocation?: { latitude: number; longitude: number };
  /**
   * The client's altitude in meters above the WGS84 datum, to check the
   * catgeoalt claim against; ignored without it. Outside the claim's
   * altitude plus or minus its deviation (inclusive), the token throws
   * `InvalidGeoClaim`.
   */
  clientAltitude?: number;
  /**
   * Accept geohash claims with geohashes longer than 4 characters. **Not
   * CTA-5007-B conformant**: 4.6.16 requires them to be encrypted.
   */
  allowUnencryptedPreciseGeohash?: boolean;
  /**
   * Accept a catgeocoord claim that isn't encrypted, when it's checked: with
   * `clientLocation`, or when catgeocoord is in `supportedClaims`. **Not
   * CTA-5007-B conformant**: 4.6.15 has recipients treat such a request as
   * invalid, and these tokens aren't encrypted.
   */
  allowUnencryptedCatgeocoord?: boolean;
  /**
   * Restrictive claims that can't apply to this recipient (catu, catm, cath,
   * catnip, catnetprint, by `ClaimKey`), so tokens carrying them aren't
   * rejected for want of context. With `refuseUncheckedClaims`, the claims
   * it refuses can be listed too, but not one also in `supportedClaims`,
   * nor catreplay with `moqt`, which reads it. Listing one that does apply is **not CTA-5007-B conformant**. Any other
   * claim, or one whose context you also pass, throws a `TypeError`. Under `moqt`, catm is treated as not
   * relevant; cath isn't (pass the headers of the request that opened a
   * WebTransport session, or list cath over native QUIC).
   */
  notRelevant?: ClaimKey[];
  /**
   * Claims this recipient supports beyond those `verifyClaims` acts on (by
   * `ClaimKey`): catr, catif, catifdata, catpor, cattpk, catgeocoord,
   * catgeoalt, and catalpn, catgeoiso3166, geohash and catreplay, which are
   * otherwise read only with their context. A malformed copy of a listed
   * claim then throws `MalformedClaim`; unlisted ones are ignored, as
   * CTA-5007-B 4.5 has recipients ignore claims they don't support. catifdata
   * may be outside a catif claim (a rule for issuers only). A listed
   * catgeocoord throws `MalformedClaim` unless `allowUnencryptedCatgeocoord`
   * is set, as 4.6.15 has recipients reject one that isn't encrypted. Any
   * other claim throws a `TypeError`. Under `refuseUncheckedClaims`, a
   * listed claim counts as handled by you, so it isn't refused.
   */
  supportedClaims?: ClaimKey[];
  /**
   * Refuse a token carrying a claim that restricts the request but isn't
   * checked (default false): catalpn without `alpn`, cattpk without
   * `clientCertificateKeys`, catgeoiso3166 without `clientCountry`, geohash
   * without `clientGeohash` or `clientLocation`, catgeocoord without
   * `clientLocation`, catgeoalt without `clientAltitude`, catreplay 1 or 2
   * without `tokenSeenBefore` (0 permits replay, so it restricts nothing),
   * moqt and moqt-reval without `moqt`, and catpor, which this library
   * never applies. Such a token throws `UnverifiedClaim`, naming the claim
   * and the option that checks it, unless the claim is in `notRelevant` or
   * `supportedClaims`. Its shape is checked first, as `supportedClaims`
   * checks it, so a malformed one throws `MalformedClaim`, from
   * `checkWellFormed` too. catr,
   * catifdata and catif, which restrict nothing, catm under `moqt`, and
   * claim keys this library doesn't know are still ignored. **Stricter
   * than CTA-5007-B allows**, whose 4.3.1.5 has a recipient ignore claims it
   * doesn't support: conformant tokens may be refused, but no token the
   * default would refuse is accepted.
   */
  refuseUncheckedClaims?: boolean;
  /** Whether this token was seen before, for the catreplay claim. */
  tokenSeenBefore?: boolean;
  /**
   * Network fingerprint to check the catnetprint claim against. A claim of
   * another type throws `InvalidNetworkFingerprintClaim`; to pass several
   * types, use `clientFingerprints` instead.
   */
  fingerprint?: { type: FingerprintType; value: string };
  /**
   * The client's network fingerprints, by type, for the catnetprint claim:
   * `{ [FingerprintType.JA3]: "...", [FingerprintType.JA4]: "..." }`. The
   * claim's value is compared, case-insensitively, with the one of the type
   * it names, and a different value throws `InvalidNetworkFingerprintClaim`.
   * A claim naming a type you didn't pass throws `UnverifiedClaim`, since it
   * can't be checked. `{}` is the same as leaving it out. Can't be combined
   * with `fingerprint`.
   */
  clientFingerprints?: Partial<Record<FingerprintType, string>>;
  /**
   * Where to read the catnetprint claim, if not `ClaimKey.Catnetprint`, whose
   * private-use key is provisional until the claim is registered. Requires
   * `fingerprint` or `clientFingerprints`.
   */
  catnetprintLabel?: number;
  /**
   * The MoQ action to authorize against the `moqt` claim. Tokens without a
   * `moqt` claim are then denied, as are tokens with `catreplay` 1 but no `cti`
   * or `exp`, or without `tokenSeenBefore` (whether the token was accepted on
   * another connection). Pass the connection URI as `uri` for a catu claim. Approving a namespace action doesn't limit what it delivers: check
   * each delivered namespace or track with `Token.moqtMatchesName`.
   */
  moqt?: MoqtRequest;
  /**
   * The shortest `moqt-reval` interval, in seconds, this recipient can honor.
   * Omit it if you can't revalidate: tokens asking for revalidation are then
   * rejected. Requires `moqt`.
   */
  moqtRevalidation?: number;
  /**
   * Where to read `moqt` and `moqt-reval`, if not the defaults. Requires
   * `moqt`, or `refuseUncheckedClaims`, which then refuses the claims at
   * these labels when `moqt` isn't given.
   */
  moqtLabels?: MoqtClaimLabels;
  /**
   * Set once you've verified the proof of possession a `cnf`-bound token
   * requires (for `jkt`, its DPoP proof). Every token with a `cnf` claim is
   * rejected without it (`UnverifiedClaim`, or `MoqtDpopRequired` under
   * `moqt`): this library doesn't verify proofs. See `Token.dpopSettings`.
   */
  dpopVerified?: boolean;
  /**
   * The most regexes the catu and cath claims may hold between them (default
   * 32), counting those in catif token templates when catif is in
   * `supportedClaims`. A cath claim can list any number of headers, each
   * with a regex that's compiled when the token is checked, so a token with
   * more throws `MalformedClaim` before any is compiled. Only claims this
   * verification reads count. `signToken` refuses a token over the default.
   */
  maxRegexes?: number;
}

/** `CatError.code` values: the Rust `Error` variant names. */
export type CatErrorCode =
  | "CborEncode"
  | "CborDecode"
  | "InvalidFormat"
  | "InvalidAlgorithm"
  | "UnsupportedCriticalHeader"
  | "InvalidKey"
  | "SignatureVerification"
  | "MissingClaim"
  | "Expired"
  | "NotYetValid"
  | "InvalidIssuer"
  | "InvalidAudience"
  | "InvalidClaimValue"
  | "InvalidRegisteredClaim"
  | "MalformedClaim"
  | "InvalidUriClaim"
  | "InvalidHeaderClaim"
  | "InvalidAlpnClaim"
  | "InvalidTlsKeyClaim"
  | "InvalidGeoClaim"
  | "InvalidMethodClaim"
  | "ReplayViolation"
  | "InvalidNetworkFingerprintClaim"
  | "MoqtNotAuthorized"
  | "MoqtRevalidationUnsupported"
  | "MoqtDpopRequired"
  | "UnverifiedClaim"
  | "UnsupportedVersion"
  | "InvalidNetworkClaim"
  | "Other";

/**
 * `CatError.category` values: the Rust `ErrorCategory` names, for choosing a
 * response. A category describes the error, not the token. `"Malformed"`
 * and `"Untrusted"` errors mean the token is not valid (CTA-5007-B
 * 4.3.1.2), and a `catif` claim (4.9.1) never applies to it;
 * `"Unauthorized"`, `"Expired"`, `"NotYetValid"` and `"Unverifiable"` ones
 * are for a token that is valid but unacceptable, if it's valid at all.
 * `"Recipient"` is neither. So `catif` may apply only once the token is
 * known to be valid: `verifySignature` succeeded and `checkWellFormed`
 * passed with the same options, including `supportedClaims`. `verifyClaims`
 * alone doesn't check the signature, and reports `exp`, `nbf`, `iss` and
 * `aud` before claim shapes.
 *
 * - `"Malformed"`: the token or a claim is invalid, whatever the request.
 *   The issuer's error; typically answered as a bad token.
 * - `"Untrusted"`: not signed with a key and algorithm this recipient
 *   accepts (`SignatureVerification`, `InvalidAlgorithm`). May be answered
 *   as unauthorized, but logged apart from a garbled token.
 * - `"Unauthorized"`: the token excludes this request or recipient.
 *   Refuse it.
 * - `"Expired"`: `exp` is in the past. Refuse, or have the client renew.
 * - `"NotYetValid"`: `nbf` is in the future.
 * - `"Unverifiable"`: the token may be fine, but this recipient can't check
 *   or honour it, such as a claim checked without its context or a proof of
 *   possession not confirmed. Usually refused as unauthorized, but worth
 *   logging apart from a real mismatch.
 * - `"Recipient"`: the recipient's own key or configuration, or a bug. An
 *   internal error, not the client's fault; don't cache the response.
 */
export type CatErrorCategory =
  | "Malformed"
  | "Untrusted"
  | "Unauthorized"
  | "Expired"
  | "NotYetValid"
  | "Unverifiable"
  | "Recipient";

/**
 * Thrown for a token that fails to decode, sign or verify. Bad arguments
 * throw a plain `TypeError` instead.
 */
export interface CatError extends Error {
  name: "CatError";
  code: CatErrorCode;
  category: CatErrorCategory;
  /**
   * For `MalformedClaim`, the malformed claim's name, as `claimName` gives
   * it (`"catu"`, `"cath"`, `"catnip"`, `"moqt"`, `"cnf"` ...); `undefined`
   * for every other code.
   */
  claim?: string;
}
"#;

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

/// Signs a token and returns its CBOR bytes.
///
/// `key` is the raw HMAC secret (at least 32 bytes) for HS256, or a PKCS#8 DER
/// private key for ES256 and PS256 (see `pemToDer`).
#[wasm_bindgen(js_name = signToken)]
pub fn sign_token(
    #[wasm_bindgen(unchecked_param_type = "TokenSpec")] spec: JsValue,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] key: JsValue,
) -> Result<Vec<u8>> {
    let key = &byte_array(&key, "key")?;
    let spec = Fields::required(
        &spec,
        "spec",
        &[
            "alg",
            "kid",
            "unprotectedKid",
            "iss",
            "sub",
            "aud",
            "exp",
            "expiresIn",
            "nbf",
            "iat",
            "cti",
            "claims",
            "catu",
            "cath",
            "catif",
            "moqt",
            "moqtReval",
            "moqtLabels",
            "allowUnencryptedPreciseCatnip",
            "allowUnencryptedCatgeocoord",
            "allowUnencryptedPreciseGeohash",
            "catifResponse",
            "cwtTag",
        ],
    )?;

    let alg = parse_algorithm(&spec.get("alg")?, "spec.alg")?;
    let mut builder = TokenBuilder::new().algorithm(alg.algorithm());
    if let Some(kid) = spec.key_id("kid")? {
        builder = builder.protected_key_id(kid);
    }
    if let Some(kid) = spec.key_id("unprotectedKid")? {
        builder = builder.unprotected_key_id(kid);
    }

    let mut registered = RegisteredClaims::new();
    registered.iss = spec.string("iss")?;
    registered.sub = spec.string("sub")?;
    registered.nbf = spec.uint("nbf")?;
    registered.iat = spec.uint("iat")?;
    registered.cti = spec.bytes("cti")?;
    registered.exp = match (spec.uint("exp")?, spec.uint("expiresIn")?) {
        (Some(_), Some(_)) => {
            return Err(type_error("spec: set exp or expiresIn, not both"));
        }
        (exp, None) => exp,
        (None, Some(secs)) => Some(
            cat::current_timestamp()
                .checked_add(secs)
                .ok_or_else(|| type_error("spec.expiresIn: too large"))?,
        ),
    };
    registered.aud = parse_audience(&spec.get("aud")?)?;
    builder = builder.registered_claims(registered);

    let mut custom_labels = Vec::new();
    let claims = spec.get("claims")?;
    if !claims.is_undefined() {
        let CborValue::Map(entries) = cbor::from_js(&claims, "spec.claims")? else {
            return Err(type_error("spec.claims: must be a Map or a plain object"));
        };
        for (label, value) in entries {
            let registered = label.as_int().is_some_and(|l| {
                (i64::from(cwt_keys::ISS)..=i64::from(cwt_keys::CTI)).contains(&l)
            });
            if registered {
                return Err(type_error(&format!(
                    "spec.claims: label {label} is a registered claim; use the iss, sub, aud, \
                     exp, nbf, iat or cti field"
                )));
            }
            custom_labels.push((label.clone(), "claims"));
            builder = builder.custom_cbor(label, value);
        }
    }

    // Claims given by a typed field and also in claims, or under the label of
    // another typed field, are refused, naming both fields.
    let mut claim_label = |field: &'static str, label: i32| {
        // parse_labels keeps moqt and moqtReval apart, but name whichever
        // field the label came from so the message can't blame the wrong one.
        if let Some((_, source)) = custom_labels
            .iter()
            .find(|(l, _)| *l == MapKey::from(label))
        {
            return Err(type_error(&format!(
                "spec.{field}: label {label} is also set in spec.{source}"
            )));
        }
        custom_labels.push((label.into(), field));
        Ok(label)
    };

    // Each label is checked before its field is parsed, so a collision is
    // reported whatever the field holds.
    let catu = spec.get("catu")?;
    if !catu.is_undefined() {
        claim_label("catu", cat::cat_keys::CATU)?;
        builder = builder.catu(catu::parse_claim(&catu, "spec.catu")?);
    }
    let cath = spec.get("cath")?;
    if !cath.is_undefined() {
        let label = claim_label("cath", cat::cat_keys::CATH)?;
        builder = builder.custom_cbor(label, cath::parse_claim(&cath, "spec.cath")?);
    }
    let catif = spec.get("catif")?;
    if !catif.is_undefined() {
        let label = claim_label("catif", cat::cat_keys::CATIF)?;
        builder = builder.custom_cbor(label, catif::parse_claim(&catif, "spec.catif")?);
    }

    let moqt = spec.get("moqt")?;
    let moqt_reval = moqt::reval_seconds(&spec.get("moqtReval")?, "spec.moqtReval")?;
    let labels_value = spec.get("moqtLabels")?;
    if !labels_value.is_undefined() && moqt.is_undefined() && moqt_reval.is_none() {
        return Err(type_error("spec.moqtLabels: set moqt or moqtReval too"));
    }
    let labels = moqt::parse_labels(&labels_value, "spec.moqtLabels")?;
    // A moqt claim can also be given in spec.claims, under the moqt label;
    // tell validate_claims, so the MoQ rules apply to it there too.
    builder = builder
        .moqt_label(labels.moqt)
        .moqt_reval_label(labels.reval);
    if !moqt.is_undefined() {
        let claim = moqt::parse_claim(&moqt, "spec.moqt")?;
        // moqt_at, not custom_cbor, so validate_claims knows the token is for
        // MoQ whatever label the claim is under.
        builder = builder.moqt_at(claim_label("moqt", labels.moqt)?, claim);
    }
    if let Some(secs) = moqt_reval {
        builder = builder.custom_cbor(claim_label("moqtReval", labels.reval)?, secs);
    }

    // The core crate checks the HMAC key length only when verifying. Check it
    // here too, so a token can't be signed under a key verification refuses.
    if let Alg::Hs256 = alg {
        VerifyingKey::hmac_sha256(key).map_err(cat_error)?;
    }
    // Check the claims as verifiers would: unlike the Rust builder, which
    // can sign malformed claims for negative tests, signToken never does.
    if let Some(allow) = spec.boolean("allowUnencryptedPreciseCatnip")? {
        builder = builder.allow_unencrypted_precise_catnip(allow);
    }
    if let Some(allow) = spec.boolean("allowUnencryptedCatgeocoord")? {
        builder = builder.allow_unencrypted_catgeocoord(allow);
    }
    if let Some(allow) = spec.boolean("allowUnencryptedPreciseGeohash")? {
        builder = builder.allow_unencrypted_precise_geohash(allow);
    }
    if let Some(is_response) = spec.boolean("catifResponse")? {
        builder = builder.catif_response(is_response);
    }
    if let Some(include) = spec.boolean("cwtTag")? {
        builder = builder.cwt_tag(include);
    }
    builder
        .validate_claims()
        .sign(key)
        .map_err(cat_error)?
        .to_bytes()
        .map_err(cat_error)
}

/// Decodes a token without verifying it. Don't trust anything read from the
/// result until `verifySignature` and `verifyClaims` have passed, or use
/// `verifyToken`.
#[wasm_bindgen(js_name = decodeToken)]
pub fn decode_token(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] bytes: JsValue,
) -> Result<Token> {
    decode(&byte_array(&bytes, "bytes")?)
}

fn decode(bytes: &[u8]) -> Result<Token> {
    cat::Token::from_bytes(bytes)
        .map(|inner| Token { inner })
        .map_err(cat_error)
}

/// Decodes a token, verifies its signature with `key` under `alg`, and checks
/// its claims. Returns the verified token, or throws a `CatError`.
///
/// `key` is the raw HMAC secret (at least 32 bytes) for HS256, or an SPKI DER public key for ES256
/// and PS256 (see `pemToDer`). The token's own `alg` header must match `alg`.
#[wasm_bindgen(js_name = verifyToken)]
pub fn verify_token(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] bytes: JsValue,
    #[wasm_bindgen(unchecked_param_type = "Algorithm")] alg: JsValue,
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] key: JsValue,
    #[wasm_bindgen(unchecked_optional_param_type = "VerifyOptions")] options: JsValue,
) -> Result<Token> {
    // Parse the arguments first so a bad option fails before any crypto.
    let alg = parse_algorithm(&alg, "alg")?;
    let options = parse_verify_options(&options)?;
    let bytes = byte_array(&bytes, "bytes")?;
    let key = byte_array(&key, "key")?;
    let token = decode(&bytes)?;
    token
        .inner
        .verify_with_key(alg.verifying_key(&key)?)
        .map_err(cat_error)?;
    token.inner.verify_claims(&options).map_err(cat_error)?;
    Ok(token)
}

/// The current time in Unix seconds, from `Date.now()`.
#[wasm_bindgen(js_name = currentTimestamp)]
pub fn current_timestamp() -> f64 {
    cat::current_timestamp() as f64
}

/// Encodes bytes as unpadded base64url, the usual form for tokens in URLs and
/// headers.
#[wasm_bindgen(js_name = base64UrlEncode)]
pub fn base64_url_encode(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] bytes: JsValue,
) -> Result<String> {
    use ct_codecs::{Base64UrlSafeNoPadding, Encoder};
    let bytes = byte_array(&bytes, "bytes")?;
    Base64UrlSafeNoPadding::encode_to_string(bytes).map_err(|e| type_error(&e.to_string()))
}

/// Decodes unpadded base64url (padding is also accepted).
#[wasm_bindgen(js_name = base64UrlDecode)]
pub fn base64_url_decode(text: &str) -> Result<Vec<u8>> {
    use ct_codecs::{Base64UrlSafeNoPadding, Decoder};
    Base64UrlSafeNoPadding::decode_to_vec(text.trim_end_matches('='), None)
        .map_err(|_| type_error("base64UrlDecode: not valid base64url"))
}

/// Extracts the DER bytes from a PEM `PRIVATE KEY` (PKCS#8) or `PUBLIC KEY`
/// (SPKI) block, the formats ES256 and PS256 keys use here.
#[wasm_bindgen(js_name = pemToDer)]
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use ct_codecs::{Base64, Decoder};
    let begin = pem
        .find("-----BEGIN ")
        .ok_or_else(|| type_error("pemToDer: no PEM BEGIN line"))?;
    let rest = &pem[begin + "-----BEGIN ".len()..];
    let (label, rest) = rest
        .split_once("-----")
        .ok_or_else(|| type_error("pemToDer: malformed BEGIN line"))?;
    match label {
        "PRIVATE KEY" | "PUBLIC KEY" => {}
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "RSA PUBLIC KEY" => {
            return Err(type_error(&format!(
                "pemToDer: {label} is PKCS#1/SEC1; convert it to PKCS#8 (private) or SPKI \
                 (public), e.g. `openssl pkcs8 -topk8 -nocrypt` or `openssl pkey -pubout`"
            )));
        }
        other => {
            return Err(type_error(&format!(
                "pemToDer: unsupported PEM type {other:?}; expected PRIVATE KEY or PUBLIC KEY"
            )));
        }
    }
    let end_line = format!("-----END {label}-----");
    let body = rest
        .split_once(&end_line)
        .map(|(body, _)| body)
        .ok_or_else(|| type_error(&format!("pemToDer: missing {end_line}")))?;
    Base64::decode_to_vec(body, Some(b" \t\r\n"))
        .map_err(|_| type_error("pemToDer: the PEM body isn't valid base64"))
}

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

/// A decoded token. Values read from it are untrusted until it's verified.
#[wasm_bindgen]
pub struct Token {
    inner: cat::Token,
}

#[wasm_bindgen]
impl Token {
    /// The `alg` from the protected header, if it's one this library knows.
    #[wasm_bindgen(getter, unchecked_return_type = "Algorithm | undefined")]
    pub fn algorithm(&self) -> JsValue {
        match self.inner.header.algorithm() {
            Some(alg) => algorithm_name(alg).map_or(JsValue::UNDEFINED, JsValue::from_str),
            None => JsValue::UNDEFINED,
        }
    }

    /// The key ID, from the protected header or else the unprotected one, as
    /// encoded: a `Uint8Array` for a byte string (what COSE specifies, and
    /// what `signToken` writes) or a `string` for a text string. See
    /// `keyIdText` to read it as text either way.
    #[wasm_bindgen(getter, js_name = keyId, unchecked_return_type = "string | Uint8Array | undefined")]
    pub fn key_id(&self) -> JsValue {
        match self.inner.header.key_id() {
            Some(KeyId::String(s)) => JsValue::from_str(&s),
            Some(KeyId::Binary(b)) => Uint8Array::from(b.as_slice()).into(),
            None => JsValue::UNDEFINED,
        }
    }

    /// The key ID as text: a text-string `kid` as is, or a byte-string one
    /// decoded as UTF-8. `undefined` if there's no `kid` or its bytes aren't
    /// valid UTF-8.
    #[wasm_bindgen(getter, js_name = keyIdText)]
    pub fn key_id_text(&self) -> Option<String> {
        match self.inner.header.key_id()? {
            KeyId::String(s) => Some(s),
            KeyId::Binary(b) => String::from_utf8(b).ok(),
        }
    }

    /// The token's DPoP settings (`catdpop`), checked, or `undefined` without
    /// the claim. Apply them when verifying the DPoP proof: use `window` (in
    /// seconds) when present, and treat the proof's `jti` as `jti` says. A
    /// malformed claim, or a critical setting this library doesn't
    /// understand, throws a `CatError`.
    #[wasm_bindgen(
        js_name = dpopSettings,
        unchecked_return_type = "{ window?: number; jti: \"ignore\" | \"mayDetectReplay\" } | undefined"
    )]
    pub fn dpop_settings(&self) -> Result<JsValue> {
        use cat::cat_claims::catdpop::JtiMode;
        let Some(settings) = self.inner.dpop_settings().map_err(cat_error)? else {
            return Ok(JsValue::UNDEFINED);
        };
        let object = js_sys::Object::new();
        let set = |key: &str, value: JsValue| {
            // Setting a property on a fresh object can't fail.
            let _ = js_sys::Reflect::set(&object, &key.into(), &value);
        };
        if let Some(window) = settings.window {
            set("window", JsValue::from_f64(window as f64));
        }
        let jti = match settings.jti {
            JtiMode::MayDetectReplay => "mayDetectReplay",
            _ => "ignore",
        };
        set("jti", JsValue::from_str(jti));
        Ok(object.into())
    }

    /// Every claim exactly as encoded, by label, registered claims included:
    /// an array `aud` stays an array and a float `exp` stays a float. For a
    /// decoded token, this is the claims map that was signed.
    #[wasm_bindgen(unchecked_return_type = "Map<MapKey, CborValue>")]
    pub fn payload(&self) -> Result<Map> {
        cbor::map_to_js(&self.inner.claims_map().map_err(cat_error)?)
    }

    #[wasm_bindgen(getter)]
    pub fn issuer(&self) -> Option<String> {
        self.inner.issuer().map(str::to_owned)
    }

    #[wasm_bindgen(getter)]
    pub fn subject(&self) -> Option<String> {
        self.inner.subject().map(str::to_owned)
    }

    /// The `aud` claim in the form it's encoded: a string, or an array of
    /// strings. To match audiences, use `audiences` (or the `audience` verify
    /// option), which treats both forms alike.
    #[wasm_bindgen(getter, unchecked_return_type = "string | string[] | undefined")]
    pub fn audience(&self) -> JsValue {
        match self.inner.audience() {
            Some(Audience::One(aud)) => JsValue::from_str(aud),
            Some(Audience::Many(auds)) => auds
                .iter()
                .map(|aud| JsValue::from_str(aud))
                .collect::<Array>()
                .into(),
            None => JsValue::UNDEFINED,
        }
    }

    /// Every audience, whether `aud` is a string or an array.
    #[wasm_bindgen(getter)]
    pub fn audiences(&self) -> Vec<String> {
        self.inner
            .audiences()
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    /// `exp`, in Unix seconds.
    #[wasm_bindgen(getter)]
    pub fn expiration(&self) -> Option<f64> {
        self.inner.expiration().map(|t| t as f64)
    }

    /// `nbf`, in Unix seconds.
    #[wasm_bindgen(getter, js_name = notBefore)]
    pub fn not_before(&self) -> Option<f64> {
        self.inner.not_before().map(|t| t as f64)
    }

    /// `iat`, in Unix seconds.
    #[wasm_bindgen(getter, js_name = issuedAt)]
    pub fn issued_at(&self) -> Option<f64> {
        self.inner.issued_at().map(|t| t as f64)
    }

    #[wasm_bindgen(getter)]
    pub fn cti(&self) -> Option<Vec<u8>> {
        self.inner.claims.registered.cti.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn signature(&self) -> Vec<u8> {
        self.inner.signature.clone()
    }

    /// The claim with this label, other than registered claims 1-7 (read those
    /// through their own getters). The label is an integer, a text label, or
    /// an array of those.
    #[wasm_bindgen(unchecked_return_type = "CborValue | undefined")]
    pub fn claim(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MapKey")] label: JsValue,
    ) -> Result<JsValue> {
        let label = cbor::key_from_js(&label, "label")?;
        match self.inner.get_custom_claim(label) {
            Some(value) => cbor::to_js(value),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// All claims other than registered claims 1-7, by label. See `payload`
    /// for every claim, as encoded.
    #[wasm_bindgen(unchecked_return_type = "Map<MapKey, CborValue>")]
    pub fn claims(&self) -> Result<Map> {
        cbor::map_to_js(&self.inner.claims.custom)
    }

    /// The protected header parameters, by label.
    #[wasm_bindgen(js_name = protectedHeader, unchecked_return_type = "Map<MapKey, CborValue>")]
    pub fn protected_header(&self) -> Result<Map> {
        cbor::map_to_js(&self.inner.header.protected)
    }

    /// The unprotected header parameters, by label. They aren't signed.
    #[wasm_bindgen(js_name = unprotectedHeader, unchecked_return_type = "Map<MapKey, CborValue>")]
    pub fn unprotected_header(&self) -> Result<Map> {
        cbor::map_to_js(&self.inner.header.unprotected)
    }

    /// Verifies the signature or MAC. Throws a `CatError` if it doesn't match,
    /// or if the token's `alg` isn't `alg`.
    #[wasm_bindgen(js_name = verifySignature)]
    pub fn verify_signature(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Algorithm")] alg: JsValue,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array")] key: JsValue,
    ) -> Result<()> {
        let alg = parse_algorithm(&alg, "alg")?;
        let key = byte_array(&key, "key")?;
        self.inner
            .verify_with_key(alg.verifying_key(&key)?)
            .map_err(cat_error)
    }

    /// Checks the claims. Throws a `CatError` for the first that fails.
    #[wasm_bindgen(js_name = verifyClaims)]
    pub fn verify_claims(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "VerifyOptions")] options: JsValue,
    ) -> Result<()> {
        let options = parse_verify_options(&options)?;
        self.inner.verify_claims(&options).map_err(cat_error)
    }

    /// Checks that the claims `verifyClaims` reads with these options are
    /// well-formed, without comparing them with the request. `verifyClaims`
    /// already reports a malformed claim as `MalformedClaim`; this checks
    /// without a request. A `CatError` here (`MalformedClaim`, or
    /// `UnsupportedVersion`) means the token itself is malformed, whatever
    /// the request; once this passes, a `verifyClaims` error with the same
    /// options means the request (or the time, or the audience) doesn't fit
    /// the token.
    #[wasm_bindgen(js_name = checkWellFormed)]
    pub fn check_well_formed(
        &self,
        #[wasm_bindgen(unchecked_optional_param_type = "VerifyOptions")] options: JsValue,
    ) -> Result<()> {
        let options = parse_verify_options(&options)?;
        self.inner.check_well_formed(&options).map_err(cat_error)
    }

    /// The `catu` (URI) claim, keyed by component name, or `undefined`
    /// without one. Throws a `CatError` (`MalformedClaim`) if it's malformed.
    #[wasm_bindgen(js_name = catuClaim, unchecked_return_type = "CatuClaim | undefined")]
    pub fn catu_claim(&self) -> Result<JsValue> {
        match self.inner.catu_claim().map_err(cat_error)? {
            Some(claim) => catu::claim_to_js(&claim),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// The `cath` (request header) claim, keyed by header name, or
    /// `undefined` without one. Throws a `CatError` (`MalformedClaim`) if
    /// it's malformed, as `checkWellFormed` would.
    #[wasm_bindgen(js_name = cathClaim, unchecked_return_type = "CathClaim | undefined")]
    pub fn cath_claim(&self) -> Result<JsValue> {
        match self.inner.cath_claim().map_err(cat_error)? {
            Some(claim) => cath::claim_to_js(&claim),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// The `catif` claim's actions, or `undefined` without one. Throws a
    /// `CatError` (`MalformedClaim`) for a claim `signToken` would refuse.
    #[wasm_bindgen(js_name = catifClaim, unchecked_return_type = "CatifClaim | undefined")]
    pub fn catif_claim(&self) -> Result<JsValue> {
        match self.inner.get_custom_claim(cat::cat_keys::CATIF) {
            Some(claim) => {
                cat::catif::validate(claim).map_err(cat_error)?;
                catif::claim_to_js(claim)
            }
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// The `moqt` claim's scopes, read from `label` (default `ClaimKey.Moqt`).
    /// Throws a `CatError` if the claim is malformed.
    #[wasm_bindgen(js_name = moqtClaim, unchecked_return_type = "MoqtScope[] | undefined")]
    pub fn moqt_claim(&self, label: Option<i32>) -> Result<JsValue> {
        let label = label.unwrap_or(cat::moqt_keys::MOQT);
        match self.inner.moqt_claim_at(label).map_err(cat_error)? {
            Some(claim) => moqt::claim_to_js(&claim),
            None => Ok(JsValue::UNDEFINED),
        }
    }

    /// The `moqt-reval` interval in seconds, read from `label` (default
    /// `ClaimKey.MoqtReval`); `undefined` when absent or 0. When set, re-run
    /// `verifyClaims` at least this often for ongoing actions.
    #[wasm_bindgen(js_name = moqtReval)]
    pub fn moqt_reval(&self, label: Option<i32>) -> Result<Option<f64>> {
        let label = label.unwrap_or(cat::moqt_keys::MOQT_REVAL);
        self.inner.moqt_reval_at(label).map_err(cat_error)
    }

    /// Whether a scope that lists `action` matches this namespace (and track).
    ///
    /// Use it to filter what an approved namespace action delivers:
    /// `verifyClaims` only checks the request's own namespace, so a permitted
    /// SUBSCRIBE_NAMESPACE or SUBSCRIBE_TRACKS can cover names the scope
    /// doesn't match. Check each namespace or track before delivering it.
    /// Returns false when the token has no `moqt` claim.
    #[wasm_bindgen(js_name = moqtMatchesName)]
    pub fn moqt_matches_name(
        &self,
        #[wasm_bindgen(unchecked_param_type = "MoqtAction")] action: f64,
        #[wasm_bindgen(unchecked_param_type = "MoqtName[]")] namespace: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "MoqtName")] track: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "number")] label: JsValue,
    ) -> Result<bool> {
        // Unknown action codes never match, as in verification: a scope can
        // list one, but no request for it is ever permitted.
        if action.fract() != 0.0 || cat::MoqtAction::from_code(action as i64).is_none() {
            return Err(type_error(&format!("action: unknown MoQ action {action}")));
        }
        let namespace = moqt::names(&namespace, "namespace")?;
        let track = moqt::name_opt(&track, "track")?;
        let label = match label.as_f64() {
            None if label.is_undefined() => cat::moqt_keys::MOQT,
            Some(n) if n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX) => {
                n as i32
            }
            _ => return Err(type_error("label: must be an integer claim label")),
        };
        Ok(match self.inner.moqt_claim_at(label).map_err(cat_error)? {
            Some(claim) => moqt::matches_name(&claim, action as i64, &namespace, track.as_deref()),
            None => false,
        })
    }

    /// Whether `exp` has passed, by `Date.now()`.
    #[wasm_bindgen(js_name = isExpired)]
    pub fn is_expired(&self) -> bool {
        self.inner.is_expired()
    }

    /// The token's CBOR bytes.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.inner.to_bytes().map_err(cat_error)
    }
}

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

fn parse_audience(value: &JsValue) -> Result<Option<Audience>> {
    if value.is_undefined() {
        return Ok(None);
    }
    if let Some(s) = cbor::js_string(value, "spec.aud")? {
        return Ok(Some(Audience::One(s)));
    }
    if Array::is_array(value) {
        let list = Array::from(value)
            .iter()
            .enumerate()
            .map(|(i, item)| {
                cbor::js_string(&item, &format!("spec.aud[{i}]"))?
                    .ok_or_else(|| type_error("spec.aud: every audience must be a string"))
            })
            .collect::<Result<Vec<_>>>()?;
        return Ok(Some(Audience::Many(list)));
    }
    Err(type_error(
        "spec.aud: must be a string or an array of strings",
    ))
}

/// Reads the `audience` verify option: a string or an array of strings.
fn parse_expected_audiences(value: &JsValue) -> Result<Vec<String>> {
    if value.is_undefined() {
        return Ok(Vec::new());
    }
    match parse_audience(value) {
        Ok(Some(Audience::One(aud))) => Ok(vec![aud]),
        // An empty list would be the same as no audience, silently turning
        // off the check the caller asked for.
        Ok(Some(Audience::Many(auds))) if auds.is_empty() => Err(type_error(
            "options.audience: an empty array names no audience; pass at least one",
        )),
        Ok(Some(Audience::Many(auds))) => Ok(auds),
        _ => Err(type_error(
            "options.audience: must be a string or an array of strings",
        )),
    }
}

/// An array of `ClaimKey` values (integer claim labels)
fn claim_keys(value: &JsValue, what: &str) -> Result<Vec<i32>> {
    let invalid = || type_error(&format!("{what}: must be an array of ClaimKey values"));
    value
        .dyn_ref::<Array>()
        .ok_or_else(invalid)?
        .iter()
        .map(|k| {
            k.as_f64()
                .filter(|n| {
                    n.fract() == 0.0 && *n >= f64::from(i32::MIN) && *n <= f64::from(i32::MAX)
                })
                .map(|n| n as i32)
                .ok_or_else(invalid)
        })
        .collect()
}

fn parse_verify_options(value: &JsValue) -> Result<VerificationOptions> {
    let mut options = VerificationOptions::new();
    let Some(fields) = Fields::optional(
        value,
        "options",
        &[
            "now",
            "verifyExp",
            "requireExp",
            "verifyNbf",
            "issuer",
            "requireIss",
            "audience",
            "requireAud",
            "allowMissingAud",
            "skipAudienceCheck",
            "skipCatvCheck",
            "uri",
            "method",
            "headers",
            "tokenSeenBefore",
            "fingerprint",
            "clientFingerprints",
            "catnetprintLabel",
            "clientIp",
            "clientAsn",
            "allowUnencryptedPreciseCatnip",
            "alpn",
            "clientCertificateKeys",
            "clientCountry",
            "clientRegion",
            "clientGeohash",
            "clientLocation",
            "clientAltitude",
            "allowUnencryptedPreciseGeohash",
            "allowUnencryptedCatgeocoord",
            "notRelevant",
            "supportedClaims",
            "refuseUncheckedClaims",
            "dpopVerified",
            "moqt",
            "moqtRevalidation",
            "moqtLabels",
            "maxRegexes",
        ],
    )?
    else {
        return Ok(options);
    };

    options.now = fields.uint("now")?;
    if let Some(v) = fields.boolean("verifyExp")? {
        options.verify_exp = v;
    }
    if let Some(v) = fields.boolean("requireExp")? {
        options.require_exp = v;
    }
    // The core checks requireExp only while checking exp, so this pair would
    // silently ignore the requirement.
    if options.require_exp && !options.verify_exp {
        return Err(type_error(
            "options: requireExp needs verifyExp, which checks exp",
        ));
    }
    if let Some(v) = fields.boolean("verifyNbf")? {
        options.verify_nbf = v;
    }
    options.expected_issuer = fields.string("issuer")?;
    if let Some(v) = fields.boolean("requireIss")? {
        options.require_iss = v;
    }
    options = options.expected_audiences(parse_expected_audiences(&fields.get("audience")?)?);
    if let Some(v) = fields.boolean("requireAud")? {
        options.require_aud = v;
    }
    if let Some(v) = fields.boolean("allowMissingAud")? {
        options.allow_missing_aud = v;
    }
    if let Some(v) = fields.boolean("skipAudienceCheck")? {
        options.skip_audience_check = v;
    }
    // A misconfiguration, not a token problem: report it as a bad argument
    // whatever the token holds.
    if options.skip_audience_check && !options.expected_audiences.is_empty() {
        return Err(type_error(
            "options: skipAudienceCheck and audience can't both be set",
        ));
    }
    if options.allow_missing_aud && options.require_aud {
        return Err(type_error(
            "options: allowMissingAud and requireAud can't both be set",
        ));
    }
    if let Some(v) = fields.boolean("skipCatvCheck")? {
        options.skip_catv_check = v;
    }
    if let Some(uri) = fields.string("uri")? {
        options = options.verify_catu(true).uri(uri);
    }
    if let Some(method) = fields.string("method")? {
        options = options.verify_catm(true).http_method(method);
    }
    let headers = fields.get("headers")?;
    if !headers.is_undefined() {
        options = options.request_headers(parse_request_headers(&headers, "options.headers")?);
    }
    if let Some(seen) = fields.boolean("tokenSeenBefore")? {
        options = options.verify_catreplay(true).token_seen_before(seen);
    }
    let catnetprint_label = fields.label("catnetprintLabel")?;
    if let Some(label) = catnetprint_label {
        // The core reads labels 1-7 as registered claims, so the claim would
        // never be found there and the check would pass vacuously.
        if (cat::cwt_keys::ISS..=cat::cwt_keys::CTI).contains(&label) {
            return Err(type_error(&format!(
                "options.catnetprintLabel: label {label} is a registered claim"
            )));
        }
    }
    let fingerprint = Fields::optional(
        &fields.get("fingerprint")?,
        "options.fingerprint",
        &["type", "value"],
    )?;
    let client_fingerprints = parse_client_fingerprints(
        &fields.get("clientFingerprints")?,
        "options.clientFingerprints",
    )?;
    if fingerprint.is_some() && !client_fingerprints.is_empty() {
        return Err(type_error(
            "options: fingerprint and clientFingerprints can't both be set",
        ));
    }
    if fingerprint.is_none() && client_fingerprints.is_empty() && catnetprint_label.is_some() {
        // It only applies to the fingerprint check, so it'd be silently ignored.
        return Err(type_error(
            "options: catnetprintLabel needs options.fingerprint or options.clientFingerprints",
        ));
    }
    if !client_fingerprints.is_empty() {
        options = options.client_fingerprints(client_fingerprints);
        if let Some(label) = catnetprint_label {
            options = options.catnetprint_label(label);
        }
    }
    if let Some(fp) = fingerprint {
        let kind = fp
            .uint("type")?
            .and_then(|t| i64::try_from(t).ok())
            .and_then(cat::FingerprintType::from_i64)
            .ok_or_else(|| {
                type_error("options.fingerprint.type: must be a FingerprintType value")
            })?;
        let value = fp
            .string("value")?
            .ok_or_else(|| type_error("options.fingerprint.value: must be a string"))?;
        options = options
            .verify_catnetprint(true)
            .fingerprint_type(kind)
            .fingerprint_value(value);
        if let Some(label) = catnetprint_label {
            options = options.catnetprint_label(label);
        }
    }

    if let Some(ip) = fields.string("clientIp")? {
        let ip = ip
            .parse()
            .map_err(|_| type_error("options.clientIp: must be an IPv4 or IPv6 address"))?;
        options = options.client_ip(ip);
    }
    if let Some(asn) = fields.uint("clientAsn")? {
        let asn = u32::try_from(asn)
            .map_err(|_| type_error("options.clientAsn: must be a 32-bit ASN"))?;
        options = options.client_asn(asn);
    }
    if let Some(v) = fields.boolean("allowUnencryptedPreciseCatnip")? {
        options = options.allow_unencrypted_precise_catnip(v);
    }
    let alpn = fields.get("alpn")?;
    if alpn.is_null() {
        options = options.tls_alpn_unknown();
    } else if alpn.as_bool() == Some(false) {
        options = options.not_over_tls();
    } else if let Some(bytes) = alpn.dyn_ref::<Uint8Array>() {
        options = options.tls_alpn(bytes.to_vec());
    } else if let Some(id) = cbor::js_string(&alpn, "options.alpn")? {
        options = options.tls_alpn(id.into_bytes());
    } else if !alpn.is_undefined() {
        return Err(type_error(
            "options.alpn: must be a string, a Uint8Array, null (ALPN unknown) or false (not \
             over TLS)",
        ));
    }
    let keys = fields.get("clientCertificateKeys")?;
    if !keys.is_undefined() {
        let keys = keys.dyn_ref::<js_sys::Array>().ok_or_else(|| {
            type_error("options.clientCertificateKeys: must be an array of Uint8Arrays")
        })?;
        let keys = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                key.dyn_ref::<Uint8Array>()
                    .map(Uint8Array::to_vec)
                    .ok_or_else(|| {
                        type_error(&format!(
                            "options.clientCertificateKeys[{i}]: must be a Uint8Array"
                        ))
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        options = options.client_certificate_keys(keys);
    }
    if let Some(country) = fields.string("clientCountry")? {
        options = options.client_country(country);
    }
    if let Some(region) = fields.string("clientRegion")? {
        options = options.client_region(region);
    }
    if let Some(geohash) = fields.string("clientGeohash")? {
        options = options.client_geohash(geohash);
    }
    if let Some(location) = Fields::optional(
        &fields.get("clientLocation")?,
        "options.clientLocation",
        &["latitude", "longitude"],
    )? {
        let coordinate = |key: &str| {
            location.number(key)?.ok_or_else(|| {
                type_error(&format!(
                    "options.clientLocation.{key}: a number is required"
                ))
            })
        };
        options = options.client_location(coordinate("latitude")?, coordinate("longitude")?);
    }
    if let Some(altitude) = fields.number("clientAltitude")? {
        options = options.client_altitude(altitude);
    }
    if let Some(v) = fields.boolean("allowUnencryptedPreciseGeohash")? {
        options = options.allow_unencrypted_precise_geohash(v);
    }
    if let Some(v) = fields.boolean("allowUnencryptedCatgeocoord")? {
        options = options.allow_unencrypted_catgeocoord(v);
    }
    let not_relevant = fields.get("notRelevant")?;
    if !not_relevant.is_undefined() {
        options = options.not_relevant(claim_keys(&not_relevant, "options.notRelevant")?);
    }
    let supported = fields.get("supportedClaims")?;
    if !supported.is_undefined() {
        options = options.supported_claims(claim_keys(&supported, "options.supportedClaims")?);
    }
    if let Some(v) = fields.boolean("refuseUncheckedClaims")? {
        options = options.refuse_unchecked_claims(v);
    }
    if let Some(v) = fields.boolean("dpopVerified")? {
        options = options.dpop_verified(v);
    }
    if let Some(max) = fields.uint("maxRegexes")? {
        let max = usize::try_from(max).map_err(|_| type_error("options.maxRegexes: too large"))?;
        options = options.max_regexes(max);
    }

    let request = fields.get("moqt")?;
    let revalidation = fields.uint("moqtRevalidation")?;
    let labels = fields.get("moqtLabels")?;
    if request.is_undefined() {
        // These only apply to the moqt check, so without a request they'd be
        // silently ignored. The labels also say where refuseUncheckedClaims
        // looks for the claims it refuses.
        if revalidation.is_some() {
            return Err(type_error("options: moqtRevalidation needs options.moqt"));
        }
        if !labels.is_undefined() {
            if !options.refuse_unchecked_claims {
                return Err(type_error(
                    "options: moqtLabels needs options.moqt or refuseUncheckedClaims",
                ));
            }
            options = options.moqt_claim_labels(moqt::parse_labels(&labels, "options.moqtLabels")?);
        }
    } else {
        options = options
            .verify_moqt(true)
            .moqt_request(moqt::parse_request(&request, "options.moqt")?)
            .moqt_revalidation(moqt::revalidation(revalidation))
            .moqt_claim_labels(moqt::parse_labels(&labels, "options.moqtLabels")?);
    }
    Ok(options)
}

/// Reads request headers: any iterable of `[name, value]` pairs (a fetch
/// `Headers` object, a `Map`, an array), each pair one field line, or else
/// an object from names to a string or an array of strings.
///
/// A fetch `Headers` object holds byte strings, one character per byte, so
/// its values are decoded as UTF-8. A header with a value that isn't valid
/// UTF-8 is left out entirely, so a cath member for it fails closed rather
/// than matching altered text.
/// `clientFingerprints`: a plain object from `FingerprintType` values to the
/// client's fingerprint of that type. `undefined` gives none.
fn parse_client_fingerprints(
    value: &JsValue,
    path: &str,
) -> Result<Vec<(cat::FingerprintType, String)>> {
    if value.is_undefined() {
        return Ok(Vec::new());
    }
    // Only plain objects: a Map's entries aren't in its keys, so they'd be
    // silently ignored.
    if !cbor::is_plain_object(value) {
        return Err(type_error(&format!(
            "{path}: must be a plain object from FingerprintType values to strings"
        )));
    }
    let object: &js_sys::Object = value.unchecked_ref();
    let mut fingerprints = Vec::new();
    for key in js_sys::Object::keys(object).iter() {
        let name = key.as_string().unwrap_or_default();
        // Keys are strings: "2" for FingerprintType.JA4. Only the canonical
        // spelling, so "02" or "JA4" isn't read as a type.
        let kind = name
            .parse::<i64>()
            .ok()
            .filter(|n| n.to_string() == name)
            .and_then(cat::FingerprintType::from_i64)
            .ok_or_else(|| {
                type_error(&format!(
                    "{path}: key {name:?} isn't a FingerprintType value"
                ))
            })?;
        let at = format!("{path}[{name}]");
        let fingerprint = cbor::js_string(&js_sys::Reflect::get(object, &key)?, &at)?
            .ok_or_else(|| type_error(&format!("{at}: must be a string")))?;
        fingerprints.push((kind, fingerprint));
    }
    Ok(fingerprints)
}

fn parse_request_headers(value: &JsValue, path: &str) -> Result<Vec<(String, String)>> {
    let expected = || {
        type_error(&format!(
            "{path}: must be a Headers object, an iterable of [name, value] pairs, \
             or an object of header names to strings"
        ))
    };
    let string = |v: &JsValue, at: &str| {
        cbor::js_string(v, at)?.ok_or_else(|| type_error(&format!("{at}: must be a string")))
    };
    // try_iter reads Symbol.iterator, which throws on a primitive, and a
    // string, though iterable, isn't a list of field lines.
    if !value.is_object() {
        return Err(expected());
    }
    let mut lines = Vec::new();
    // An iterable first, even a plain object with Symbol.iterator, whose
    // pairs aren't in its keys.
    if let Some(iter) = js_sys::try_iter(value)? {
        let fetch = is_fetch_headers(value);
        let mut undecodable: Vec<String> = Vec::new();
        for (i, pair) in iter.enumerate() {
            let pair = pair?;
            let at = format!("{path}[{i}]");
            let pair = pair
                .dyn_ref::<Array>()
                .filter(|p| p.length() == 2)
                .ok_or_else(|| type_error(&format!("{at}: must be a [name, value] pair")))?;
            let name = string(&pair.get(0), &format!("{at}[0]"))?;
            let value = string(&pair.get(1), &format!("{at}[1]"))?;
            if fetch {
                match byte_string_to_utf8(&value) {
                    Some(value) => lines.push((name, value)),
                    None => undecodable.push(name),
                }
            } else {
                lines.push((name, value));
            }
        }
        lines.retain(|(name, _)| !undecodable.iter().any(|u| u.eq_ignore_ascii_case(name)));
        return Ok(lines);
    }
    if !cbor::is_plain_object(value) {
        return Err(expected());
    }
    let object: &js_sys::Object = value.unchecked_ref();
    for key in js_sys::Object::keys(object).iter() {
        let name = string(&key, &format!("{path} key"))?;
        let at = format!("{path}[{name:?}]");
        let entry = js_sys::Reflect::get(object, &key)?;
        if Array::is_array(&entry) {
            for (i, v) in Array::from(&entry).iter().enumerate() {
                lines.push((name.clone(), string(&v, &format!("{at}[{i}]"))?));
            }
        } else {
            lines.push((name, string(&entry, &at)?));
        }
    }
    Ok(lines)
}

/// Whether `value` is a fetch `Headers` object, if the platform has them
fn is_fetch_headers(value: &JsValue) -> bool {
    let Ok(ctor) = js_sys::Reflect::get(&js_sys::global(), &"Headers".into()) else {
        return false;
    };
    if !ctor.is_function() {
        return false;
    }
    let Ok(prototype) = js_sys::Reflect::get(&ctor, &"prototype".into()) else {
        return false;
    };
    let mut current = value.clone();
    loop {
        let parent: JsValue = js_sys::Object::get_prototype_of(&current).into();
        if parent.is_null() || parent.is_undefined() {
            return false;
        }
        if js_sys::Object::is(&parent, &prototype) {
            return true;
        }
        current = parent;
    }
}

/// A fetch byte string (one character per byte) decoded as UTF-8, or `None`
/// if it isn't a byte string or the bytes aren't UTF-8
fn byte_string_to_utf8(s: &str) -> Option<String> {
    let bytes = s
        .chars()
        .map(|c| u8::try_from(u32::from(c)).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

/// Reads a byte argument, which must be a `Uint8Array` (a Node.js `Buffer`
/// is one). wasm-bindgen's own slice conversion copies any array-like value,
/// so a string would silently become zero bytes: for a key, an all-zero HMAC
/// secret that anyone could MAC with.
fn byte_array(value: &JsValue, name: &str) -> Result<Vec<u8>> {
    value
        .dyn_ref::<Uint8Array>()
        .map(Uint8Array::to_vec)
        .ok_or_else(|| type_error(&format!("{name}: must be a Uint8Array")))
}

/// The algorithms a caller can name. Parsing into this, rather than straight
/// into `Algorithm` (which is #[non_exhaustive]), keeps each name tied to its
/// key type with no catch-all arm.
#[derive(Clone, Copy)]
enum Alg {
    Hs256,
    Es256,
    Ps256,
}

impl Alg {
    fn algorithm(self) -> Algorithm {
        match self {
            Alg::Hs256 => Algorithm::HmacSha256,
            Alg::Es256 => Algorithm::Es256,
            Alg::Ps256 => Algorithm::Ps256,
        }
    }

    /// The key, checked: an HMAC secret of at least 32 bytes (RFC 7518 §3.2),
    /// or a well-formed SPKI public key.
    fn verifying_key(self, key: &[u8]) -> Result<VerifyingKey<'_>> {
        match self {
            Alg::Hs256 => VerifyingKey::hmac_sha256(key),
            Alg::Es256 => VerifyingKey::es256_spki(key),
            Alg::Ps256 => VerifyingKey::ps256_spki(key),
        }
        .map_err(cat_error)
    }
}

fn parse_algorithm(value: &JsValue, path: &str) -> Result<Alg> {
    match value.as_string().as_deref() {
        Some("HS256") => Ok(Alg::Hs256),
        Some("ES256") => Ok(Alg::Es256),
        Some("PS256") => Ok(Alg::Ps256),
        _ => Err(type_error(&format!(
            "{path}: must be \"HS256\", \"ES256\" or \"PS256\""
        ))),
    }
}

fn algorithm_name(alg: Algorithm) -> Option<&'static str> {
    match alg {
        Algorithm::HmacSha256 => Some("HS256"),
        Algorithm::Es256 => Some("ES256"),
        Algorithm::Ps256 => Some("PS256"),
        // `Algorithm` is #[non_exhaustive]; unknown ones read as undefined.
        _ => None,
    }
}
