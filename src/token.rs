//! Token implementation for Common Access Token

use crate::claims::{Claims, ClaimsMap, RegisteredClaims};
use crate::constants::netprint_params;
use crate::error::Error;
use crate::header::{
    labels, Algorithm, AlgorithmClass, CborValue, Header, HeaderMap, KeyId, MapKey, VerifyingKey,
};
use crate::utils::{
    compute_es256, compute_hmac_sha256, compute_ps256, current_timestamp, verify_es256,
    verify_hmac_sha256, verify_ps256,
};
use crate::FingerprintType;
use minicbor::{Decoder, Encoder};

use crate::catu_claim::{CatuClaim, UriComponent, UriMatch};
use crate::moqt::{parse_moqt_reval, MoqtClaim, MoqtClaimLabels, MoqtRequest, MoqtRevalidation};

/// Common Access Token structure
#[derive(Debug, Clone)]
pub struct Token {
    /// Token header
    pub header: Header,
    /// Token claims
    pub claims: Claims,
    /// Token signature
    pub signature: Vec<u8>,
    /// Original payload bytes (for verification): as decoded by `from_bytes`,
    /// or as signed by `TokenBuilder::sign`
    original_payload_bytes: Option<Vec<u8>>,
    /// Original protected header bytes (for verification)
    ///
    /// COSE signs/MACs the exact encoded `protected` bstr, not a re-encoding of
    /// the decoded header map. Preserving the original bytes from `from_bytes`
    /// lets verification reproduce the signed input even when the producer's
    /// CBOR encoding (map ordering, integer width, etc.) differs from ours.
    original_protected_bytes: Option<Vec<u8>>,
    /// Baseline claims projection captured at decode (or sign) time (for
    /// mutation detection)
    ///
    /// This is `Claims::try_from_map(decoded).to_map()` — the round-tripped
    /// projection of the payload as it was when decoded. We reuse the producer's
    /// exact `original_payload_bytes` only when the *current* claims project to
    /// this same baseline; a difference means the public `claims` field was
    /// mutated after decoding. Comparing projection-to-projection (rather than
    /// the current projection to the full original map) makes the check robust
    /// to claims the `Claims` struct cannot represent losslessly (e.g. a
    /// floating-point `exp`, held as whole seconds): both sides drop the same
    /// information, so an unmutated token still matches and keeps its
    /// byte-faithful signed bytes.
    baseline_payload_projection: Option<ClaimsMap>,
    /// Whether `to_bytes` writes the CWT tag (61) before the COSE structure
    /// tag. See [`Token::with_cwt_tag`].
    cwt_tag: bool,
}

impl Token {
    /// Create a new token with the given header, claims, and signature
    pub fn new(header: Header, claims: Claims, signature: Vec<u8>) -> Self {
        Self {
            header,
            claims,
            signature,
            original_payload_bytes: None,
            original_protected_bytes: None,
            baseline_payload_projection: None,
            cwt_tag: true,
        }
    }

    /// Whether [`Token::to_bytes`] writes the CWT tag (61), which it does
    /// unless [`TokenBuilder::cwt_tag`] or [`Token::with_cwt_tag`] turned it
    /// off
    ///
    /// A decoded token reports `true` whether or not its encoding had the tag.
    pub fn cwt_tag(&self) -> bool {
        self.cwt_tag
    }

    /// Set whether [`Token::to_bytes`] writes the CWT tag (61) before the
    /// COSE_Mac0 (17) or COSE_Sign1 (18) tag
    ///
    /// The tag is optional (RFC 8392 §6) and isn't covered by the signature or
    /// MAC, so this works on a decoded token too: the token stays verifiable
    /// either way. For tokens signed by [`TokenBuilder`], prefer
    /// [`TokenBuilder::cwt_tag`].
    ///
    /// ```
    /// use common_access_token::{Algorithm, RegisteredClaims, Token, TokenBuilder};
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_issuer("issuer"))
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    /// assert_eq!(&token.to_bytes().unwrap()[..3], &[0xd8, 0x3d, 0xd1]);
    ///
    /// let untagged = Token::from_bytes(&token.to_bytes().unwrap())
    ///     .unwrap()
    ///     .with_cwt_tag(false)
    ///     .to_bytes()
    ///     .unwrap();
    /// assert_eq!(untagged[0], 0xd1); // COSE_Mac0
    /// ```
    pub fn with_cwt_tag(mut self, include: bool) -> Self {
        self.cwt_tag = include;
        self
    }

    /// Encode the token to CBOR bytes
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);

        // Apply the CWT tag (61), unless turned off, followed by the COSE
        // structure tag. The structure tag is
        // selected by the algorithm's COSE class (RFC 9052 §8.1, §8.2): MAC
        // algorithms use COSE_Mac0 (tag 17); signature algorithms use COSE_Sign1
        // (tag 18).
        //
        // A token with no algorithm in its protected header has no valid COSE
        // structure and cannot be verified (`verify` rejects it with
        // `InvalidFormat`), so emitting one would silently produce an
        // unverifiable token. That state is only reachable by hand-building a
        // `Token` via `Token::new` without an algorithm; reject it here so the
        // caller bug surfaces, symmetric with `verify`/`sign`.
        let alg = self.header.algorithm().ok_or_else(|| {
            Error::InvalidFormat("Missing algorithm in protected header".to_string())
        })?;
        if self.cwt_tag {
            enc.tag(minicbor::data::Tag::new(CWT_TAG))?;
        }
        // The COSE structure tag is owned by the algorithm's class (see
        // `AlgorithmClass::cbor_tag`), keeping it in sync with the matching
        // context string used in the signed input.
        enc.tag(minicbor::data::Tag::new(alg.class().cbor_tag()))?;

        // COSE structure array with 4 items
        enc.array(4)?;

        // 1. Protected header (encoded as CBOR and then as bstr).
        // Reuse the original bytes for a decoded token so the re-encoding is
        // byte-faithful to the producer's encoding (see `protected_bytes`).
        let protected_bytes = self.protected_bytes()?;
        enc.bytes(&protected_bytes)?;

        // 2. Unprotected header
        encode_map_direct(&self.header.unprotected, &mut enc)?;

        // 3. Payload (encoded as CBOR and then as bstr).
        // Reuse the original bytes for a decoded token so the re-encoding is
        // byte-faithful to the producer's encoding (see `get_payload_bytes`).
        // This is the exact payload covered by the signature/MAC, so emitting
        // a re-encoded payload would invalidate a decoded token's signature.
        let claims_bytes = self.get_payload_bytes()?;
        enc.bytes(&claims_bytes)?;

        // 4. Signature/MAC
        enc.bytes(&self.signature)?;

        Ok(buf)
    }

    /// Decode a token from CBOR bytes
    ///
    /// This function supports both COSE_Sign1 (tag 18) and COSE_Mac0 (tag 17)
    /// structures, optionally preceded by the CWT tag (61), as well as untagged
    /// input. Any other leading tag, tag order, or more than two tags is
    /// rejected with [`Error::InvalidFormat`].
    ///
    /// If a COSE_Mac0 or COSE_Sign1 tag is present, it must match the class of
    /// the protected header's algorithm (MAC or signature); a mismatch is
    /// rejected with [`Error::StructureTagMismatch`]. A token with no algorithm
    /// or an unknown one skips this check, since verification rejects it anyway.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut dec = Decoder::new(bytes);

        // Accepted leading tags: none, a COSE structure tag (COSE_Mac0 = 17 or
        // COSE_Sign1 = 18; optional per RFC 9052 §2), or the CWT tag (61)
        // followed by one (RFC 8392 §6). Any other tag, order or count is
        // malformed. The structure tag is checked against the algorithm below.
        let mut tags = [0u64; 2];
        let mut tag_count = 0;
        while dec.datatype()? == minicbor::data::Type::Tag {
            if tag_count == tags.len() {
                return Err(Error::InvalidFormat(
                    "more than two leading CBOR tags".to_string(),
                ));
            }
            tags[tag_count] = dec.tag()?.as_u64();
            tag_count += 1;
        }
        let is_structure_tag = |tag: u64| {
            tag == AlgorithmClass::Mac.cbor_tag() || tag == AlgorithmClass::Signature.cbor_tag()
        };
        let structure_tag = match &tags[..tag_count] {
            // A bare CWT tag is still accepted for compatibility with existing
            // tokens, although RFC 8392 §6 requires a COSE tag after it.
            [] | [CWT_TAG] => None,
            [tag] | [CWT_TAG, tag] if is_structure_tag(*tag) => Some(*tag),
            other => {
                return Err(Error::InvalidFormat(format!(
                    "unexpected leading CBOR tags {other:?}: expected an optional CWT tag (61) \
                     followed by an optional COSE_Mac0 (17) or COSE_Sign1 (18) tag"
                )))
            }
        };

        // Expect array with 4 items
        let array_len = dec.array()?.unwrap_or(0);
        if array_len != 4 {
            return Err(Error::InvalidFormat(format!(
                "Expected array of length 4, got {array_len}"
            )));
        }

        // 1. Protected header
        let protected_bytes = dec.bytes()?;
        let protected = decode_map(protected_bytes)?;
        let original_protected_bytes = protected_bytes.to_vec();

        // 2. Unprotected header
        let unprotected = decode_map_direct(&mut dec)?;

        // Create header
        let header = Header {
            protected,
            unprotected,
        };
        check_header_labels_unique(&header)?;
        check_critical_headers(&header)?;

        // The COSE structure tag must agree with the algorithm's class, the
        // inverse of the invariant `to_bytes` writes: a COSE_Mac0 token cannot
        // carry a signature algorithm and vice versa. Untagged tokens, and
        // tokens with an unknown or missing algorithm (which `verify` rejects),
        // are left as before.
        if let (Some(tag), Some(alg)) = (structure_tag, header.algorithm()) {
            if tag != alg.class().cbor_tag() {
                return Err(Error::StructureTagMismatch {
                    tag,
                    algorithm: alg,
                    expected: alg.class().cbor_tag(),
                });
            }
        }

        // 3. Payload
        let claims_bytes = dec.bytes()?;
        let claims_map = decode_map(claims_bytes)?;
        // Strict: a registered claim that is present but malformed is an
        // error rather than being dropped, so it can't skip verification.
        let claims = Claims::try_from_map(&claims_map)?;
        // Baseline projection of the payload as decoded. `claims` came from
        // `Claims::try_from_map(&claims_map)`, so `claims.to_map()` is exactly
        // the round-tripped projection used later to detect mutation.
        let baseline_payload_projection = claims.to_map();

        // 4. Signature
        let signature = dec.bytes()?.to_vec();

        // Nothing may follow the COSE structure: appended bytes are not
        // covered by the signature and would otherwise be silently ignored.
        if dec.position() != bytes.len() {
            return Err(Error::InvalidFormat(format!(
                "{} trailing bytes after the COSE structure",
                bytes.len() - dec.position()
            )));
        }

        Ok(Self {
            header,
            claims,
            signature,
            original_payload_bytes: Some(claims_bytes.to_vec()),
            original_protected_bytes: Some(original_protected_bytes),
            baseline_payload_projection: Some(baseline_payload_projection),
            // Re-encoding writes the tag whether or not the input had it, as
            // it always has.
            cwt_tag: true,
        })
    }

    /// Verify the token signature with a typed verification key.
    ///
    /// This checks the signature against the key you pass, nothing more: it
    /// doesn't know which issuer the key belongs to. CTA-5007-B 4.6.1
    /// requires the key to be one associated with an issuer the recipient
    /// accepts, so choose the key by issuer, and set
    /// [`VerificationOptions::expected_issuer`] when a key serves more than
    /// one issuer.
    ///
    /// The token's header `alg` must match the key's algorithm
    /// ([`VerifyingKey::algorithm`]); otherwise this returns
    /// [`Error::InvalidAlgorithm`] *before* any cryptography runs. Binding the
    /// algorithm to the key (rather than trusting the token's self-declared
    /// `alg`) is what prevents algorithm-confusion forgery.
    ///
    /// The COSE structure used depends on the algorithm:
    ///
    /// - **HmacSha256** uses the COSE_Mac0 structure (`MAC_structure` with
    ///   the `"MAC0"` context, RFC 9052 6.3), and only that. For tokens MACed
    ///   over the COSE_Sign1 structure instead, see
    ///   [`Token::verify_hmac_allowing_legacy_sign1`].
    /// - **Es256** and **Ps256** are asymmetric signature algorithms and use the
    ///   COSE_Sign1 structure. The key must be the SPKI DER-encoded public key.
    pub fn verify_with_key(&self, key: VerifyingKey<'_>) -> Result<(), Error> {
        let alg = self.header.algorithm().ok_or_else(|| {
            Error::InvalidFormat("Missing algorithm in protected header".to_string())
        })?;

        if alg != key.algorithm() {
            return Err(Error::InvalidAlgorithm(format!(
                "token declares {alg:?} but verification key is for {:?}",
                key.algorithm()
            )));
        }

        match key {
            VerifyingKey::HmacSha256(key) => {
                let mac0_input = self.mac0_input()?;
                verify_hmac_sha256(key, &mac0_input, &self.signature)
            }
            VerifyingKey::Es256(key) => {
                let sign1_input = self.sign1_input()?;
                verify_es256(key, &sign1_input, &self.signature)
            }
            VerifyingKey::Ps256(key) => {
                let sign1_input = self.sign1_input()?;
                verify_ps256(key, &sign1_input, &self.signature)
            }
        }
    }

    /// Verify an HMAC-SHA256 token, also accepting a MAC computed over the
    /// COSE_Sign1 structure (the `"Signature1"` context) instead of
    /// COSE_Mac0.
    ///
    /// **This is not RFC 9052 or CTA-5007-B conformant.** RFC 9052 6.3
    /// defines only the `"MAC0"` context for COSE_Mac0, which is what
    /// [`Token::verify_with_key`] checks. Use this only for tokens from an
    /// issuer known to MAC over the `"Signature1"` structure, and prefer
    /// moving that issuer to COSE_Mac0. The MAC0 form is tried first; the
    /// token's `alg` must be HMAC 256/256, as with `verify_with_key`.
    pub fn verify_hmac_allowing_legacy_sign1(&self, key: &[u8]) -> Result<(), Error> {
        match self.verify_with_key(VerifyingKey::HmacSha256(key)) {
            Err(Error::SignatureVerification) => {
                let sign1_input = self.sign1_input()?;
                verify_hmac_sha256(key, &sign1_input, &self.signature)
            }
            other => other,
        }
    }

    /// Verify the token claims
    pub fn verify_claims(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::constants::cat_keys;
        let now = options.now.unwrap_or_else(current_timestamp);

        // Report a misconfiguration whatever the token holds, rather than
        // only for tokens that pass the checks before it.
        options.validate()?;

        // Check the version first: a token from another version of the spec
        // may give the other claims different meanings.
        if !options.skip_catv_check {
            check_catv(
                self.claims
                    .custom
                    .get(&MapKey::from(crate::constants::cat_keys::CATV)),
            )?;
        }

        // Check expiration
        if options.verify_exp {
            if let Some(exp) = self.claims.registered.exp {
                if now >= exp {
                    return Err(Error::Expired);
                }
            } else if options.require_exp {
                return Err(Error::MissingClaim("exp".to_string()));
            }
        }

        // Check not before
        if options.verify_nbf {
            if let Some(nbf) = self.claims.registered.nbf {
                if now < nbf {
                    return Err(Error::NotYetValid);
                }
            }
        }

        // Check issuer. Expecting an issuer also requires the claim: a token
        // without `iss` must not pass an issuer check.
        match (&self.claims.registered.iss, &options.expected_issuer) {
            (Some(iss), Some(expected_iss)) if iss != expected_iss => {
                return Err(Error::InvalidIssuer);
            }
            (None, expected) if expected.is_some() || options.require_iss => {
                return Err(Error::MissingClaim("iss".to_string()));
            }
            _ => {}
        }

        // Check audience. CTA-5007-B 4.6.2 (RFC 8392 3.1.3, RFC 7519 4.1.3):
        // a recipient MUST support aud and MUST identify with an entry of a
        // present one, so a present aud fails unless the verifier names its
        // audiences and one of them is listed. An empty array lists no
        // recipient and never matches. An absent aud is fine (it's optional
        // for issuers) unless an audience is expected or required; 4.6.2
        // constrains only a present one, so allow_missing_aud lets expected
        // audiences apply to a present aud alone.
        match &self.claims.registered.aud {
            None => {
                let expected = !options.expected_audiences.is_empty() && !options.allow_missing_aud;
                if expected || options.require_aud {
                    return Err(Error::MissingClaim("aud".to_string()));
                }
            }
            Some(_) if options.skip_audience_check => {}
            Some(_) if options.expected_audiences.is_empty() => {
                return Err(Error::UnverifiedClaim(
                    "aud: the token names its recipients, but no expected audience is set"
                        .to_string(),
                ));
            }
            Some(aud) => {
                if !options.expected_audiences.iter().any(|e| aud.contains(e)) {
                    return Err(Error::InvalidAudience);
                }
            }
        }

        // Check every claim's shape before any claim is matched or reported
        // as missing its context, so a malformed claim is MalformedClaim
        // whichever other claims the token carries, as check_well_formed
        // reports it. The parsed catu and cath claims are kept, so their
        // regexes are compiled once.
        let mut parsed = self.parse_well_formed(options)?;

        // Check proof of possession (RFC 8747, CTA-5007-B 4.8.1). This crate
        // verifies no confirmation method, so the caller must confirm it has.
        // Its shape, like catdpop's (CTA-5007-B 4.8.2) and the supported
        // claims', was checked with the others above.
        let bound = self
            .claims
            .custom
            .contains_key(&MapKey::from(crate::constants::cwt_keys::CNF));
        if bound && !options.dpop_verified {
            let message = "cnf: the token is bound to a key, but no verified proof of \
                           possession (dpop_verified) was given"
                .to_string();
            return Err(if options.verify_moqt {
                // MoQ callers have matched on this variant since 0.5.
                Error::MoqtDpopRequired(message)
            } else {
                Error::UnverifiedClaim(message)
            });
        }

        // Restrictive CAT claims. CTA-5007-B 4.3.1.2 makes a claim acceptable
        // only if what it asserts is "true or not relevant to the recipient",
        // so one the recipient gave no context for can't be accepted. Each
        // is checked when its context is given (or its verify_* flag set);
        // otherwise a token carrying it fails closed, unless the caller
        // lists it in not_relevant.
        let restrictive = options.restrictive_claims();
        for claim in &restrictive {
            if claim.checked {
                match claim.key {
                    cat_keys::CATU => self.verify_catu_claim(parsed.catu.take(), options)?,
                    cat_keys::CATM => self.verify_catm_claim(options)?,
                    cat_keys::CATH => self.verify_cath_claim(parsed.cath.take(), options)?,
                    cat_keys::CATNIP => self.verify_catnip_claim(options)?,
                    _ => self.verify_catnetprint_claim(options)?,
                }
            } else if !claim.exempt
                && !options.not_relevant.contains(&claim.key)
                && self.claims.custom.contains_key(&MapKey::from(claim.label))
            {
                // Its shape was checked above, so a malformed claim was
                // reported as malformed, whatever context is missing.
                return Err(Error::UnverifiedClaim(format!(
                    "{}: the token restricts {}, but no {} was given; pass it, or list \
                     the claim in not_relevant if it can't apply to this recipient",
                    claim.name, claim.restricts, claim.context
                )));
            }
        }

        // Claims that restrict the request but are checked only with their
        // context (4.3.1.5), and catpor, which this crate never applies:
        // refuse_unchecked_claims refuses one that's present and unchecked,
        // unless the recipient handles it itself or it can't apply here.
        // Only ever an extra rejection, before the checks below run. Their
        // shapes were checked above, so a malformed one was reported as
        // malformed.
        for claim in options.optional_claims() {
            if !options.refuses_unchecked(&claim) {
                continue;
            }
            match self.claims.custom.get(&MapKey::from(claim.label)) {
                Some(value) if claim.restricts(value) => {
                    return Err(Error::UnverifiedClaim(claim.refusal()));
                }
                _ => {}
            }
        }

        // Claims recipients MAY support: checked when their context is
        // given, otherwise ignored, as CTA-5007-B 4.3.1.5 allows, unless
        // refuse_unchecked_claims refused them above.
        if let (Some(alpn), Some(claim)) = (
            &options.alpn,
            self.claims.custom.get(&MapKey::from(cat_keys::CATALPN)),
        ) {
            crate::cat_claims::catalpn::verify(claim, alpn)?;
        }
        if let (Some(keys), Some(claim)) = (
            &options.client_certificate_keys,
            self.claims.custom.get(&MapKey::from(cat_keys::CATTPK)),
        ) {
            crate::cat_claims::cattpk::verify(claim, keys)?;
        }
        if let (Some(country), Some(claim)) = (
            &options.client_country,
            self.claims
                .custom
                .get(&MapKey::from(cat_keys::CATGEOISO3166)),
        ) {
            crate::cat_claims::catgeoiso3166::verify(
                claim,
                country,
                options.client_region.as_deref(),
            )?;
        }
        if let Some(claim) = self.claims.custom.get(&MapKey::from(cat_keys::GEOHASH)) {
            let allow_precise = options.allow_unencrypted_precise_geohash;
            // An explicit geohash wins; otherwise the location's, so one
            // location serves both geohash and catgeocoord
            match (&options.client_geohash, options.client_location) {
                (Some(geohash), _) => {
                    crate::cat_claims::geohash::verify(claim, geohash, allow_precise)?;
                }
                (None, Some((latitude, longitude))) => {
                    crate::cat_claims::geohash::verify_location(
                        claim,
                        latitude,
                        longitude,
                        allow_precise,
                    )?;
                }
                (None, None) => {}
            }
        }
        if let (Some((latitude, longitude)), Some(claim)) = (
            options.client_location,
            self.claims.custom.get(&MapKey::from(cat_keys::CATGEOCOORD)),
        ) {
            // Its format, CRS and encryption were checked above
            crate::cat_claims::catgeocoord::verify(claim, latitude, longitude)?;
        }
        if let (Some(altitude), Some(claim)) = (
            options.client_altitude,
            self.claims.custom.get(&MapKey::from(cat_keys::CATGEOALT)),
        ) {
            crate::cat_claims::catgeoalt::verify(claim, altitude)?;
        }

        if options.verify_catreplay {
            self.verify_catreplay_claim(options)?;
        }

        if options.verify_moqt {
            self.verify_moqt_claims(options)?;
        }

        Ok(())
    }

    /// Check that the claims [`Token::verify_claims`] reads with `options`
    /// are well-formed, without the request, the time or the recipient's
    /// identity
    ///
    /// `verify_claims` reports a malformed claim as `Error::MalformedClaim`
    /// (or `Error::UnsupportedVersion` for a `catv` naming another
    /// version), and a request a well-formed claim excludes with that
    /// claim's own variant, such as `Error::InvalidNetworkClaim` or
    /// `Error::InvalidUriClaim`, so callers telling them apart can simply
    /// match on `Error::MalformedClaim`. This checks the same claims without
    /// a request, for when there's none to hand: an error here means the
    /// token itself is malformed, whatever request it comes with, so
    /// `verify_claims` rejects it too. Once this passes, an error from
    /// `verify_claims` with the same `options` comes from the request, the
    /// time, the recipient's identity or missing context, not from a claim's
    /// shape.
    ///
    /// An `Err` from this is always `Error::MalformedClaim`,
    /// `Error::UnsupportedVersion` or `Error::InvalidOptions`.
    ///
    /// It checks the claims `verify_claims` would read with these options:
    /// - `catv` (unless `skip_catv_check`), `cnf`'s shape and `catdpop`;
    /// - each restrictive claim (`catu`, `catm`, `cath`, `catnip`, and
    ///   `catnetprint` under `catnetprint_label`) unless it's in
    ///   `not_relevant` or doesn't apply (`catm` under MoQ): its structure,
    ///   the values CTA-5007-B allows, and for `catu` and `cath` that every
    ///   regex compiles within this crate's limits and every hash has its
    ///   algorithm's length;
    /// - `catalpn`, `catgeoiso3166`, `geohash`, `cattpk`, `catgeocoord` and
    ///   `catgeoalt` when their context is given, since `verify_claims`
    ///   ignores them otherwise: `geohash` with `client_geohash` or
    ///   `client_location`;
    /// - `catreplay` with `verify_catreplay`;
    /// - with `verify_moqt`, the `moqt` and `moqt-reval` claims and the MoQ
    ///   single-connection rule (`catreplay` 1 needs `cti` and `exp`);
    /// - the claims listed in [`VerificationOptions::supported_claims`];
    /// - with [`VerificationOptions::refuse_unchecked_claims`], the claims
    ///   it would refuse (present, unchecked, and neither not relevant nor
    ///   supported), as `supported_claims` checks them, and `moqt` and
    ///   `moqt-reval` as `verify_moqt` reads them.
    ///
    /// It doesn't check `exp`, `nbf`, `iss` or `aud`, which depend on the
    /// time and the recipient, nor claims `verify_claims` doesn't act on and
    /// the recipient doesn't list as supported.
    /// `verify_claims` checks those four before the CAT claims other than
    /// `catv`, so it reports an expired token as `Error::Expired` even when
    /// a claim is also malformed; this still reports the claim. Contradictory
    /// options fail with `Error::InvalidOptions`, as they do in
    /// `verify_claims`.
    ///
    /// ```
    /// use common_access_token::{
    ///     cat_keys, Algorithm, CborValue, Error, TokenBuilder, VerificationOptions,
    /// };
    ///
    /// // ASN 0 isn't a positive ASN, so the claim is malformed (CTA-5007-B 4.6.9)
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATNIP, CborValue::Array(vec![CborValue::Integer(0)]))
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    /// let options = VerificationOptions::new().client_asn(64511);
    ///
    /// for result in [token.check_well_formed(&options), token.verify_claims(&options)] {
    ///     assert!(matches!(
    ///         result,
    ///         Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
    ///     ));
    /// }
    /// ```
    ///
    /// ```
    /// use common_access_token::{
    ///     cat_keys, catnip, Algorithm, CborValue, Error, TokenBuilder, VerificationOptions,
    /// };
    ///
    /// let networks = catnip::create(vec!["64496"]).unwrap();
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATNIP, CborValue::Array(networks))
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    /// let options = VerificationOptions::new().client_asn(64511);
    ///
    /// // The claim is well-formed, so the failure is the client's network.
    /// token.check_well_formed(&options).unwrap();
    /// assert!(matches!(
    ///     token.verify_claims(&options),
    ///     Err(Error::InvalidNetworkClaim(_))
    /// ));
    /// ```
    pub fn check_well_formed(&self, options: &VerificationOptions) -> Result<(), Error> {
        self.parse_well_formed(options).map(drop)
    }

    /// [`Token::check_well_formed`], keeping the parsed `catu` and `cath`
    /// claims, with their compiled regexes, for `verify_claims` to match
    fn parse_well_formed(&self, options: &VerificationOptions) -> Result<WellFormed<'_>, Error> {
        use crate::cat_claims::{catalpn, catgeoiso3166, cath, catm, catnetprint, catnip, geohash};
        use crate::constants::cat_keys;
        // The checks below are the ones verify_claims applies, and fail with
        // Error::MalformedClaim.
        options.validate()?;
        let mut parsed = WellFormed::default();
        let claim = |label: i32| self.claims.custom.get(&MapKey::from(label));

        if !options.skip_catv_check {
            check_catv(claim(cat_keys::CATV))?;
        }
        if let Some(cnf) = claim(crate::constants::cwt_keys::CNF) {
            check_cnf_shape(cnf)?;
        }
        self.dpop_settings()?;
        // Counted before any regex is compiled
        let mut regexes = RegexBudget {
            used: 0,
            max: options.max_regexes,
        };
        const VERIFIER_LIMIT: &str = "this verification accepts (VerificationOptions::max_regexes)";
        if options.supported_claims.contains(&cat_keys::CATIF) {
            if let Some(catif) = claim(cat_keys::CATIF) {
                regexes.spend(regexes_in_catif(catif), "catif", VERIFIER_LIMIT)?;
            }
        }
        for restrictive in options.restrictive_claims() {
            let read = restrictive.checked
                || !(restrictive.exempt || options.not_relevant.contains(&restrictive.key));
            if let (true, cat_keys::CATU | cat_keys::CATH, Some(value)) =
                (read, restrictive.key, claim(restrictive.label))
            {
                regexes.spend(regexes_in_claim(value), restrictive.name, VERIFIER_LIMIT)?;
            }
        }
        self.check_supported_claims(options)?;
        self.check_refusable_claims(options)?;

        for restrictive in options.restrictive_claims() {
            let read = restrictive.checked
                || !(restrictive.exempt || options.not_relevant.contains(&restrictive.key));
            let Some(value) = claim(restrictive.label).filter(|_| read) else {
                continue;
            };
            match restrictive.key {
                cat_keys::CATU => parsed.catu = Some(check_catu(value)?),
                cat_keys::CATM => drop(catm::validate(value)?),
                cat_keys::CATH => parsed.cath = Some(cath::parse(value)?),
                cat_keys::CATNIP if options.allow_unencrypted_precise_catnip => {
                    drop(catnip::parse_allowing_precise(value)?)
                }
                cat_keys::CATNIP => drop(catnip::parse_strict(value)?),
                _ => catnetprint::check(value)?,
            }
        }

        if let (Some(_), Some(value)) = (&options.alpn, claim(cat_keys::CATALPN)) {
            catalpn::validate(value)?;
        }
        if let (Some(_), Some(value)) = (&options.client_certificate_keys, claim(cat_keys::CATTPK))
        {
            crate::cat_claims::cattpk::validate(value)?;
        }
        if let (Some(_), Some(value)) = (&options.client_country, claim(cat_keys::CATGEOISO3166)) {
            catgeoiso3166::validate(value)?;
        }
        if options.client_geohash.is_some() || options.client_location.is_some() {
            if let Some(value) = claim(cat_keys::GEOHASH) {
                geohash::check(value, options.allow_unencrypted_precise_geohash)?;
            }
        }
        if let (Some(_), Some(value)) = (&options.client_location, claim(cat_keys::CATGEOCOORD)) {
            check_catgeocoord_as_recipient(value, options)?;
        }
        if let (Some(_), Some(value)) = (&options.client_altitude, claim(cat_keys::CATGEOALT)) {
            check_catgeoalt_as_recipient(value)?;
        }
        if options.verify_catreplay {
            if let Some(value) = claim(cat_keys::CATREPLAY) {
                crate::cat_claims::catreplay::validate(value)?;
            }
        }
        if options.verify_moqt {
            self.claims.check_moqt_single_connection()?;
            let labels = options.moqt_claim_labels;
            self.moqt_reval_at(labels.reval)?;
            self.moqt_claim_at(labels.moqt)?;
        }
        Ok(parsed)
    }

    /// Check the claims listed in `options.supported_claims` as a recipient
    /// that supports them does (see [`VerificationOptions::supported_claims`])
    fn check_supported_claims(&self, options: &VerificationOptions) -> Result<(), Error> {
        for &key in &options.supported_claims {
            if let Some(value) = self.claims.custom.get(&MapKey::from(key)) {
                self.check_as_supported(key, value, options)?;
            }
        }
        Ok(())
    }

    /// Check the claim under `key`, one [`SUPPORTABLE_CLAIMS`] lists, as a
    /// recipient that supports it does
    fn check_as_supported(
        &self,
        key: i32,
        value: &CborValue,
        options: &VerificationOptions,
    ) -> Result<(), Error> {
        use crate::constants::cat_keys;
        if key == cat_keys::GEOHASH {
            // As verifiers check it: a CRS wrapper is refused.
            crate::cat_claims::geohash::check(value, options.allow_unencrypted_precise_geohash)
        } else if key == cat_keys::CATR {
            // Only its format: a catr whose parameters don't suit its
            // renewal type isn't renewed (4.9.2), but the token stays
            // valid.
            crate::cat_claims::catr::check(value)
        } else if key == cat_keys::CATGEOCOORD {
            check_catgeocoord_as_recipient(value, options)
        } else {
            if key == cat_keys::CATGEOALT {
                refuse_crs_wrapper(value, "catgeoalt", "4.6.17")?;
            }
            // The builders' checks, without the issuer-only catifdata rule
            let recipient = crate::claims::ValidateOptions {
                allow_precise_catnip: options.allow_unencrypted_precise_catnip,
                catif_response: true,
                ..Default::default()
            };
            self.claims.validate_claim(key, value, &recipient)
        }
    }

    /// Check the shape of each claim `refuse_unchecked_claims` would refuse,
    /// so a malformed one is `Error::MalformedClaim`, as for the restrictive
    /// claims, rather than refused for want of context. Each is checked as
    /// `supported_claims` checks it; `moqt` and `moqt-reval`, which can't
    /// be listed there, as `verify_moqt` reads them.
    fn check_refusable_claims(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::constants::moqt_keys;
        for claim in options.optional_claims() {
            if !options.refuses_unchecked(&claim) {
                continue;
            }
            let Some(value) = self.claims.custom.get(&MapKey::from(claim.label)) else {
                continue;
            };
            match claim.key {
                moqt_keys::MOQT => drop(self.moqt_claim_at(claim.label)?),
                moqt_keys::MOQT_REVAL => drop(self.moqt_reval_at(claim.label)?),
                key => self.check_as_supported(key, value, options)?,
            }
        }
        Ok(())
    }

    /// Verify the MoQ Transport claims (moqt and moqt-reval) against the
    /// provided request and revalidation capability
    fn verify_moqt_claims(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::constants::{cat_keys, replay_values};

        // draft-ietf-moq-c4m-02 §4.1 (a cnf-bound token needs a valid DPoP
        // proof) is enforced for every token in `verify_claims`.

        // The claims are checked first, so a malformed one is reported as
        // malformed whatever the request. draft-ietf-moq-c4m-02 §3: under
        // MoQ, catreplay 1 means single-connection use, and such a token must
        // carry cti and exp.
        self.claims.check_moqt_single_connection()?;
        let labels = options.moqt_claim_labels;
        let reval = self.moqt_reval_at(labels.reval)?;
        let moqt = self.moqt_claim_at(labels.moqt)?;

        let request = options.moqt_request.as_ref().ok_or_else(|| {
            Error::UnverifiedClaim("No MoQ request provided for moqt verification".to_string())
        })?;
        // §3 also says the relay "MUST reject the token on any other
        // connection", so single-connection use can't be left unchecked: the
        // caller must say whether the token was seen on another connection.
        if matches!(
            self.claims.custom.get(&MapKey::from(cat_keys::CATREPLAY)),
            Some(CborValue::Integer(v)) if *v == i64::from(replay_values::PROHIBITED)
        ) && !options.verify_catreplay
        {
            return Err(Error::UnverifiedClaim(
                "catreplay: under MoQ, catreplay 1 restricts the token to one connection; \
                 set verify_catreplay and token_seen_before (seen on another connection)"
                    .to_string(),
            ));
        }

        if let Some(reval) = reval {
            match options.moqt_revalidation {
                MoqtRevalidation::Unsupported => {
                    return Err(Error::MoqtRevalidationUnsupported(format!(
                        "token requires revalidation every {reval}s but this recipient cannot revalidate"
                    )))
                }
                MoqtRevalidation::MinInterval(min) if reval < min as f64 => {
                    return Err(Error::MoqtRevalidationUnsupported(format!(
                        "token requires revalidation every {reval}s, shorter than the supported minimum of {min}s"
                    )))
                }
                MoqtRevalidation::MinInterval(_) => {}
            }
        }

        match moqt {
            Some(claim) if claim.permits(request) => Ok(()),
            Some(_) => Err(Error::MoqtNotAuthorized(format!(
                "no moqt scope permits {request}"
            ))),
            // draft-ietf-moq-c4m §2: once a token is presented, all actions
            // are blocked unless a scope explicitly enables them.
            None => Err(Error::MoqtNotAuthorized(format!(
                "token has no moqt claim, so {request} is blocked"
            ))),
        }
    }

    /// Verify the CATU (URI) claim against the provided URI
    ///
    /// `catu` is the claim as `check_catu` parsed it, with its regexes
    /// compiled, or `None` without the claim. `verify_claims` parses it
    /// before matching any claim, so a malformed claim is reported as
    /// malformed whatever the request. Parsing rejects a claim of the wrong
    /// shape, including an unknown component or match type, which skipping
    /// would let through URIs the issuer meant to restrict.
    fn verify_catu_claim(
        &self,
        catu: Option<CatuRegexes>,
        options: &VerificationOptions,
    ) -> Result<(), Error> {
        use url::Url;

        // Get the URI to verify against
        let uri = match &options.uri {
            Some(uri) => uri,
            None => {
                return Err(Error::UnverifiedClaim(
                    "No URI provided for CATU verification".to_string(),
                ))
            }
        };

        // Parse the URI
        let parsed_uri = match Url::parse(uri) {
            Ok(url) => url,
            Err(_) => {
                return Err(Error::InvalidClaimValue(format!(
                    "Invalid URI format: {uri}"
                )))
            }
        };

        // CTA-5007-B 4.6.10 matches against the URI normalized per RFC 9110
        // 4.2.3 and RFC 3986 6.2.2-6.2.3. url's parser already lowercases the
        // scheme and (for http/https) the host, drops default ports, and
        // removes dot segments. What's left is RFC 3986 6.2.2.1-6.2.2.2:
        // case-insensitive hosts, and percent-encoding normalization.
        let host = normalize_host(parsed_uri.host_str().unwrap_or(""));
        let path = normalize_percent_encoding(parsed_uri.path());
        let query = normalize_percent_encoding(parsed_uri.query().unwrap_or(""));
        let parts = PathParts::new(&path);

        // No CATU claim, so nothing to verify
        let Some((claim, compiled)) = catu else {
            return Ok(());
        };

        // Verify each component in the CATU claim
        for ((component, matches), regexes) in claim.components().zip(&compiled) {
            let value = match component {
                UriComponent::Scheme => parsed_uri.scheme().to_string(),
                UriComponent::Host => host.clone(),
                UriComponent::Port => parsed_uri.port().map(|p| p.to_string()).unwrap_or_default(),
                UriComponent::Path => path.clone(),
                UriComponent::Query => query.clone(),
                UriComponent::ParentPath => parts.parent_path.to_string(),
                UriComponent::Filename => parts.filename.to_string(),
                UriComponent::Stem => parts.stem.to_string(),
                UriComponent::Extension => parts.extension.to_string(),
            };
            let name = component.as_str();
            verify_matches(
                &value,
                matches,
                Some(regexes),
                &Matched::uri_component(name, &value),
            )?;
        }

        Ok(())
    }

    /// Verify the CATH claim (CTA-5007-B 4.6.13) against the request headers
    ///
    /// `members` is the claim as `cath::parse` parsed it, with its regexes
    /// compiled, or `None` without the claim. `verify_claims` parses it
    /// before matching any claim, so a malformed claim is reported as
    /// malformed whatever the request holds.
    fn verify_cath_claim(
        &self,
        members: Option<Vec<crate::cat_claims::cath::Member<'_>>>,
        options: &VerificationOptions,
    ) -> Result<(), Error> {
        let Some(members) = members else {
            return Ok(());
        };
        let headers = options.request_headers.as_deref().unwrap_or_default();
        for member in &members {
            let label = &member.label;
            // 4.6.13: a member never matches a missing header, nor one
            // that's present but empty.
            match combined_header_value(headers, member.name) {
                None => {
                    return Err(Error::InvalidHeaderClaim(format!(
                        "{label} is missing, so the CATH claim isn't satisfied"
                    )))
                }
                Some(value) if value.is_empty() => {
                    return Err(Error::InvalidHeaderClaim(format!(
                        "{label} is empty, which never satisfies the CATH claim"
                    )))
                }
                Some(value) => verify_matches(
                    &value,
                    &member.matches,
                    Some(&member.regexes),
                    &Matched::header(label),
                )?,
            }
        }
        Ok(())
    }

    /// Verify the CATNIP claim (CTA-5007-B 4.6.9) against the client's IP
    /// address and ASN
    fn verify_catnip_claim(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::cat_claims::catnip::{self, NetworkIdentifier};
        use crate::constants::cat_keys;

        // The claim is parsed first, so a malformed one is reported as
        // malformed whatever the request.
        let networks = match self.claims.custom.get(&MapKey::from(cat_keys::CATNIP)) {
            Some(claim) if options.allow_unencrypted_precise_catnip => {
                Some(catnip::parse_allowing_precise(claim)?)
            }
            Some(claim) => Some(catnip::parse_strict(claim)?),
            None => None,
        };
        if options.client_ip.is_none() && options.client_asn.is_none() {
            return Err(Error::UnverifiedClaim(
                "No client IP or ASN provided for CATNIP verification".to_string(),
            ));
        }
        let Some(networks) = networks else {
            return Ok(());
        };
        if networks
            .iter()
            .any(|n| n.contains(options.client_ip, options.client_asn))
        {
            return Ok(());
        }
        // Entries that couldn't be evaluated for lack of context mean the
        // client might be allowed; that's unverified, not a mismatch.
        let lists_asns = networks
            .iter()
            .any(|n| matches!(n, NetworkIdentifier::Asn(_)));
        // Addresses only parse with allow_unencrypted_precise_catnip, and
        // need the client's IP just as prefixes do.
        let lists_prefixes = networks.iter().any(|n| {
            matches!(
                n,
                NetworkIdentifier::Prefix(..) | NetworkIdentifier::Address(_)
            )
        });
        if (lists_asns && options.client_asn.is_none())
            || (lists_prefixes && options.client_ip.is_none())
        {
            return Err(Error::UnverifiedClaim(format!(
                "catnip: the client matches none of the networks checked, and {} wasn't given",
                if lists_asns && options.client_asn.is_none() {
                    "client_asn"
                } else {
                    "client_ip"
                }
            )));
        }
        Err(Error::InvalidNetworkClaim(
            "the client isn't in any network the catnip claim lists".to_string(),
        ))
    }

    /// Verify the CATM (HTTP method) claim against the provided method
    fn verify_catm_claim(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::constants::cat_keys;

        // CTA-5007-B 4.6.11: `[ + tstr ]`, compared case-sensitively, and a
        // token with more members than the recipient processes is invalid.
        // Checked first, so a malformed claim is reported as malformed
        // whatever the request.
        let allowed_methods = self
            .claims
            .custom
            .get(&MapKey::from(cat_keys::CATM))
            .map(crate::cat_claims::catm::validate)
            .transpose()?;

        // Get the HTTP method to verify against
        let method = match &options.http_method {
            Some(method) => method,
            None => {
                return Err(Error::UnverifiedClaim(
                    "No HTTP method provided for CATM verification".to_string(),
                ))
            }
        };

        // No CATM claim, so nothing to verify
        let Some(allowed_methods) = allowed_methods else {
            return Ok(());
        };
        let method_allowed = allowed_methods
            .iter()
            .any(|m| matches!(m, CborValue::Text(allowed) if allowed == method));

        if !method_allowed {
            return Err(Error::InvalidMethodClaim(format!(
                "HTTP method '{}' is not allowed. Permitted methods: {:?}",
                method,
                allowed_methods
                    .iter()
                    .filter_map(|m| if let CborValue::Text(t) = m {
                        Some(t.as_str())
                    } else {
                        None
                    })
                    .collect::<Vec<&str>>()
            )));
        }

        Ok(())
    }

    /// Verify the CATREPLAY claim for token replay protection
    fn verify_catreplay_claim(&self, options: &VerificationOptions) -> Result<(), Error> {
        use crate::constants::{cat_keys, replay_values};

        // Check if token has CATREPLAY claim
        let catreplay_claim = match self.claims.custom.get(&MapKey::from(cat_keys::CATREPLAY)) {
            Some(claim) => claim,
            None => return Ok(()), // No CATREPLAY claim, so nothing to verify
        };

        // Get the replay protection value: one CTA-5007-B 4.6.6 defines
        let replay_value = crate::cat_claims::catreplay::validate(catreplay_claim)?;

        match replay_value {
            replay_values::PERMITTED => {
                // Replay is permitted, no verification needed
                Ok(())
            }
            replay_values::PROHIBITED => {
                // Replay is prohibited, check if token has been seen before
                if options.token_seen_before {
                    Err(Error::ReplayViolation(
                        "Token replay is prohibited".to_string(),
                    ))
                } else {
                    Ok(())
                }
            }
            replay_values::REUSE_DETECTION => {
                // Reuse is detected but allowed, no error returned
                // Implementations should log or notify about reuse
                Ok(())
            }
            // catreplay::validate returns only 0, 1 or 2; fail closed anyway.
            other => Err(Error::malformed(
                "catreplay",
                format!("catreplay {other} isn't defined; use 0, 1 or 2"),
            )),
        }
    }

    /// Verify the CATNETPRINT (Network Fingerprint) claim against the
    /// client's fingerprints, or the provided fingerprint type and value
    fn verify_catnetprint_claim(&self, options: &VerificationOptions) -> Result<(), Error> {
        // Check the whole shape first, so a malformed claim is reported as
        // malformed whatever fingerprint the request has.
        let catnetprint_claim = self
            .claims
            .custom
            .get(&MapKey::from(options.catnetprint_label));
        if let Some(claim) = catnetprint_claim {
            crate::cat_claims::catnetprint::check(claim)?;
        }

        if !options.client_fingerprints.is_empty() {
            let Some(claim) = catnetprint_claim else {
                return Ok(());
            };
            let (claim_type, claim_value) = catnetprint_parts(claim)?;
            let given = options
                .client_fingerprints
                .iter()
                .find(|(kind, _)| *kind as i64 == claim_type);
            let Some((_, fingerprint_value)) = given else {
                // The restriction can't be judged, so it fails closed
                // (CTA-5007-B 4.3.1.2): this isn't a mismatch.
                let kind = FingerprintType::from_i64(claim_type)
                    .map(|kind| kind.as_str().to_string())
                    .unwrap_or_else(|| format!("type {claim_type}"));
                return Err(Error::UnverifiedClaim(format!(
                    "catnetprint: the token restricts the client's {kind} fingerprint, but none \
                     was given in client_fingerprints"
                )));
            };
            return match_fingerprint_value(claim_value, fingerprint_value);
        }

        // Get the Fingerprint type to verify against
        let fingerprint_type = match &options.fingerprint_type {
            Some(fingerprint_type) => fingerprint_type,
            None => {
                return Err(Error::UnverifiedClaim(
                    "No Fingerprint Type provided for CATNETPRINT verification".to_string(),
                ))
            }
        };

        // Get the Fingerprint value to verify against
        let fingerprint_value = match &options.fingerprint_value {
            Some(fingerprint_value) => fingerprint_value,
            None => {
                return Err(Error::UnverifiedClaim(
                    "No Fingerprint Value provided for CATNETPRINT verification".to_string(),
                ))
            }
        };

        // No CATNETPRINT claim, so nothing to verify
        let Some(catnetprint_claim) = catnetprint_claim else {
            return Ok(());
        };

        let (claim_type, claim_value) = catnetprint_parts(catnetprint_claim)?;

        // Check if the provided Fingerprint Type matches
        if claim_type != (*fingerprint_type as i64) {
            // Convert claim_type (i64) to FingerprintType for human-readable name
            let claim_type_name = FingerprintType::from_i64(claim_type)
                .map(|ft| ft.as_str())
                .unwrap_or("<unknown>");
            return Err(Error::InvalidNetworkFingerprintClaim(format!(
                "Network Fingerprint Type '{}' does not match required value '{}'",
                claim_type_name,
                fingerprint_type.as_str()
            )));
        }

        match_fingerprint_value(claim_value, fingerprint_value)
    }

    // Note: signature_input method removed as we now use mac0_input for HMAC algorithms

    /// The token's DPoP settings (`catdpop`, CTA-5007-B 4.8.2), checked, or
    /// `None` without the claim. The caller that verifies the DPoP proof
    /// applies them: it must use the `window` when there is one, and treat
    /// the proof's `jti` as the mode says. A malformed claim fails with
    /// [`Error::MalformedClaim`].
    pub fn dpop_settings(&self) -> Result<Option<crate::cat_claims::catdpop::DpopSettings>, Error> {
        self.claims
            .custom
            .get(&MapKey::from(crate::constants::cat_keys::CATDPOP))
            .map(crate::cat_claims::catdpop::parse)
            .transpose()
    }

    /// Every claim, exactly as encoded, by label
    ///
    /// Unlike [`Token::claims`], which splits the claims into typed registered
    /// claims and custom ones, this returns the whole claims map as decoded.
    /// Registered claims keep their encoded form, so an array `aud` stays an
    /// array and a floating-point `exp` stays a float. For a decoded token
    /// whose claims haven't been modified, this is the claims map that was
    /// signed. After the claims are modified, it's the map they now encode
    /// to.
    pub fn claims_map(&self) -> Result<ClaimsMap, Error> {
        decode_map(&self.get_payload_bytes()?)
    }

    /// Get the encoded payload bytes.
    ///
    /// For a token decoded via [`Self::from_bytes`] whose `claims` have not been
    /// changed, the producer's exact original bytes are reused so the signed
    /// `payload` bstr is byte-faithful (a re-encode can differ in map ordering,
    /// integer width, etc. — see [`Self::protected_bytes`]).
    ///
    /// The `claims` field is public, so it may have been mutated after decoding.
    /// The cached bytes are only reused when the current claims still project to
    /// the baseline captured at decode time (see `baseline_payload_projection`);
    /// otherwise the claims are re-encoded. This keeps `to_bytes()` from silently
    /// emitting a token that carries the producer's original claims while the
    /// caller believes it carries their mutated ones. A re-encoded payload no
    /// longer matches the original signature/MAC, so such a token fails
    /// verification rather than passing with the wrong claims.
    ///
    /// The comparison is projection-to-projection (current claims vs. the
    /// decode-time projection) rather than current-claims vs. the full original
    /// map, so it is robust to claims the `Claims` struct drops on decode (e.g.
    /// an `aud` encoded as a CBOR array): both sides lose the same information,
    /// so an unmutated token still matches and keeps its byte-faithful bytes.
    ///
    /// Crate-internal (`pub(crate)`) so tests can assert that two tokens with
    /// identical claims produce identical signed payload bytes (e.g. that a PSS
    /// signature difference comes solely from salt randomization), without
    /// committing this to the public API surface.
    pub(crate) fn get_payload_bytes(&self) -> Result<Vec<u8>, Error> {
        // Encoding is deferred to the fallback arm so the common
        // decoded-and-unmutated path (e.g. during verify/to_bytes) avoids a
        // wasted re-encode, matching the sibling `protected_bytes`. The
        // public `claims` may have been given a value nested too deeply
        // since, so check that before `to_map` clones it.
        check_claims_nesting(&self.claims)?;
        match (
            &self.original_payload_bytes,
            &self.baseline_payload_projection,
        ) {
            (Some(original), Some(baseline)) if self.claims.to_map() == *baseline => {
                Ok(original.clone())
            }
            _ => encode_map(&self.claims.to_map()),
        }
    }

    /// Get the encoded protected header bytes.
    ///
    /// COSE signs the exact `protected` bstr that appears on the wire, so a
    /// decoded token reuses the producer's original bytes rather than re-encode
    /// the header map (which can differ in map ordering, integer width, etc.).
    /// Newly built tokens have no original bytes and are encoded from the header
    /// map.
    ///
    /// As with [`Self::get_payload_bytes`], the `header` field is public; the
    /// cached bytes are only reused when they still describe the current
    /// protected header, so a mutated header is re-encoded rather than silently
    /// replaced by the producer's original bytes.
    fn protected_bytes(&self) -> Result<Vec<u8>, Error> {
        match self.original_protected_bytes {
            Some(ref original) if protected_matches(original, &self.header.protected) => {
                Ok(original.clone())
            }
            _ => encode_map(&self.header.protected),
        }
    }

    /// Build the COSE signed/MACed input structure for the given context.
    ///
    /// Per RFC 9052, the `Sig_structure` for COSE_Sign1 (§4.4) and the
    /// `MAC_structure` for COSE_Mac0 (§6.3) are the same array shape; they
    /// differ only in the leading context string (`"Signature1"` vs `"MAC0"`).
    /// `Sig_structure` also defines a `sign_protected` field, but it is omitted
    /// for COSE_Sign1, so both structures are 4-element arrays:
    ///
    /// ```text
    /// [ context, protected : bstr .cbor header_map, external_aad : bstr, payload : bstr .cbor claims ]
    /// ```
    ///
    /// The protected header is the exact serialized `bstr` from the token
    /// (RFC 9052 §4.4: re-encoding must be byte-identical), supplied by
    /// [`Self::protected_bytes`]. `external_aad` is the empty byte string.
    fn cose_input(&self, context: &str) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        let mut enc = Encoder::new(&mut buf);

        // Start array with 4 items
        enc.array(4)?;

        // 1. Context
        enc.str(context)?;

        // 2. Protected header
        let protected_bytes = self.protected_bytes()?;
        enc.bytes(&protected_bytes)?;

        // 3. External AAD (empty in our case)
        enc.bytes(&[])?;

        // 4. Payload
        let claims_bytes = self.get_payload_bytes()?;
        enc.bytes(&claims_bytes)?;

        Ok(buf)
    }

    /// Get the COSE_Sign1 signature input (`Sig_structure`, RFC 9052 §4.4).
    fn sign1_input(&self) -> Result<Vec<u8>, Error> {
        self.cose_input(AlgorithmClass::Signature.context())
    }

    /// Get the COSE_Mac0 MAC input (`MAC_structure`, RFC 9052 §6.3).
    fn mac0_input(&self) -> Result<Vec<u8>, Error> {
        self.cose_input(AlgorithmClass::Mac.context())
    }

    // Convenience methods for common token operations

    /// Check if the token has expired
    ///
    /// Returns `true` if the token has an expiration claim and the current time is at or after it.
    /// Returns `false` if the token has no expiration claim or if it hasn't expired yet.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, RegisteredClaims, current_timestamp};
    ///
    /// let key = b"my-secret-key";
    /// let now = current_timestamp();
    ///
    /// // Token that expires in 1 hour
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_expiration(now + 3600))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(!token.is_expired());
    /// ```
    pub fn is_expired(&self) -> bool {
        if let Some(exp) = self.claims.registered.exp {
            current_timestamp() >= exp
        } else {
            false
        }
    }

    /// Get the duration until token expiration
    ///
    /// Returns `Some(Duration)` if the token has an expiration claim and hasn't expired yet.
    /// Returns `None` if the token has no expiration claim or has already expired.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, RegisteredClaims, current_timestamp};
    ///
    /// let key = b"my-secret-key";
    /// let now = current_timestamp();
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_expiration(now + 3600))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// if let Some(duration) = token.expires_in() {
    ///     println!("Token expires in {} seconds", duration.as_secs());
    /// }
    /// ```
    pub fn expires_in(&self) -> Option<std::time::Duration> {
        if let Some(exp) = self.claims.registered.exp {
            let now = current_timestamp();
            if now < exp {
                Some(std::time::Duration::from_secs(exp - now))
            } else {
                None
            }
        } else {
            None
        }
    }

    /// Check if the token is valid based on the not-before (nbf) claim
    ///
    /// Returns `true` if the token has no nbf claim or if the current time is at or after it.
    /// Returns `false` if the token has an nbf claim and the current time is before it.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, RegisteredClaims, current_timestamp};
    ///
    /// let key = b"my-secret-key";
    /// let now = current_timestamp();
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_not_before(now))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(token.is_valid_yet());
    /// ```
    pub fn is_valid_yet(&self) -> bool {
        if let Some(nbf) = self.claims.registered.nbf {
            current_timestamp() >= nbf
        } else {
            true
        }
    }

    /// Get the issuer claim value
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, RegisteredClaims};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_issuer("example-issuer"))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.issuer(), Some("example-issuer"));
    /// ```
    pub fn issuer(&self) -> Option<&str> {
        self.claims.registered.iss.as_deref()
    }

    /// Get the subject claim value
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, RegisteredClaims};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_subject("user-123"))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.subject(), Some("user-123"));
    /// ```
    pub fn subject(&self) -> Option<&str> {
        self.claims.registered.sub.as_deref()
    }

    /// The `aud` claim, in the form it's encoded: one audience or several
    ///
    /// To match audiences, use [`Token::audiences`] or
    /// [`Audience::contains`](crate::Audience::contains), which treat both
    /// forms alike, or set
    /// [`VerificationOptions::expected_audiences`].
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Algorithm, Audience, RegisteredClaims, TokenBuilder};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_audiences(["api", "cdn"]))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.audience(), Some(&Audience::from(vec!["api", "cdn"])));
    /// assert!(token.audience().unwrap().contains("cdn"));
    /// ```
    pub fn audience(&self) -> Option<&crate::Audience> {
        self.claims.registered.aud.as_ref()
    }

    /// All audiences of the token's `aud` claim
    ///
    /// Returns the single audience of a text `aud`, every entry of an
    /// array-valued `aud`, or an empty list if there is no `aud` claim (or it's
    /// an empty array). To tell those apart, or a text `aud` from a one-entry
    /// array, use [`Token::audience`].
    ///
    /// ```
    /// use common_access_token::{Algorithm, Audience, RegisteredClaims, TokenBuilder};
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_audience("api"))
    ///     .sign(b"key-at-least-32-bytes-long-000000")
    ///     .unwrap();
    /// assert_eq!(token.audiences(), vec!["api"]);
    /// assert!(matches!(token.audience(), Some(Audience::One(_))));
    /// ```
    pub fn audiences(&self) -> Vec<&str> {
        self.claims
            .registered
            .aud
            .as_ref()
            .map(|aud| aud.iter().collect())
            .unwrap_or_default()
    }

    /// Get the expiration timestamp
    pub fn expiration(&self) -> Option<u64> {
        self.claims.registered.exp
    }

    /// Get the not-before timestamp
    pub fn not_before(&self) -> Option<u64> {
        self.claims.registered.nbf
    }

    /// Get the issued-at timestamp
    pub fn issued_at(&self) -> Option<u64> {
        self.claims.registered.iat
    }

    /// Get a custom claim as a string
    ///
    /// Returns `Some(&str)` if the claim exists and is a text value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_string(100, "custom-value")
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.get_custom_string(100), Some("custom-value"));
    /// assert_eq!(token.get_custom_string(999), None);
    /// ```
    pub fn get_custom_string(&self, key: impl Into<MapKey>) -> Option<&str> {
        match self.claims.custom.get(&key.into()) {
            Some(CborValue::Text(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Get a custom claim as an integer
    ///
    /// Returns `Some(i64)` if the claim exists and is an integer value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_int(100, 42)
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.get_custom_int(100), Some(42));
    /// assert_eq!(token.get_custom_int(999), None);
    /// ```
    pub fn get_custom_int(&self, key: impl Into<MapKey>) -> Option<i64> {
        match self.claims.custom.get(&key.into()) {
            Some(CborValue::Integer(i)) => Some(*i),
            _ => None,
        }
    }

    /// Get a custom claim as binary data
    ///
    /// Returns `Some(&[u8])` if the claim exists and is a bytes value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    ///
    /// let key = b"my-secret-key";
    /// let data = vec![1, 2, 3, 4];
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_binary(100, data.clone())
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert_eq!(token.get_custom_binary(100), Some(data.as_slice()));
    /// assert_eq!(token.get_custom_binary(999), None);
    /// ```
    pub fn get_custom_binary(&self, key: impl Into<MapKey>) -> Option<&[u8]> {
        match self.claims.custom.get(&key.into()) {
            Some(CborValue::Bytes(b)) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Get a reference to a custom claim value
    ///
    /// Returns `Some(&CborValue)` if the claim exists, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, CborValue};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_string(100, "value")
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// if let Some(CborValue::Text(s)) = token.get_custom_claim(100) {
    ///     assert_eq!(s, "value");
    /// }
    /// ```
    pub fn get_custom_claim(&self, key: impl Into<MapKey>) -> Option<&CborValue> {
        self.claims.custom.get(&key.into())
    }

    /// Check if a custom claim exists
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    ///
    /// let key = b"my-secret-key";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_string(100, "value")
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(token.has_custom_claim(100));
    /// assert!(!token.has_custom_claim(999));
    /// ```
    pub fn has_custom_claim(&self, key: impl Into<MapKey>) -> bool {
        self.claims.custom.contains_key(&key.into())
    }

    /// Parse the CATU (URI) claim, if present
    ///
    /// Fails with [`Error::MalformedClaim`] if the claim is malformed, as
    /// [`Token::verify_claims`] does (see [`CatuClaim::from_cbor`]).
    pub fn catu_claim(&self) -> Result<Option<CatuClaim>, Error> {
        self.get_custom_claim(crate::constants::cat_keys::CATU)
            .map(CatuClaim::from_cbor)
            .transpose()
    }

    /// Parse the CATH (request header) claim, if present: each header name,
    /// as the claim gives it, with its matches in match type code order
    ///
    /// An empty list of matches requires only that the header be present
    /// and non-empty. Fails with [`Error::MalformedClaim`] if the claim is
    /// malformed, as [`Token::check_well_formed`] does: a claim that isn't a
    /// map of header names (RFC 9110 tokens) to match conditions, that lists
    /// a header twice (compared case-insensitively), or whose regexes or
    /// hashes the verifier refuses. Like the verifier's, its messages name the header
    /// but never quote the claim's values or patterns.
    pub fn cath_claim(&self) -> Result<Option<crate::cat_claims::cath::Headers>, Error> {
        self.get_custom_claim(crate::constants::cat_keys::CATH)
            .map(|claim| {
                crate::cat_claims::cath::parse(claim).map(|members| {
                    members
                        .into_iter()
                        .map(|member| (member.name.to_string(), member.matches))
                        .collect()
                })
            })
            .transpose()
    }

    /// Parse the MoQ Transport scope (moqt) claim, if present
    ///
    /// Relays that check many actions against a session-held token can parse
    /// this once and call [`MoqtClaim::permits`] per action. Note that this
    /// skips the time-based checks that [`Token::verify_claims`] performs.
    pub fn moqt_claim(&self) -> Result<Option<MoqtClaim>, Error> {
        self.moqt_claim_at(MoqtClaimLabels::default().moqt)
    }

    /// Parse a moqt claim stored under `label` instead of the default label
    ///
    /// Fails with [`Error::MalformedClaim`] if the claim is malformed (see
    /// [`MoqtClaim::from_cbor`]).
    pub fn moqt_claim_at(&self, label: i32) -> Result<Option<MoqtClaim>, Error> {
        self.claims
            .custom
            .get(&MapKey::from(label))
            .map(MoqtClaim::from_cbor)
            .transpose()
    }

    /// The MoQ Transport revalidation interval (moqt-reval) in seconds
    ///
    /// Returns `None` if the claim is absent or 0, meaning the token must not
    /// be revalidated. Otherwise the recipient must re-run
    /// [`Token::verify_claims`] at least this often for ongoing actions and
    /// stop them once the token is no longer acceptable. The signature check
    /// may be skipped on revalidation if the trusted keys have not changed.
    pub fn moqt_reval(&self) -> Result<Option<f64>, Error> {
        self.moqt_reval_at(MoqtClaimLabels::default().reval)
    }

    /// Read a moqt-reval claim stored under `label` instead of the default label
    ///
    /// Fails with [`Error::MalformedClaim`] if the claim isn't a finite,
    /// non-negative number.
    pub fn moqt_reval_at(&self, label: i32) -> Result<Option<f64>, Error> {
        match self.claims.custom.get(&MapKey::from(label)) {
            Some(value) => parse_moqt_reval(value),
            None => Ok(None),
        }
    }
}

/// Options for token verification
///
/// [`VerificationOptions::new`] and [`Default`] give the same options: `exp`
/// and `nbf` are checked when present, and every other check is off until
/// enabled.
///
/// This struct is `#[non_exhaustive]`: build it with
/// [`VerificationOptions::new`] and the builder methods (or assign its public
/// fields), so options can be added without a breaking change.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct VerificationOptions {
    /// Verify expiration claim
    pub verify_exp: bool,
    /// Require expiration claim. It's checked as part of the `exp` check, so
    /// it can't be set with `verify_exp` off (`Error::InvalidOptions`).
    pub require_exp: bool,
    /// Verify not before claim
    pub verify_nbf: bool,
    /// Current time (Unix seconds) for the exp and nbf checks; `None` uses the
    /// system clock
    pub now: Option<u64>,
    /// Expected issuer. A token without an `iss` claim fails with
    /// `Error::MissingClaim`, and one with a different issuer with
    /// `Error::InvalidIssuer`.
    pub expected_issuer: Option<String>,
    /// Require an `iss` claim, whether or not `expected_issuer` is set
    pub require_iss: bool,
    /// The audiences this recipient answers to. A token whose `aud` lists none
    /// of them fails with `Error::InvalidAudience`, and one without an `aud`
    /// with `Error::MissingClaim` (unless `allow_missing_aud` is set). While
    /// this is empty, a token that has an
    /// `aud` fails with `Error::UnverifiedClaim` (CTA-5007-B 4.6.2), unless
    /// `skip_audience_check` is set.
    pub expected_audiences: Vec<String>,
    /// Require an `aud` claim. A present one must still match an expected
    /// audience (or `skip_audience_check` must be set).
    pub require_aud: bool,
    /// Accept a token without an `aud` even when expected audiences are set:
    /// see [`VerificationOptions::allow_missing_aud`].
    pub allow_missing_aud: bool,
    /// Don't match the `aud` claim against this recipient. **Not CTA-5007-B
    /// conformant**: see [`VerificationOptions::skip_audience_check`].
    pub skip_audience_check: bool,
    /// Don't check the `catv` claim. **Not CTA-5007-B conformant**: see
    /// [`VerificationOptions::skip_catv_check`].
    pub skip_catv_check: bool,
    /// Restrictive claims that can't apply to this recipient: see
    /// [`VerificationOptions::not_relevant`]
    pub not_relevant: Vec<i32>,
    /// Claims this recipient supports beyond those `verify_claims` acts on,
    /// whose format is then checked: see
    /// [`VerificationOptions::supported_claims`]
    pub supported_claims: Vec<i32>,
    /// Refuse a token carrying a claim that restricts the request but isn't
    /// checked. **Stricter than CTA-5007-B allows**: see
    /// [`VerificationOptions::refuse_unchecked_claims`].
    pub refuse_unchecked_claims: bool,
    /// Verify CAT-specific URI claim (CATU) against provided URI
    pub verify_catu: bool,
    /// Verify the CATNIP claim against `client_ip` and `client_asn`
    pub verify_catnip: bool,
    /// The client's IP address, for the CATNIP check
    pub client_ip: Option<std::net::IpAddr>,
    /// The client's autonomous system number, for the CATNIP check. This
    /// crate can't look it up.
    pub client_asn: Option<u32>,
    /// Accept CATNIP full addresses and over-long prefixes. **Not
    /// CTA-5007-B conformant**: see
    /// [`VerificationOptions::allow_unencrypted_precise_catnip`].
    pub allow_unencrypted_precise_catnip: bool,
    /// URI to verify against CATU claim
    ///
    /// Remove the token itself from the URI first, if it's carried there
    /// (CTA-5007-B 4.6.10): where and under what name it travels is agreed out
    /// of band, so this library can't. The URI is normalized before matching
    /// (see [`VerificationOptions::uri`]).
    pub uri: Option<String>,
    /// The request's header field lines, as (name, value) pairs, for the
    /// CATH check; `None` if none were given (see
    /// [`VerificationOptions::request_header`])
    pub request_headers: Option<Vec<(String, String)>>,
    /// The request's TLS connection, for the CATALPN check; `None` skips it
    /// (see [`VerificationOptions::tls_alpn`])
    pub alpn: Option<crate::cat_claims::catalpn::Alpn>,
    /// The public keys of the certificates the client presented, for the
    /// CATTPK check; `None` skips it (see
    /// [`VerificationOptions::client_certificate_keys`])
    pub client_certificate_keys: Option<Vec<Vec<u8>>>,
    /// The client's ISO 3166-1 alpha-2 country, for the CATGEOISO3166 check;
    /// `None` skips it (see [`VerificationOptions::client_country`])
    pub client_country: Option<String>,
    /// The client's ISO 3166-2 region code within `client_country`, if
    /// known
    pub client_region: Option<String>,
    /// The client's geohash, for the `geohash` check; `None` derives it
    /// from `client_location`, or without that skips it (see
    /// [`VerificationOptions::client_geohash`])
    pub client_geohash: Option<String>,
    /// The client's WGS84 latitude and longitude, in decimal degrees, for
    /// the `catgeocoord` check, and the `geohash` check without
    /// `client_geohash`; `None` skips them (see
    /// [`VerificationOptions::client_location`])
    pub client_location: Option<(f64, f64)>,
    /// The client's altitude in meters, for the `catgeoalt` check; `None`
    /// skips it (see [`VerificationOptions::client_altitude`])
    pub client_altitude: Option<f64>,
    /// Accept `geohash` members longer than 4 characters. **Not CTA-5007-B
    /// conformant**: see
    /// [`VerificationOptions::allow_unencrypted_precise_geohash`].
    pub allow_unencrypted_precise_geohash: bool,
    /// Accept an unencrypted `catgeocoord` claim when it's checked. **Not
    /// CTA-5007-B conformant**: see
    /// [`VerificationOptions::allow_unencrypted_catgeocoord`].
    pub allow_unencrypted_catgeocoord: bool,
    /// Verify CAT-specific HTTP methods claim (CATM) against provided method
    pub verify_catm: bool,
    /// HTTP method to verify against CATM claim
    pub http_method: Option<String>,
    /// Verify CAT-specific replay protection (CATREPLAY)
    pub verify_catreplay: bool,
    /// Whether the token has been seen before (for replay protection)
    ///
    /// Only checked when `verify_catreplay` is set, including under
    /// `verify_moqt`.
    ///
    /// For MoQ (draft-ietf-moq-c4m-02 §3), `catreplay` 1 means single
    /// *connection* use. A relay should set this only when the token's `cti`
    /// was already accepted on a different connection. It should not set it
    /// when a later action on the same connection presents the token again.
    ///
    /// The caller decides this. Key the replay cache on the token's `cti`
    /// claim or a hash of its payload, not on the raw token or signature
    /// bytes: ES256 signatures are malleable (`(r, s)` and `(r, n - s)` both
    /// verify), and the unprotected header and CWT tag aren't signed, so one
    /// token can have several valid encodings.
    pub token_seen_before: bool,
    /// Verify CAT-specific Network Fingerprint claim (CATNETPRINT) against provided Fingerprint Type and Value
    pub verify_catnetprint: bool,
    /// Fingerprint Type to verify against CATNETPRINT claim (see also
    /// `client_fingerprints`, for several types)
    pub fingerprint_type: Option<FingerprintType>,
    /// Fingerprint Value to verify against CATNETPRINT claim
    pub fingerprint_value: Option<String>,
    /// The client's fingerprints, one per type, for the CATNETPRINT claim to
    /// pick from; empty skips them (see
    /// [`VerificationOptions::client_fingerprints`])
    pub client_fingerprints: Vec<(FingerprintType, String)>,
    /// Label under which the CATNETPRINT claim is read (default
    /// [`cat_keys::CATNETPRINT`](crate::cat_keys::CATNETPRINT), a provisional
    /// private-use key)
    pub catnetprint_label: i32,
    /// Verify MoQ Transport claims (moqt, moqt-reval) against `moqt_request`
    ///
    /// Tokens without a moqt claim are denied. Tokens with a `cnf` claim are
    /// denied unless `dpop_verified` is set, with `Error::MoqtDpopRequired`
    /// (as for every token: see [`VerificationOptions::dpop_verified`]).
    /// Tokens with `catreplay` 1
    /// but no `cti` or no `exp` are rejected, as are such tokens when
    /// `verify_catreplay` isn't set to state whether they were seen on
    /// another connection.
    pub verify_moqt: bool,
    /// MoQ request to verify against the moqt claim
    pub moqt_request: Option<MoqtRequest>,
    /// This recipient's ability to honor the moqt-reval claim
    pub moqt_revalidation: MoqtRevalidation,
    /// Labels under which the moqt and moqt-reval claims are read; they must
    /// differ when `verify_moqt` or `refuse_unchecked_claims` is set
    pub moqt_claim_labels: MoqtClaimLabels,
    /// Whether the caller has verified the proof of possession that the
    /// token's `cnf` claim requires. A token with a `cnf` is rejected unless
    /// this is `true`: see [`VerificationOptions::dpop_verified`].
    pub dpop_verified: bool,
    /// The most `catu` and `cath` regexes a token may hold: see
    /// [`VerificationOptions::max_regexes`]
    pub max_regexes: usize,
}

impl Default for VerificationOptions {
    /// Same as [`VerificationOptions::new`], so struct literals ending in
    /// `..Default::default()` keep the `exp` and `nbf` checks.
    fn default() -> Self {
        Self::new()
    }
}

impl VerificationOptions {
    /// Reject options that contradict each other
    fn validate(&self) -> Result<(), Error> {
        for &key in &self.supported_claims {
            if !SUPPORTABLE_CLAIMS.contains(&key) {
                return Err(Error::InvalidOptions(format!(
                    "supported_claims: {} can't be listed; list only claims verify_claims \
                     doesn't otherwise check ({})",
                    crate::constants::claim_name(key)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("claim {key}")),
                    SUPPORTABLE_CLAIMS
                        .iter()
                        .filter_map(|&k| crate::constants::claim_name(k))
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        if self.require_exp && !self.verify_exp {
            return Err(Error::InvalidOptions(
                "require_exp needs verify_exp, which checks exp".to_string(),
            ));
        }
        // The labels are read only under verify_moqt, or by
        // refuse_unchecked_claims without it. At one label, moqt-reval would
        // be read from the moqt claim and fail as malformed.
        if (self.verify_moqt || self.refuse_unchecked_claims)
            && self.moqt_claim_labels.moqt == self.moqt_claim_labels.reval
        {
            return Err(Error::InvalidOptions(format!(
                "moqt_claim_labels: moqt and reval must be different labels (both {})",
                self.moqt_claim_labels.moqt
            )));
        }
        if self.skip_audience_check && !self.expected_audiences.is_empty() {
            return Err(Error::InvalidOptions(
                "skip_audience_check and expected audiences can't both be set".to_string(),
            ));
        }
        if self.allow_missing_aud && self.require_aud {
            return Err(Error::InvalidOptions(
                "allow_missing_aud and require_aud can't both be set".to_string(),
            ));
        }
        let restrictive = self.restrictive_claims();
        let optional = self.optional_claims();
        for key in &self.not_relevant {
            if let Some(claim) = restrictive.iter().find(|c| c.key == *key) {
                if claim.checked {
                    return Err(Error::InvalidOptions(format!(
                        "not_relevant lists {}, but its {} was given",
                        claim.name, claim.context
                    )));
                }
                continue;
            }
            // The claims refuse_unchecked_claims refuses can be listed too,
            // but only under it: otherwise they're ignored anyway.
            match optional.iter().find(|c| c.key == *key) {
                Some(claim) if self.refuse_unchecked_claims => {
                    if let (true, Some(given)) = (claim.checked, claim.check.given()) {
                        return Err(Error::InvalidOptions(format!(
                            "not_relevant lists {}, but {given}",
                            claim.name
                        )));
                    }
                    // A claim the recipient handles applies to it, so the
                    // two lists would contradict each other.
                    if self.supported_claims.contains(key) {
                        return Err(Error::InvalidOptions(format!(
                            "not_relevant lists {}, but supported_claims does too; list a \
                             claim this recipient handles only in supported_claims",
                            claim.name
                        )));
                    }
                    // verify_moqt reads catreplay without verify_catreplay:
                    // draft-ietf-moq-c4m-02 §3 makes catreplay 1 a
                    // single-connection rule. That's the only check that
                    // reads one of these claims besides its own context and
                    // supported_claims.
                    if *key == crate::constants::cat_keys::CATREPLAY && self.verify_moqt {
                        return Err(Error::InvalidOptions(
                            "not_relevant lists catreplay, but verify_moqt reads it (under MoQ, \
                             catreplay 1 restricts the token to one connection); set \
                             verify_catreplay and token_seen_before instead"
                                .to_string(),
                        ));
                    }
                }
                _ => {
                    return Err(Error::InvalidOptions(format!(
                        "not_relevant can list only catu, catm, cath, catnip and catnetprint, \
                         and with refuse_unchecked_claims the claims it refuses ({}), not claim \
                         {key} (aud, catv and cnf have their own options)",
                        optional
                            .iter()
                            .map(|c| c.name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
            }
        }
        match (&self.client_country, &self.client_region) {
            (None, Some(_)) => {
                return Err(Error::InvalidOptions(
                    "client_region needs client_country".to_string(),
                ))
            }
            (Some(country), region) => {
                // The region goes in client_region; a subdivision code here
                // would otherwise only fail once a claim is matched.
                if country.contains('-') {
                    return Err(Error::InvalidOptions(format!(
                        "client_country: {country:?} isn't a country code; give the country \
                         alone (\"US\") and the region with client_region (\"CA\")"
                    )));
                }
                let code = match region {
                    Some(region) => format!("{country}-{region}"),
                    None => country.clone(),
                };
                crate::cat_claims::catgeoiso3166::parse_code(&code)
                    .map_err(|why| Error::InvalidOptions(format!("client_country: {why}")))?;
            }
            (None, None) => {}
        }
        if let Some(geohash) = &self.client_geohash {
            crate::cat_claims::geohash::check_hash(geohash)
                .map_err(|why| Error::InvalidOptions(format!("client_geohash: {why}")))?;
        }
        for (i, key) in self.client_certificate_keys.iter().flatten().enumerate() {
            crate::cat_claims::cattpk::check_key(key).map_err(|why| {
                Error::InvalidOptions(format!(
                    "client_certificate_keys: key {i} isn't a DER SubjectPublicKeyInfo ({why}); \
                     pass each certificate's subjectPublicKeyInfo, not the certificate"
                ))
            })?;
        }
        if let Some((latitude, longitude)) = self.client_location {
            if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
                return Err(Error::InvalidOptions(format!(
                    "client_location: ({latitude}, {longitude}) isn't a latitude from -90 to 90 \
                     and a longitude from -180 to 180"
                )));
            }
        }
        if let Some(altitude) = self.client_altitude {
            if !altitude.is_finite() {
                return Err(Error::InvalidOptions(format!(
                    "client_altitude: {altitude} isn't a finite number of meters"
                )));
            }
        }
        if !self.client_fingerprints.is_empty() {
            // One or the other: which would the claim be checked against?
            if self.fingerprint_type.is_some() || self.fingerprint_value.is_some() {
                return Err(Error::InvalidOptions(
                    "client_fingerprints and fingerprint_type or fingerprint_value can't both \
                     be set"
                        .to_string(),
                ));
            }
            for (i, (kind, _)) in self.client_fingerprints.iter().enumerate() {
                if self.client_fingerprints[..i].iter().any(|(k, _)| k == kind) {
                    return Err(Error::InvalidOptions(format!(
                        "client_fingerprints: {kind} is given more than once"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The restrictive CAT claims, and whether each will be checked
    pub(crate) fn restrictive_claims(&self) -> [RestrictiveClaim; 5] {
        use crate::constants::cat_keys;
        [
            RestrictiveClaim {
                key: cat_keys::CATU,
                label: cat_keys::CATU,
                name: const { claim_name(cat_keys::CATU) },
                restricts: "the request URI",
                context: "uri",
                checked: self.verify_catu || self.uri.is_some(),
                exempt: false,
            },
            RestrictiveClaim {
                key: cat_keys::CATM,
                label: cat_keys::CATM,
                name: const { claim_name(cat_keys::CATM) },
                restricts: "the HTTP method",
                context: "http_method",
                checked: self.verify_catm || self.http_method.is_some(),
                // A MoQ action has no HTTP method (WebTransport's is always
                // CONNECT), so catm doesn't apply to it.
                exempt: self.verify_moqt,
            },
            RestrictiveClaim {
                key: cat_keys::CATH,
                label: cat_keys::CATH,
                name: const { claim_name(cat_keys::CATH) },
                restricts: "the request headers",
                context: "request_headers",
                checked: self.request_headers.is_some(),
                // Not exempt under MoQ: a WebTransport session starts with
                // an HTTP request that has headers. Over native QUIC there
                // are none, and the relay lists cath in not_relevant.
                exempt: false,
            },
            RestrictiveClaim {
                key: cat_keys::CATNIP,
                label: cat_keys::CATNIP,
                name: const { claim_name(cat_keys::CATNIP) },
                restricts: "the client's network",
                context: "client_ip or client_asn",
                checked: self.verify_catnip
                    || self.client_ip.is_some()
                    || self.client_asn.is_some(),
                exempt: false,
            },
            RestrictiveClaim {
                key: cat_keys::CATNETPRINT,
                label: self.catnetprint_label,
                name: const { claim_name(cat_keys::CATNETPRINT) },
                restricts: "the client's network fingerprint",
                context: "client_fingerprints (or fingerprint_type and fingerprint_value)",
                checked: self.verify_catnetprint
                    || !self.client_fingerprints.is_empty()
                    || (self.fingerprint_type.is_some() && self.fingerprint_value.is_some()),
                exempt: false,
            },
        ]
    }

    /// The claims that restrict the request but that `verify_claims` checks
    /// only with their context, or never (`catpor`), and whether each will
    /// be checked: those [`VerificationOptions::refuse_unchecked_claims`]
    /// refuses when unchecked
    pub(crate) fn optional_claims(&self) -> [OptionalClaim; 10] {
        use crate::constants::{cat_keys, moqt_keys};
        let moqt = Check::Flag("verify_moqt");
        [
            OptionalClaim {
                key: cat_keys::CATALPN,
                label: cat_keys::CATALPN,
                name: const { claim_name(cat_keys::CATALPN) },
                asserts: "restricts the TLS ALPN",
                check: Check::Context("tls_alpn, tls_alpn_unknown or not_over_tls"),
                checked: self.alpn.is_some(),
            },
            OptionalClaim {
                key: cat_keys::CATTPK,
                label: cat_keys::CATTPK,
                name: const { claim_name(cat_keys::CATTPK) },
                asserts: "restricts the client's TLS certificate",
                check: Check::Context("client_certificate_keys"),
                checked: self.client_certificate_keys.is_some(),
            },
            OptionalClaim {
                key: cat_keys::CATGEOISO3166,
                label: cat_keys::CATGEOISO3166,
                name: const { claim_name(cat_keys::CATGEOISO3166) },
                asserts: "restricts the client's country",
                check: Check::Context("client_country"),
                checked: self.client_country.is_some(),
            },
            OptionalClaim {
                key: cat_keys::GEOHASH,
                label: cat_keys::GEOHASH,
                name: const { claim_name(cat_keys::GEOHASH) },
                asserts: "restricts the client's location",
                check: Check::Context("client_geohash or client_location"),
                checked: self.client_geohash.is_some() || self.client_location.is_some(),
            },
            OptionalClaim {
                key: cat_keys::CATGEOCOORD,
                label: cat_keys::CATGEOCOORD,
                name: const { claim_name(cat_keys::CATGEOCOORD) },
                asserts: "restricts the client's location",
                check: Check::Context("client_location"),
                checked: self.client_location.is_some(),
            },
            OptionalClaim {
                key: cat_keys::CATGEOALT,
                label: cat_keys::CATGEOALT,
                name: const { claim_name(cat_keys::CATGEOALT) },
                asserts: "restricts the client's altitude",
                check: Check::Context("client_altitude"),
                checked: self.client_altitude.is_some(),
            },
            OptionalClaim {
                key: cat_keys::CATREPLAY,
                label: cat_keys::CATREPLAY,
                name: const { claim_name(cat_keys::CATREPLAY) },
                asserts: "restricts its reuse",
                check: Check::Flag("verify_catreplay"),
                checked: self.verify_catreplay,
            },
            OptionalClaim {
                key: moqt_keys::MOQT,
                label: self.moqt_claim_labels.moqt,
                name: const { claim_name(moqt_keys::MOQT) },
                asserts: "restricts MoQ actions",
                check: moqt,
                checked: self.verify_moqt,
            },
            OptionalClaim {
                key: moqt_keys::MOQT_REVAL,
                label: self.moqt_claim_labels.reval,
                name: const { claim_name(moqt_keys::MOQT_REVAL) },
                asserts: "asks to be revalidated",
                check: moqt,
                checked: self.verify_moqt,
            },
            OptionalClaim {
                key: cat_keys::CATPOR,
                label: cat_keys::CATPOR,
                name: const { claim_name(cat_keys::CATPOR) },
                asserts: "asks to be rejected at random",
                check: Check::Never,
                checked: false,
            },
        ]
    }

    /// Whether `refuse_unchecked_claims` reads `claim`: it's set, the claim
    /// isn't checked, and the recipient hasn't declared it not relevant or
    /// supported
    fn refuses_unchecked(&self, claim: &OptionalClaim) -> bool {
        self.refuse_unchecked_claims
            && !claim.checked
            && !self.not_relevant.contains(&claim.key)
            && !self.supported_claims.contains(&claim.key)
    }

    /// Create new default verification options: `exp` and `nbf` are checked
    /// when present, and every other check is off
    pub fn new() -> Self {
        Self {
            verify_exp: true,
            require_exp: false,
            verify_nbf: true,
            now: None,
            expected_issuer: None,
            require_iss: false,
            expected_audiences: Vec::new(),
            require_aud: false,
            allow_missing_aud: false,
            skip_audience_check: false,
            skip_catv_check: false,
            not_relevant: Vec::new(),
            supported_claims: Vec::new(),
            refuse_unchecked_claims: false,
            verify_catu: false,
            verify_catnip: false,
            client_ip: None,
            client_asn: None,
            allow_unencrypted_precise_catnip: false,
            uri: None,
            request_headers: None,
            alpn: None,
            client_certificate_keys: None,
            client_country: None,
            client_region: None,
            client_geohash: None,
            client_location: None,
            client_altitude: None,
            allow_unencrypted_precise_geohash: false,
            allow_unencrypted_catgeocoord: false,
            verify_catm: false,
            http_method: None,
            verify_catreplay: false,
            token_seen_before: false,
            verify_catnetprint: false,
            catnetprint_label: crate::constants::cat_keys::CATNETPRINT,
            fingerprint_type: None,
            fingerprint_value: None,
            client_fingerprints: Vec::new(),
            verify_moqt: false,
            moqt_request: None,
            moqt_revalidation: MoqtRevalidation::Unsupported,
            moqt_claim_labels: MoqtClaimLabels::default(),
            dpop_verified: false,
            max_regexes: DEFAULT_MAX_REGEXES,
        }
    }

    /// Set whether to verify expiration
    ///
    /// Turning this off while [`VerificationOptions::require_exp`] is set is
    /// rejected with `Error::InvalidOptions`: the requirement is checked as
    /// part of the `exp` check.
    pub fn verify_exp(mut self, verify: bool) -> Self {
        self.verify_exp = verify;
        self
    }

    /// Set whether to require an `exp` claim
    ///
    /// It needs [`VerificationOptions::verify_exp`] (on by default), which
    /// checks `exp`: setting it with `verify_exp` off is rejected with
    /// `Error::InvalidOptions`, rather than silently ignored.
    pub fn require_exp(mut self, require: bool) -> Self {
        self.require_exp = require;
        self
    }

    /// Set whether to verify not before
    pub fn verify_nbf(mut self, verify: bool) -> Self {
        self.verify_nbf = verify;
        self
    }

    /// Set the current time (Unix seconds) used for the exp and nbf checks
    ///
    /// By default [`Token::verify_claims`] reads the system clock. Set this to
    /// use an injected clock instead, for example in deterministic simulation
    /// or tests, or when the caller already holds a trusted time source.
    ///
    /// There is deliberately no clock-skew leeway: CTA-5007-B §4.6.3 and
    /// §4.6.4 forbid recipients from allowing it, so issuers build any margin
    /// into `exp` and `nbf` themselves.
    pub fn now(mut self, timestamp: u64) -> Self {
        self.now = Some(timestamp);
        self
    }

    /// Set the expected issuer. Tokens without an `iss` claim are rejected.
    ///
    /// CTA-5007-B 4.6.1 requires recipients to reject a token that isn't
    /// signed by an issuer they accept, with a key associated with that
    /// issuer. This library verifies the signature with whatever key the
    /// caller passes to [`Token::verify_with_key`] and compares `iss` only
    /// when this is set, so binding issuers to keys is the caller's job:
    /// select the key by issuer (or by key ID, for keys that belong to one
    /// issuer). If a key is shared by more than one issuer, or you choose it
    /// by key ID alone, set the expected issuer so that a token from another
    /// issuer using that key is rejected.
    pub fn expected_issuer<S: Into<String>>(mut self, issuer: S) -> Self {
        self.expected_issuer = Some(issuer.into());
        self
    }

    /// Set whether to require an `iss` claim, even without an expected issuer
    pub fn require_iss(mut self, require: bool) -> Self {
        self.require_iss = require;
        self
    }

    /// Add an audience this recipient answers to. Tokens whose `aud` lists
    /// none of the expected audiences are rejected, as are tokens without an
    /// `aud` (unless [`VerificationOptions::allow_missing_aud`] is set). Call
    /// it again, or use [`VerificationOptions::expected_audiences`],
    /// for a recipient with several names.
    pub fn expected_audience<S: Into<String>>(mut self, audience: S) -> Self {
        self.expected_audiences.push(audience.into());
        self
    }

    /// Add several audiences this recipient answers to (see
    /// [`VerificationOptions::expected_audience`]).
    pub fn expected_audiences<I, S>(mut self, audiences: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.expected_audiences
            .extend(audiences.into_iter().map(Into::into));
        self
    }

    /// Set whether to require an `aud` claim, even without an expected audience
    pub fn require_aud(mut self, require: bool) -> Self {
        self.require_aud = require;
        self
    }

    /// Accept a token without an `aud` claim, even when expected audiences
    /// are set. A present `aud` must still list one of them.
    ///
    /// CTA-5007-B 4.6.2 constrains only a present `aud` ("The recipient MUST
    /// identify with one of the entities listed as a potential recipient of
    /// the claim set"), so this is conformant. It's off by default because a
    /// token without an `aud` names no recipient: where several recipients
    /// share a key, each of them accepts it. Set it only where the issuer
    /// either always sets `aud` or means such tokens for every recipient.
    ///
    /// It changes nothing when no audience is expected, since a token without
    /// an `aud` is then accepted anyway. Setting it together with
    /// [`VerificationOptions::require_aud`] is rejected as contradictory,
    /// with `Error::InvalidOptions`.
    ///
    /// ```
    /// use common_access_token::{Algorithm, RegisteredClaims, TokenBuilder, VerificationOptions};
    ///
    /// let key = b"an-hmac-key";
    /// let sign = |claims| {
    ///     TokenBuilder::new()
    ///         .algorithm(Algorithm::HmacSha256)
    ///         .registered_claims(claims)
    ///         .sign(key)
    ///         .unwrap()
    /// };
    /// let options = VerificationOptions::new()
    ///     .expected_audience("cdn.example.com")
    ///     .allow_missing_aud(true);
    ///
    /// // No aud: accepted.
    /// sign(RegisteredClaims::new()).verify_claims(&options).unwrap();
    /// // A present aud must still name this recipient.
    /// assert!(sign(RegisteredClaims::new().with_audience("other.example.com"))
    ///     .verify_claims(&options)
    ///     .is_err());
    /// ```
    pub fn allow_missing_aud(mut self, allow: bool) -> Self {
        self.allow_missing_aud = allow;
        self
    }

    /// Accept a token's `aud` without matching it against this recipient.
    ///
    /// **This is not CTA-5007-B conformant.** 4.6.2 requires every recipient
    /// to support `aud` and to identify with one of its entries, so by
    /// default a token with an `aud` is rejected unless an expected audience
    /// matches. Skipping the check accepts tokens issued for other recipients.
    /// Use it only where the issuer and the recipient have agreed, out of
    /// band, that `aud` isn't enforced (CTA-5007-B Annex C.2 has recipients
    /// publish the claims they support), and prefer
    /// [`VerificationOptions::expected_audiences`] where the recipient's names
    /// are known.
    ///
    /// The `aud` value is still validated when the token is decoded, and
    /// [`VerificationOptions::require_aud`] still requires it to be present.
    /// Setting this together with an expected audience is rejected as
    /// contradictory, with `Error::InvalidOptions`.
    pub fn skip_audience_check(mut self, skip: bool) -> Self {
        self.skip_audience_check = skip;
        self
    }

    /// Accept a token whatever its `catv` claim holds.
    ///
    /// **This is not CTA-5007-B conformant.** 4.6.8 says "A recipient MUST
    /// reject a token with an unsupported version number", so by default
    /// `verify_claims` rejects a `catv` other than the unsigned integer 1: a
    /// different version fails with `Error::UnsupportedVersion`, and a value
    /// of another type with `Error::MalformedClaim`. A token without
    /// `catv` is version 1 and is accepted either way.
    ///
    /// With this set, `catv` is ignored entirely, and the token's other
    /// claims are still checked as version 1 defines them. Use it only for
    /// issuers that are known to emit a `catv` other than 1 for tokens that
    /// otherwise follow version 1.
    pub fn skip_catv_check(mut self, skip: bool) -> Self {
        self.skip_catv_check = skip;
        self
    }

    /// Declare restrictive claims that can't apply to this recipient, by
    /// claim key, so tokens carrying them aren't rejected for want of
    /// context.
    ///
    /// By default, a token with a `catu`, `catm`, `cath`, `catnip` or
    /// `catnetprint` claim fails `verify_claims` with `Error::UnverifiedClaim`
    /// unless the context to check it is given (`uri`, `http_method`,
    /// `request_header`, `client_ip` or `client_asn`, `client_fingerprints`
    /// or `fingerprint_type` and `fingerprint_value`).
    /// CTA-5007-B 4.3.1.2 accepts a claim only if what it asserts is "true or
    /// not relevant to the recipient", and this crate can't see the request.
    /// List a claim here only where it genuinely can't apply, such as `catu`
    /// at a recipient that has no request URI. Listing one that does apply is
    /// not CTA-5007-B conformant: it accepts tokens the issuer restricted.
    ///
    /// Under [`VerificationOptions::verify_moqt`], `catm` is treated as not
    /// relevant without being listed, since a MoQ action has no HTTP method.
    /// `cath` isn't: pass the headers of the request that opened a
    /// WebTransport session, or list it here over native QUIC, which has
    /// none.
    ///
    /// Only those five claims can be listed (`aud`, `catv` and `cnf` have
    /// their own options), and a claim can't be listed while its context is
    /// given: either is rejected with `Error::InvalidOptions`. With
    /// [`VerificationOptions::refuse_unchecked_claims`], the claims it
    /// refuses (`catalpn`, `catpor` and the others) can be listed too, on
    /// the same terms, but not one also listed in
    /// [`VerificationOptions::supported_claims`], nor `catreplay` under
    /// `verify_moqt`, which reads it.
    pub fn not_relevant(mut self, claim_keys: impl IntoIterator<Item = i32>) -> Self {
        self.not_relevant.extend(claim_keys);
        self
    }

    /// Declare claims this recipient supports, beyond those `verify_claims`
    /// acts on, so a malformed one rejects the token
    ///
    /// CTA-5007-B 4.5 has a recipient ignore a claim it doesn't support "as
    /// though the claim were not present", so by default `verify_claims` and
    /// [`Token::check_well_formed`] don't look at claims they don't act on.
    /// A recipient that does support one, handling it itself (renewing a
    /// token from `catr`, building the response `catif` asks for, applying
    /// `catpor`), lists it here; a token whose copy is malformed then fails
    /// with `Error::MalformedClaim`, as 4.3.1.2 requires of a claim whose
    /// syntactic requirements aren't met.
    ///
    /// The claims that can be listed, by key ([`cat_keys`](crate::cat_keys)):
    /// `catr`, `catif`, `catifdata`, `catpor`, `cattpk`, `catgeocoord`,
    /// `catgeoalt`, and `catalpn`, `catgeoiso3166`, `geohash` and
    /// `catreplay`, which are otherwise read only with their context. Each is
    /// checked as its builder checks it, except:
    ///
    /// - `catifdata` may be outside a `catif` claim, a rule for issuers only
    ///   (it's in the token the recipient issues in response to one);
    /// - `catr` is checked only against 4.9.2's CDDL: parameters that don't
    ///   suit the renewal type, or names and parameters unsafe to send, mean
    ///   the token isn't renewed, not that it's invalid;
    /// - `geohash` is checked as verifiers check it, with
    ///   [`VerificationOptions::allow_unencrypted_precise_geohash`];
    /// - `catgeocoord`, `catgeoalt` and `geohash` with a CRS wrapper (tag 279)
    ///   are rejected: this crate supports only WGS84, and 4.6.15-4.6.17
    ///   have a recipient reject other coordinate systems;
    /// - a listed `catgeocoord` is rejected, as 4.6.15 requires of a
    ///   recipient, because this crate's tokens aren't encrypted, unless
    ///   [`VerificationOptions::allow_unencrypted_catgeocoord`] is set.
    ///
    /// A `catif` claim's token templates are checked with the signing rules,
    /// as the recipient would sign them, so a template the builder refuses
    /// (a precise `catnip`, a `catgeocoord`) fails here too.
    ///
    /// Any other claim is rejected with `Error::InvalidOptions`: the others
    /// are checked whenever `verify_claims` reads them, or aren't CAT claims.
    ///
    /// Under [`VerificationOptions::refuse_unchecked_claims`], a listed
    /// claim counts as handled by the recipient, so it isn't refused for
    /// want of context.
    ///
    /// ```
    /// use common_access_token::{
    ///     cat_keys, Algorithm, CborValue, Error, TokenBuilder, VerificationOptions,
    /// };
    ///
    /// // A catr claim that isn't a renewal map
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATR, CborValue::Integer(0))
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// // Ignored by default, as an unsupported claim
    /// token.verify_claims(&VerificationOptions::new()).unwrap();
    /// // Rejected by a recipient that supports catr
    /// let renewing = VerificationOptions::new().supported_claims([cat_keys::CATR]);
    /// assert!(matches!(
    ///     token.verify_claims(&renewing),
    ///     Err(Error::MalformedClaim { claim, .. }) if claim == "catr"
    /// ));
    /// ```
    pub fn supported_claims(mut self, claim_keys: impl IntoIterator<Item = i32>) -> Self {
        self.supported_claims.extend(claim_keys);
        self
    }

    /// Refuse a token carrying a claim that restricts the request but that
    /// this verification doesn't check (default `false`)
    ///
    /// By default, the claims recipients MAY support are checked when their
    /// context is given and otherwise ignored, as CTA-5007-B 4.3.1.5 allows,
    /// and `catpor` (4.6.7), which this crate never applies, is ignored. A
    /// recipient that must not accept a restriction it can't enforce sets
    /// this. A token carrying one of these claims, unchecked, then fails
    /// with `Error::UnverifiedClaim`, naming the claim and the option that
    /// checks it:
    ///
    /// | Claim | Checked with |
    /// |---|---|
    /// | `catalpn` (4.6.12) | [`tls_alpn`](VerificationOptions::tls_alpn), `tls_alpn_unknown` or `not_over_tls` |
    /// | `cattpk` (4.6.18) | [`client_certificate_keys`](VerificationOptions::client_certificate_keys) |
    /// | `catgeoiso3166` (4.6.14) | [`client_country`](VerificationOptions::client_country) |
    /// | `geohash` (4.6.16) | [`client_geohash`](VerificationOptions::client_geohash) or [`client_location`](VerificationOptions::client_location) |
    /// | `catgeocoord` (4.6.15) | [`client_location`](VerificationOptions::client_location) |
    /// | `catgeoalt` (4.6.17) | [`client_altitude`](VerificationOptions::client_altitude) |
    /// | `catreplay` (4.6.6) 1 or 2 | [`verify_catreplay`](VerificationOptions::verify_catreplay); `catreplay` 0 permits replay, restricting nothing, so it isn't refused |
    /// | `moqt`, `moqt-reval` | [`verify_moqt`](VerificationOptions::verify_moqt), read under [`moqt_claim_labels`](VerificationOptions::moqt_claim_labels) |
    /// | `catpor` (4.6.7) | nothing: this crate doesn't apply it |
    ///
    /// Two options exempt a claim, by key:
    ///
    /// - [`not_relevant`](VerificationOptions::not_relevant), for a claim
    ///   that can't apply to this recipient, as for `catu`: it isn't read or
    ///   refused. Listing one whose context is given is
    ///   `Error::InvalidOptions`, as is listing one of these claims without
    ///   this option, which ignores them anyway, and listing `catreplay`
    ///   under `verify_moqt`, which reads it: under MoQ, `catreplay` 1
    ///   restricts the token to one connection.
    /// - [`supported_claims`](VerificationOptions::supported_claims), for a
    ///   claim the recipient handles itself, such as `catpor`: it isn't
    ///   refused, and its format is checked. `moqt` and `moqt-reval` can't
    ///   be listed there.
    ///
    /// A claim in both lists is `Error::InvalidOptions`: one the recipient
    /// handles applies to it.
    ///
    /// Without `verify_moqt`, `moqt` and `moqt-reval` are looked for under
    /// [`moqt_claim_labels`](VerificationOptions::moqt_claim_labels) too, so
    /// equal labels are `Error::InvalidOptions` under this option, as under
    /// `verify_moqt`.
    ///
    /// These are still ignored, as by default:
    ///
    /// - `catr` (4.9.2) and `catifdata` (4.7.3), which carry information for
    ///   renewing a token or answering a `catif` claim, and restrict nothing;
    /// - `catif` (4.9.1), which changes only how a rejected token is
    ///   answered, so ignoring it never lets a request through;
    /// - `catm` under `verify_moqt`, which doesn't apply to a MoQ action (see
    ///   [`not_relevant`](VerificationOptions::not_relevant));
    /// - claim keys this crate doesn't know, such as private or future
    ///   claims, which a recipient ignores when it doesn't understand them
    ///   (RFC 8392, CTA-5007-B 4.5). This crate can't tell which of them
    ///   restrict the request.
    ///
    /// Claims with checks of their own (`aud`, `catv`, `cnf`, `exp`, `nbf`)
    /// keep them, opt-outs included: this doesn't override
    /// `skip_audience_check` or `verify_exp(false)`, for example.
    ///
    /// Before a claim is refused, its shape is checked, as
    /// `supported_claims` checks it (`moqt` and `moqt-reval` as
    /// `verify_moqt` reads them), so a malformed one is
    /// `Error::MalformedClaim` rather than `Error::UnverifiedClaim`, as for
    /// the restrictive claims. That includes `catreplay` outside 0 to 2, a
    /// `geohash` longer than 4 characters without
    /// [`allow_unencrypted_precise_geohash`](VerificationOptions::allow_unencrypted_precise_geohash),
    /// and any `catgeocoord` without
    /// [`allow_unencrypted_catgeocoord`](VerificationOptions::allow_unencrypted_catgeocoord),
    /// since this crate's tokens aren't encrypted (4.6.15).
    /// [`Token::check_well_formed`] checks the same shapes under this
    /// option, so it still reports only malformed tokens, and once it
    /// passes, a refusal here is `Error::UnverifiedClaim`.
    ///
    /// **Stricter than CTA-5007-B allows, never looser.** 4.3.1.5 has a
    /// recipient ignore a claim it doesn't support, and this refuses it
    /// instead, so conformant tokens may be refused. It never accepts a
    /// token the default options would refuse: it only adds rejections,
    /// and changes no other check.
    ///
    /// ```
    /// use common_access_token::{
    ///     cat_keys, catalpn, Algorithm, Error, TokenBuilder, VerificationOptions,
    /// };
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATALPN, catalpn::create(["h2"]).unwrap())
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// // Ignored by default without the ALPN, as recipients MAY support it
    /// token.verify_claims(&VerificationOptions::new()).unwrap();
    /// // Refused in strict mode, unless the ALPN is given
    /// let strict = VerificationOptions::new().refuse_unchecked_claims(true);
    /// assert!(matches!(
    ///     token.verify_claims(&strict),
    ///     Err(Error::UnverifiedClaim(m)) if m.starts_with("catalpn")
    /// ));
    /// token.verify_claims(&strict.tls_alpn("h2")).unwrap();
    /// ```
    pub fn refuse_unchecked_claims(mut self, refuse: bool) -> Self {
        self.refuse_unchecked_claims = refuse;
        self
    }

    /// Set whether to verify the CATNIP claim (CTA-5007-B 4.6.9)
    ///
    /// The token is accepted if `client_ip` is in one of its IP prefixes or
    /// `client_asn` is one of its ASNs, and rejected with
    /// `Error::InvalidNetworkClaim` otherwise. Pass at least one of them. If
    /// the client matches nothing checked, but the claim lists ASNs and no
    /// `client_asn` was given (or prefixes and no `client_ip`), it's rejected
    /// with `Error::UnverifiedClaim`, as is a check with neither given. The
    /// claim must follow CTA-5007-B: full addresses, IPv4 prefixes longer
    /// than /24 and IPv6 prefixes longer than /56 make the token invalid, as
    /// do ASN ranges and ASN 0 (`Error::MalformedClaim`, see
    /// [`catnip::parse_strict`](crate::cat_claims::catnip::parse_strict)).
    pub fn verify_catnip(mut self, verify: bool) -> Self {
        self.verify_catnip = verify;
        self
    }

    /// Set the client's IP address for the CATNIP check
    pub fn client_ip(mut self, ip: std::net::IpAddr) -> Self {
        self.client_ip = Some(ip);
        self
    }

    /// Set the client's autonomous system number for the CATNIP check
    pub fn client_asn(mut self, asn: u32) -> Self {
        self.client_asn = Some(asn);
        self
    }

    /// Accept CATNIP entries that are a full IP address, or a prefix longer
    /// than /24 (IPv4) or /56 (IPv6), and match them normally.
    ///
    /// **This is not CTA-5007-B conformant.** 4.6.9 says such entries make
    /// the request invalid in an unencrypted token, which keeps precise
    /// client addresses out of tokens that often travel in URLs and logs;
    /// this crate has no encrypted CWTs, so by default they're rejected with
    /// `Error::MalformedClaim`. They only narrow which clients the token
    /// allows, so accepting them doesn't widen access. Use this for
    /// deployments that bind tokens to an exact client address, or for
    /// draft-ietf-moq-c4m-02's example tokens, which list a full address.
    /// ASN ranges and ASN 0 are still rejected.
    pub fn allow_unencrypted_precise_catnip(mut self, allow: bool) -> Self {
        self.allow_unencrypted_precise_catnip = allow;
        self
    }

    /// Set whether to verify CAT-specific URI claim (CATU)
    pub fn verify_catu(mut self, verify: bool) -> Self {
        self.verify_catu = verify;
        self
    }

    /// Set URI to verify against CATU claim
    ///
    /// Pass the request URI with the token removed, if the token travels in
    /// it (CTA-5007-B 4.6.10 requires the removal before matching). The URI
    /// is then normalized as the spec requires (RFC 9110 4.2.3, RFC 3986
    /// 6.2.2-6.2.3): scheme and host lowercased, default ports dropped, dot
    /// segments removed, percent-encoded unreserved characters decoded and
    /// other escapes uppercased. Matching is case-sensitive after that.
    pub fn uri<S: Into<String>>(mut self, uri: S) -> Self {
        self.uri = Some(uri.into());
        self
    }

    /// Add one of the request's header field lines, for the CATH check
    /// (CTA-5007-B 4.6.13)
    ///
    /// Call it once per field line; giving any header, or calling
    /// [`VerificationOptions::request_headers`], tells the verifier it has
    /// the request's headers, so a `cath` claim is checked rather than
    /// failing closed. Names are compared case-insensitively. Field lines
    /// with the same name are combined as RFC 9110 5.3 describes, joined with
    /// `", "` in the order given, except `Cookie`, whose lines are joined
    /// with `"; "` (RFC 9113 8.2.3, RFC 9114 4.2.1). Leading and trailing
    /// spaces and tabs are trimmed from each value. Empty lines aren't
    /// dropped: lines `a`, `` and `b` combine to `a, , b`.
    ///
    /// A `cath` member fails for a header that's missing, or whose combined
    /// value is empty. If any line of a header isn't valid UTF-8, leave out
    /// every line with that name (compared ignoring case), rather than
    /// converting it lossily or dropping only that line, which would match
    /// against part of the value: the header then counts as missing, so a
    /// member for it fails closed.
    ///
    /// A request that has no headers is still context: pass it with an empty
    /// [`VerificationOptions::request_headers`]. Only where there's no HTTP
    /// request at all (MoQ over native QUIC, say) does `cath` not apply, and
    /// belong in [`VerificationOptions::not_relevant`].
    pub fn request_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.request_headers
            .get_or_insert_with(Vec::new)
            .push((name.into(), value.into()));
        self
    }

    /// Add the request's header field lines, for the CATH check: see
    /// [`VerificationOptions::request_header`]
    ///
    /// Calling this with no headers still says the request has none, so a
    /// `cath` claim is checked (and fails, as every member needs its header).
    pub fn request_headers<N: Into<String>, V: Into<String>>(
        mut self,
        headers: impl IntoIterator<Item = (N, V)>,
    ) -> Self {
        self.request_headers
            .get_or_insert_with(Vec::new)
            .extend(headers.into_iter().map(|(n, v)| (n.into(), v.into())));
        self
    }

    /// Check the CATALPN claim (CTA-5007-B 4.6.12) against the request's
    /// TLS ALPN protocol ID, compared byte for byte
    ///
    /// Recipients MAY support `catalpn`, so it's checked only when this, or
    /// [`VerificationOptions::tls_alpn_unknown`] or
    /// [`VerificationOptions::not_over_tls`], is given; otherwise it's
    /// ignored. Once given, a token whose claim doesn't list the ALPN is
    /// rejected with `Error::InvalidAlpnClaim`, and a malformed claim with
    /// `Error::MalformedClaim`.
    pub fn tls_alpn(mut self, protocol_id: impl Into<Vec<u8>>) -> Self {
        self.alpn = Some(crate::cat_claims::catalpn::Alpn::Protocol(
            protocol_id.into(),
        ));
        self
    }

    /// The request is over TLS, but its ALPN isn't known: a token with a
    /// `catalpn` claim is rejected, as 4.6.12 requires
    pub fn tls_alpn_unknown(mut self) -> Self {
        self.alpn = Some(crate::cat_claims::catalpn::Alpn::Unknown);
        self
    }

    /// The request isn't over TLS: a token with a `catalpn` claim is
    /// rejected, as 4.6.12 requires
    ///
    /// It doesn't affect `cattpk`: for that, pass no keys to
    /// [`VerificationOptions::client_certificate_keys`].
    pub fn not_over_tls(mut self) -> Self {
        self.alpn = Some(crate::cat_claims::catalpn::Alpn::NotTls);
        self
    }

    /// Check the CATTPK claim (CTA-5007-B 4.6.18) against the public keys of
    /// the certificates in the client's TLS or QUIC certificate chain, each a
    /// DER SubjectPublicKeyInfo (RFC 5280 4.1.2.7)
    ///
    /// Recipients MAY support `cattpk`, so it's checked only when this is
    /// given; otherwise it's ignored. Once given, a token whose claim isn't
    /// one of `keys` is rejected with `Error::InvalidTlsKeyClaim`, as is
    /// every `cattpk` token when `keys` is empty: pass none for a client that
    /// presented no certificate or a request that isn't over TLS. Keys are
    /// compared byte for byte, so pass each certificate's
    /// `subjectPublicKeyInfo` exactly as encoded in it. This crate doesn't
    /// parse certificates or validate the chain: authenticate the client
    /// first, as the TLS stack does when it requests a client certificate.
    /// A key that isn't a DER SubjectPublicKeyInfo is
    /// `Error::InvalidOptions`, and a malformed claim
    /// `Error::MalformedClaim`.
    ///
    /// ```
    /// use common_access_token::{cat_keys, cattpk, Algorithm, Error, TokenBuilder, VerificationOptions};
    /// # use p256::pkcs8::EncodePublicKey;
    /// # let spki = |seed: u8| {
    /// #     p256::SecretKey::from_slice(&[seed; 32]).unwrap().public_key()
    /// #         .to_public_key_der().unwrap().as_bytes().to_vec()
    /// # };
    /// let (client_key, other_key) = (spki(1), spki(2));
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATTPK, cattpk::create(&client_key).unwrap())
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// let presented = |keys: Vec<Vec<u8>>| {
    ///     token.verify_claims(&VerificationOptions::new().client_certificate_keys(keys))
    /// };
    /// // The leaf, then an intermediate
    /// presented(vec![client_key.clone(), other_key.clone()]).unwrap();
    /// assert!(matches!(presented(vec![other_key]), Err(Error::InvalidTlsKeyClaim(_))));
    /// assert!(matches!(presented(vec![]), Err(Error::InvalidTlsKeyClaim(_))));
    /// ```
    pub fn client_certificate_keys<K: Into<Vec<u8>>>(
        mut self,
        keys: impl IntoIterator<Item = K>,
    ) -> Self {
        self.client_certificate_keys = Some(keys.into_iter().map(Into::into).collect());
        self
    }

    /// Check the CATGEOISO3166 claim (CTA-5007-B 4.6.14) against the
    /// client's ISO 3166-1 alpha-2 country, such as `US`
    ///
    /// Recipients MAY support `catgeoiso3166`, so it's checked only when
    /// this is given; otherwise it's ignored. A code in the claim without a
    /// region matches any client in that country; one with a region (`US-CA`)
    /// needs [`VerificationOptions::client_region`] to name that region.
    /// Codes compare case-insensitively, and a claim with an invalid code
    /// makes the token invalid (`Error::MalformedClaim`). A client the claim
    /// doesn't list fails with `Error::InvalidGeoClaim`. How the client's
    /// location is determined is up to the recipient.
    pub fn client_country(mut self, country: impl Into<String>) -> Self {
        self.client_country = Some(country.into());
        self
    }

    /// The client's ISO 3166-2 region within
    /// [`VerificationOptions::client_country`], without the country prefix
    /// (`CA` for California)
    pub fn client_region(mut self, region: impl Into<String>) -> Self {
        self.client_region = Some(region.into());
        self
    }

    /// Check the `geohash` claim (CTA-5007-B 4.6.16, CTA-5009-A 14) against
    /// the client's geohash
    ///
    /// Recipients MAY support `geohash`, so it's checked only when this is
    /// given; otherwise it's ignored. The client matches a geohash in the
    /// claim that its own starts with, ignoring case, so pass one at least
    /// as precise as the claim's. A claim with a geohash longer than 4
    /// characters is rejected, as these tokens are unencrypted, and so is
    /// one in a coordinate system other than WGS84 (a CRS wrapper, tag 279),
    /// with `Error::MalformedClaim`. A client outside the claim fails with
    /// `Error::InvalidGeoClaim`.
    ///
    /// Without this, [`VerificationOptions::client_location`] checks the
    /// claim with the location's geohash instead. When both are given, this
    /// one is used for `geohash`.
    pub fn client_geohash(mut self, geohash: impl Into<String>) -> Self {
        self.client_geohash = Some(geohash.into());
        self
    }

    /// Accept `geohash` claims with geohashes longer than 4 characters
    ///
    /// **Not CTA-5007-B conformant.** 4.6.16 requires a recipient to reject
    /// such a claim unless it's encrypted, as a longer geohash can identify
    /// a person or a place, and this crate's tokens aren't encrypted. The
    /// verifying side of
    /// [`TokenBuilder::allow_unencrypted_precise_geohash`].
    pub fn allow_unencrypted_precise_geohash(mut self, allow: bool) -> Self {
        self.allow_unencrypted_precise_geohash = allow;
        self
    }

    /// Check the CATGEOCOORD claim (CTA-5007-B 4.6.15), and the `geohash`
    /// claim (4.6.16, CTA-5009-A 14) unless
    /// [`VerificationOptions::client_geohash`] is given, against the
    /// client's WGS84 latitude and longitude, in decimal degrees
    ///
    /// Recipients MAY support `catgeocoord`, so it's checked only when this
    /// is given; otherwise it's ignored. Once given, the client must be
    /// within one of the claim's circles: no farther from its center, along
    /// the WGS84 geodesic, than its radius in meters. Otherwise the token is
    /// rejected with `Error::InvalidGeoClaim`.
    ///
    /// The same location checks `geohash`, so the two claims can't disagree
    /// about where the client is: the location is encoded as a geohash as
    /// long as the claim's longest one, and the client must be in one of the
    /// claim's cells, or the token is rejected with `Error::InvalidGeoClaim`.
    /// A point on the edge between cells is in the one to its north or east
    /// (see [`geohash`](crate::cat_claims::geohash) for the encoding). The
    /// `geohash` rules of [`VerificationOptions::client_geohash`] apply as
    /// they are, and the `catgeocoord` encryption rule below doesn't apply
    /// to `geohash`.
    ///
    /// 4.6.15 also has a recipient treat an unencrypted `catgeocoord` claim
    /// as invalid, and this crate's tokens aren't encrypted, so a token
    /// carrying one is rejected with `Error::MalformedClaim` unless
    /// [`VerificationOptions::allow_unencrypted_catgeocoord`] is set, as is
    /// one in a coordinate system other than WGS84 (a CRS wrapper, tag 279).
    /// A latitude outside -90 to 90 or a longitude outside -180 to 180 is
    /// `Error::InvalidOptions`. How the recipient locates the client is up
    /// to it.
    ///
    /// ```
    /// use common_access_token::{cat_keys, catgeocoord, Algorithm, Error, TokenBuilder, VerificationOptions};
    ///
    /// // Within 50 km of central San Francisco
    /// let claim = catgeocoord::create([catgeocoord::Location::new(37.7749, -122.4194, 50_000)]).unwrap();
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .allow_unencrypted_catgeocoord(true)
    ///     .custom_cbor(cat_keys::CATGEOCOORD, claim)
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// let at = |lat, lon| {
    ///     token.verify_claims(
    ///         &VerificationOptions::new()
    ///             .allow_unencrypted_catgeocoord(true)
    ///             .client_location(lat, lon),
    ///     )
    /// };
    /// at(37.8044, -122.2712).unwrap(); // Oakland, about 13 km away
    /// assert!(matches!(at(37.3382, -121.8863), Err(Error::InvalidGeoClaim(_)))); // San Jose, about 67 km
    /// ```
    pub fn client_location(mut self, latitude: f64, longitude: f64) -> Self {
        self.client_location = Some((latitude, longitude));
        self
    }

    /// Check the CATGEOALT claim (CTA-5007-B 4.6.17) against the client's
    /// altitude, in meters above the WGS84 datum (negative below it)
    ///
    /// Recipients MAY support `catgeoalt`, so it's checked only when this is
    /// given; otherwise it's ignored. Once given, the altitude must be
    /// within the claim's altitude plus or minus its deviation, inclusive,
    /// or the token is rejected with `Error::InvalidGeoClaim`. A claim in a
    /// coordinate system other than WGS84 (a CRS wrapper, tag 279) is
    /// `Error::MalformedClaim`, and an altitude that isn't finite
    /// `Error::InvalidOptions`.
    pub fn client_altitude(mut self, meters: f64) -> Self {
        self.client_altitude = Some(meters);
        self
    }

    /// Accept a `catgeocoord` claim that isn't encrypted, when it's checked:
    /// with [`VerificationOptions::client_location`], or when `catgeocoord`
    /// is listed in [`VerificationOptions::supported_claims`]
    ///
    /// **Not CTA-5007-B conformant.** 4.6.15: "Recipients MUST consider a
    /// request that contains a "catgeocoord" claim that is not conveyed within
    /// an encrypted claim to be invalid", and this crate's tokens aren't
    /// encrypted, so a recipient that supports `catgeocoord` rejects every
    /// token carrying one (`Error::MalformedClaim`) unless this is set. It
    /// has no effect when `catgeocoord` isn't checked: a recipient that
    /// doesn't support the claim ignores it (4.5). The verifying side of
    /// [`TokenBuilder::allow_unencrypted_catgeocoord`].
    pub fn allow_unencrypted_catgeocoord(mut self, allow: bool) -> Self {
        self.allow_unencrypted_catgeocoord = allow;
        self
    }

    /// Set whether to verify CAT-specific HTTP methods claim (CATM)
    pub fn verify_catm(mut self, verify: bool) -> Self {
        self.verify_catm = verify;
        self
    }

    /// Set HTTP method to verify against CATM claim
    pub fn http_method<S: Into<String>>(mut self, method: S) -> Self {
        self.http_method = Some(method.into());
        self
    }

    /// Set whether to verify CAT-specific replay protection (CATREPLAY)
    pub fn verify_catreplay(mut self, verify: bool) -> Self {
        self.verify_catreplay = verify;
        self
    }

    /// Set whether the token has been seen before (for replay protection).
    ///
    /// See the `token_seen_before` field for how to key the replay cache.
    pub fn token_seen_before(mut self, seen: bool) -> Self {
        self.token_seen_before = seen;
        self
    }

    /// Set whether to verify CAT-specific Network Fingerprint claim (CATNETPRINT)
    pub fn verify_catnetprint(mut self, verify: bool) -> Self {
        self.verify_catnetprint = verify;
        self
    }

    /// Read the CATNETPRINT claim under `label` instead of
    /// [`cat_keys::CATNETPRINT`](crate::cat_keys::CATNETPRINT).
    ///
    /// `catnetprint` has no registered claim key yet, and its default is a
    /// private-use value. Use this to follow the key a deployment agrees on,
    /// or a registered key before this crate's default changes.
    pub fn catnetprint_label(mut self, label: i32) -> Self {
        self.catnetprint_label = label;
        self
    }

    /// Set fingerprint type to verify for the CATNETPRINT claim
    ///
    /// With [`VerificationOptions::fingerprint_value`], the claim must name
    /// this type, or the token is rejected with
    /// `Error::InvalidNetworkFingerprintClaim`. A recipient that can compute
    /// several fingerprints for the client passes them all with
    /// [`VerificationOptions::client_fingerprints`] instead; setting both is
    /// `Error::InvalidOptions`.
    pub fn fingerprint_type(mut self, fingerprint_type: FingerprintType) -> Self {
        self.fingerprint_type = Some(fingerprint_type);
        self
    }

    /// Set fingerprint value to verify for the CATNETPRINT claim
    ///
    /// Compared case-insensitively. See
    /// [`VerificationOptions::fingerprint_type`], and
    /// [`VerificationOptions::client_fingerprints`] for several types.
    pub fn fingerprint_value<S: Into<String>>(mut self, fingerprint_value: S) -> Self {
        self.fingerprint_value = Some(fingerprint_value.into());
        self
    }

    /// Check the CATNETPRINT claim against whichever of the client's
    /// fingerprints it names, replacing any given before
    ///
    /// Give every fingerprint the recipient computed for the client, one per
    /// type (JA3, JA4, JA4H and so on). The claim's value is compared with
    /// the one of the type it names, case-insensitively, and a different
    /// value rejects the token with `Error::InvalidNetworkFingerprintClaim`.
    /// A claim naming a type that wasn't given can't be checked, so the
    /// token is rejected with `Error::UnverifiedClaim`, as for any
    /// restrictive claim whose context is missing (CTA-5007-B 4.3.1.2).
    ///
    /// An empty list is the same as not calling this. A type given twice,
    /// or this with [`VerificationOptions::fingerprint_type`] or
    /// [`VerificationOptions::fingerprint_value`], is
    /// `Error::InvalidOptions`.
    ///
    /// ```
    /// use common_access_token::{
    ///     cat_keys, catnetprint, Algorithm, Error, FingerprintType, TokenBuilder,
    ///     VerificationOptions,
    /// };
    ///
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(
    ///         cat_keys::CATNETPRINT,
    ///         catnetprint::create(FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
    ///     )
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// // The recipient computed these for the client; the claim names JA4.
    /// let options = VerificationOptions::new().client_fingerprints([
    ///     (FingerprintType::JA3, "e7d705a3286e19ea42f587b344ee6865"),
    ///     (FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
    /// ]);
    /// token.verify_claims(&options).unwrap();
    ///
    /// // Without a JA4 fingerprint, the claim can't be checked.
    /// let options = VerificationOptions::new()
    ///     .client_fingerprints([(FingerprintType::JA3, "e7d705a3286e19ea42f587b344ee6865")]);
    /// assert!(matches!(
    ///     token.verify_claims(&options),
    ///     Err(Error::UnverifiedClaim(_))
    /// ));
    /// ```
    pub fn client_fingerprints<S: Into<String>>(
        mut self,
        fingerprints: impl IntoIterator<Item = (FingerprintType, S)>,
    ) -> Self {
        self.client_fingerprints = fingerprints
            .into_iter()
            .map(|(kind, value)| (kind, value.into()))
            .collect();
        self
    }

    /// Set whether to verify MoQ Transport claims (moqt, moqt-reval)
    ///
    /// When enabled, a request is permitted only if a moqt scope enables it.
    /// As draft-ietf-moq-c4m requires, a token without a moqt claim
    /// authorizes no MoQ action.
    pub fn verify_moqt(mut self, verify: bool) -> Self {
        self.verify_moqt = verify;
        self
    }

    /// Set the MoQ request to verify against the moqt claim
    pub fn moqt_request(mut self, request: MoqtRequest) -> Self {
        self.moqt_request = Some(request);
        self
    }

    /// Set this recipient's ability to honor the moqt-reval claim
    pub fn moqt_revalidation(mut self, revalidation: MoqtRevalidation) -> Self {
        self.moqt_revalidation = revalidation;
        self
    }

    /// Set the labels under which the moqt and moqt-reval claims are read
    ///
    /// Defaults to the provisional labels -65537 and -65538 (see
    /// [`MoqtClaimLabels`]). They're read under `verify_moqt`, and by
    /// [`VerificationOptions::refuse_unchecked_claims`] without it. The two
    /// must differ: with either option on, verification fails with
    /// [`Error::InvalidOptions`] if they're equal.
    pub fn moqt_claim_labels(mut self, labels: MoqtClaimLabels) -> Self {
        self.moqt_claim_labels = labels;
        self
    }

    /// Confirm that the proof of possession the token's `cnf` claim requires
    /// was verified.
    ///
    /// A token with a `cnf` claim is bound to a key, and is only valid when
    /// the request proves possession of it. CTA-5007-B 4.8.1 says "A recipient
    /// MUST reject a "cnf" claim in a CAT that has a "jkt" member that is not
    /// associated with a verifiable DPoP proof" (RFC 9449), and
    /// draft-ietf-moq-c4m-02 4.1 requires the same of MoQ relays. This library
    /// verifies no proof of possession, so `verify_claims` rejects every token
    /// with a `cnf` claim unless this is set: with `Error::UnverifiedClaim`,
    /// or `Error::MoqtDpopRequired` under [`VerificationOptions::verify_moqt`].
    ///
    /// Set it only after verifying the proof for the confirmation method the
    /// token names: for `jkt` ([`cnf_methods::JKT`]), a DPoP proof whose
    /// key's JWK SHA-256 thumbprint equals the `jkt` value, with every check
    /// RFC 9449 4.3 (and, for MoQ, draft-ietf-moq-c4m-02 4.3) requires. A
    /// malformed `cnf` is rejected with `Error::MalformedClaim` either way.
    ///
    /// [`cnf_methods::JKT`]: crate::cnf_methods::JKT
    pub fn dpop_verified(mut self, verified: bool) -> Self {
        self.dpop_verified = verified;
        self
    }

    /// Set the most regexes (match type 4) a token's `catu` and `cath`
    /// claims may hold between them, counting those in `catif` token
    /// templates when `catif` is in
    /// [`VerificationOptions::supported_claims`] (default
    /// [`DEFAULT_MAX_REGEXES`])
    ///
    /// CTA-5007-B 4.6.10 has recipients limit the computation a regex claim
    /// can consume. Each pattern is already limited in length and compiled
    /// size, but a `cath` claim can list any number of headers, each with its
    /// own regex, and every one is compiled when the token is checked. A
    /// token holding more than this is rejected with `Error::MalformedClaim`,
    /// by [`Token::check_well_formed`] too, before any of its regexes is
    /// compiled. Only the claims this verification reads are counted: not a
    /// claim in [`VerificationOptions::not_relevant`], for example.
    ///
    /// ```
    /// use common_access_token::{cath, catu, Algorithm, Error, TokenBuilder, VerificationOptions};
    ///
    /// // Two headers, each matched with a regex
    /// let claim = cath::create([
    ///     ("x-a", catu::regex_match("^a+$", vec![])),
    ///     ("x-b", catu::regex_match("^b+$", vec![])),
    /// ])
    /// .unwrap();
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(common_access_token::cat_keys::CATH, claim)
    ///     .sign(b"an-hmac-key")
    ///     .unwrap();
    ///
    /// let options = VerificationOptions::new().request_headers([("x-a", "a"), ("x-b", "b")]);
    /// token.verify_claims(&options).unwrap();
    /// assert!(matches!(
    ///     token.verify_claims(&options.max_regexes(1)),
    ///     Err(Error::MalformedClaim { claim, .. }) if claim == "cath"
    /// ));
    /// ```
    pub fn max_regexes(mut self, max: usize) -> Self {
        self.max_regexes = max;
        self
    }
}

/// The name of a [`cat_keys`] or [`moqt_keys`] constant. Called in const
/// blocks, so a key without a name fails the build rather than panicking.
///
/// [`cat_keys`]: crate::cat_keys
/// [`moqt_keys`]: crate::moqt_keys
const fn claim_name(key: i32) -> &'static str {
    match crate::constants::claim_name(key) {
        Some(name) => name,
        None => panic!("a claim key constant has no name"),
    }
}

/// A restrictive CAT claim, for the fail-closed check in `verify_claims`
pub(crate) struct RestrictiveClaim {
    /// The claim key that `not_relevant` names it by
    pub(crate) key: i32,
    /// The label it's read under (catnetprint's can be overridden)
    label: i32,
    name: &'static str,
    restricts: &'static str,
    context: &'static str,
    /// Its context was given, or its verify_* flag set
    checked: bool,
    /// It doesn't apply in this verification (catm under MoQ)
    exempt: bool,
}

/// A `catnetprint` claim's fingerprint type and value, once
/// `catnetprint::check` has confirmed its shape: a map with an integer type
/// and a text value
fn catnetprint_parts(claim: &CborValue) -> Result<(i64, &str), Error> {
    let parts = match claim {
        CborValue::Map(map) => (
            map.get(&MapKey::from(netprint_params::FINGERPRINT_TYPE)),
            map.get(&MapKey::from(netprint_params::FINGERPRINT_VALUE)),
        ),
        _ => (None, None),
    };
    match parts {
        (Some(CborValue::Integer(kind)), Some(CborValue::Text(value))) => Ok((*kind, value)),
        // check() rules this out; fail closed anyway.
        _ => Err(Error::malformed(
            "catnetprint",
            "Missing or invalid Fingerprint Type or Value in CATNETPRINT claim",
        )),
    }
}

/// Compare a `catnetprint` claim's fingerprint value with the client's,
/// case-insensitively
fn match_fingerprint_value(claim_value: &str, fingerprint_value: &str) -> Result<(), Error> {
    if claim_value.to_lowercase() != fingerprint_value.to_lowercase() {
        return Err(Error::InvalidNetworkFingerprintClaim(format!(
            "Network Fingerprint Value '{}' does not match required value '{}'",
            claim_value, fingerprint_value
        )));
    }
    Ok(())
}

/// A claim that restricts the request but that `verify_claims` checks only
/// with its context, or never, for
/// [`VerificationOptions::refuse_unchecked_claims`]
pub(crate) struct OptionalClaim {
    /// The claim key that `not_relevant` and `supported_claims` name it by
    pub(crate) key: i32,
    /// The label it's read under (moqt's and moqt-reval's can be overridden)
    label: i32,
    name: &'static str,
    /// What the token asks of the request by carrying it
    asserts: &'static str,
    check: Check,
    /// It will be checked: its context was given, or its flag set
    checked: bool,
}

/// What checks an [`OptionalClaim`]
#[derive(Clone, Copy)]
enum Check {
    /// Context the caller passes, by option name
    Context(&'static str),
    /// A flag the caller sets, by option name
    Flag(&'static str),
    /// Nothing: this crate never applies the claim
    Never,
}

impl Check {
    /// How a `not_relevant` conflict describes the check being on
    fn given(self) -> Option<String> {
        match self {
            Check::Context(context) => Some(format!("its {context} was given")),
            Check::Flag(flag) => Some(format!("{flag} is set")),
            Check::Never => None,
        }
    }
}

impl OptionalClaim {
    /// Whether this claim, holding `value`, restricts the request. Only
    /// `catreplay` 0 doesn't: it permits replay, and CTA-5007-B 4.6.6 has a
    /// recipient not reject a token for its reuse. Its shape was checked
    /// before this is asked, so another value fails closed.
    fn restricts(&self, value: &CborValue) -> bool {
        use crate::constants::{cat_keys, replay_values};
        self.key != cat_keys::CATREPLAY
            || crate::cat_claims::catreplay::validate(value)
                .map_or(true, |replay| replay != replay_values::PERMITTED)
    }

    /// The `Error::UnverifiedClaim` message for this claim, present and
    /// unchecked under `refuse_unchecked_claims`
    fn refusal(&self) -> String {
        let (missing, remedy) = match self.check {
            Check::Context(context) => (format!("no {context} was given"), Some("pass it")),
            Check::Flag(flag) => (format!("{flag} isn't set"), Some("set it")),
            Check::Never => ("this crate never applies it".to_string(), None),
        };
        const SUPPORTED: &str = "list the claim in supported_claims if this recipient handles it \
                                 itself, or in not_relevant if it can't apply to this recipient";
        const NOT_RELEVANT: &str =
            "list the claim in not_relevant if it can't apply to this recipient";
        let remedies = match (remedy, SUPPORTABLE_CLAIMS.contains(&self.key)) {
            (Some(remedy), true) => format!("{remedy}, {SUPPORTED}"),
            (Some(remedy), false) => format!("{remedy}, or {NOT_RELEVANT}"),
            (None, true) => SUPPORTED.to_string(),
            (None, false) => NOT_RELEVANT.to_string(),
        };
        format!(
            "{}: the token {}, but {missing} (refuse_unchecked_claims); {remedies}",
            self.name, self.asserts
        )
    }
}

/// What `verify_claims` does with a claim key this crate names, and so
/// whether [`VerificationOptions::refuse_unchecked_claims`] refuses it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimHandling {
    /// Restricts the request, and fails closed without its context
    /// (CTA-5007-B 4.3.1.2): one of
    /// [`VerificationOptions::restrictive_claims`]
    Restrictive,
    /// Restricts the request, but is checked only with its context and
    /// otherwise ignored (4.3.1.5), or never checked: one of
    /// [`VerificationOptions::optional_claims`], which
    /// `refuse_unchecked_claims` refuses when unchecked
    Optional,
    /// Checked always, or by an option of its own whose opt-out is the
    /// caller's explicit choice
    OwnCheck,
    /// Doesn't restrict which requests the token is accepted for, so
    /// ignoring it never lets a request through
    Ignored,
}

/// How `verify_claims` handles each claim key in [`cwt_keys`], [`cat_keys`]
/// and [`moqt_keys`], or `None` for a key this crate doesn't name (which it
/// ignores, as RFC 8392 and CTA-5007-B 4.5 have recipients ignore claims
/// they don't understand)
///
/// Every named key must be here: the build fails otherwise (see below), so
/// a new claim can't be added without deciding what
/// `refuse_unchecked_claims` does with it. COSE header parameters such as
/// `crit` aren't claims, and `Token::from_bytes` checks them.
///
/// [`cwt_keys`]: crate::cwt_keys
/// [`cat_keys`]: crate::cat_keys
/// [`moqt_keys`]: crate::moqt_keys
pub(crate) const fn claim_handling(key: i32) -> Option<ClaimHandling> {
    use crate::constants::{cat_keys, cwt_keys, moqt_keys};
    use ClaimHandling::*;
    Some(match key {
        // expected_issuer and require_iss. It names the issuer rather than
        // restricting the request.
        cwt_keys::ISS => OwnCheck,
        // Informational: the subject, and when the token was issued
        cwt_keys::SUB | cwt_keys::IAT => Ignored,
        // A present aud fails closed without expected audiences (4.6.2),
        // unless skip_audience_check
        cwt_keys::AUD => OwnCheck,
        // verify_exp, require_exp and verify_nbf
        cwt_keys::EXP | cwt_keys::NBF => OwnCheck,
        // An identifier, which the caller's replay cache may key on
        cwt_keys::CTI => Ignored,
        // Fails closed without dpop_verified (4.8.1)
        cwt_keys::CNF => OwnCheck,
        // Fail closed without their context, unless not_relevant
        cat_keys::CATU
        | cat_keys::CATM
        | cat_keys::CATH
        | cat_keys::CATNIP
        | cat_keys::CATNETPRINT => Restrictive,
        // Checked with tls_alpn and the like (4.6.12), client_certificate_keys
        // (4.6.18), client_country (4.6.14), client_geohash or
        // client_location (4.6.16), client_location (4.6.15) and
        // client_altitude (4.6.17)
        cat_keys::CATALPN
        | cat_keys::CATTPK
        | cat_keys::CATGEOISO3166
        | cat_keys::GEOHASH
        | cat_keys::CATGEOCOORD
        | cat_keys::CATGEOALT => Optional,
        // Checked with verify_catreplay (4.6.6, whose rejection is a MAY)
        cat_keys::CATREPLAY => Optional,
        // Checked with verify_moqt
        moqt_keys::MOQT | moqt_keys::MOQT_REVAL => Optional,
        // Never applied (4.6.7): a recipient that does lists it in
        // supported_claims
        cat_keys::CATPOR => Optional,
        // Always checked, unless skip_catv_check (4.6.8)
        cat_keys::CATV => OwnCheck,
        // Its shape is always checked (4.8.2); the caller applies it with
        // the proof of possession cnf requires
        cat_keys::CATDPOP => OwnCheck,
        // Changes only how a rejected token is answered (4.9.1)
        cat_keys::CATIF => Ignored,
        // Data for the token a recipient issues in response to catif (4.7.3)
        cat_keys::CATIFDATA => Ignored,
        // Renewal (4.9.2), which a renewal service acts on
        cat_keys::CATR => Ignored,
        _ => return None,
    })
}

// Every claim key the crate names is classified in claim_handling.
const _: () = {
    use crate::constants::{cat_keys, cwt_keys, moqt_keys};
    let tables = [cwt_keys::NAMES, cat_keys::NAMES, moqt_keys::NAMES];
    let mut t = 0;
    while t < tables.len() {
        let mut i = 0;
        while i < tables[t].len() {
            assert!(
                claim_handling(tables[t][i].0).is_some(),
                "a named claim key isn't classified in claim_handling"
            );
            i += 1;
        }
        t += 1;
    }
};

/// Refuse a CRS wrapper (tag 279) around a geographic claim or any of its
/// members. This crate supports only WGS84, which a claim without a wrapper
/// is in, and CTA-5007-B (`section`) has a recipient reject a claim that
/// indicates a coordinate system it doesn't support. An issuer mustn't wrap
/// WGS84 itself, and a recipient may reject such an unnecessary wrapper.
/// Check a `catgeocoord` claim as a recipient that supports it: its format,
/// then 4.6.15's rules for recipients: only WGS84, and the claim must be
/// encrypted. The message names the verifier's opt-out rather than the
/// signer's.
fn check_catgeocoord_as_recipient(
    value: &CborValue,
    options: &VerificationOptions,
) -> Result<(), Error> {
    crate::cat_claims::catgeocoord::validate(value, true, false)?;
    refuse_crs_wrapper(value, "catgeocoord", "4.6.15")?;
    if !options.allow_unencrypted_catgeocoord {
        return Err(Error::malformed(
            "catgeocoord",
            "CTA-5007-B 4.6.15 has a recipient treat a catgeocoord claim that isn't conveyed \
             in an encrypted claim as invalid, and this crate's tokens aren't encrypted; \
             VerificationOptions::allow_unencrypted_catgeocoord is the non-conformant opt-out",
        ));
    }
    Ok(())
}

/// Check a `catgeoalt` claim as a recipient that supports it: its format,
/// in WGS84 only (4.6.17)
fn check_catgeoalt_as_recipient(value: &CborValue) -> Result<(), Error> {
    refuse_crs_wrapper(value, "catgeoalt", "4.6.17")?;
    crate::cat_claims::catgeoalt::validate(value)
}

fn refuse_crs_wrapper(value: &CborValue, claim: &str, section: &str) -> Result<(), Error> {
    let wrapped = |v: &CborValue| matches!(v, CborValue::Tag(279, _));
    let members_wrapped = matches!(value, CborValue::Array(items) if items.iter().any(wrapped));
    if wrapped(value) || members_wrapped {
        return Err(Error::malformed(
            claim,
            format!(
                "it names a coordinate system with a CRS wrapper (tag 279); this recipient \
                 supports only WGS84, and CTA-5007-B {section} has it reject a claim in a \
                 coordinate system it doesn't support"
            ),
        ));
    }
    Ok(())
}

/// The claims [`VerificationOptions::supported_claims`] can list: those
/// `verify_claims` doesn't otherwise check, or checks only with their context
pub(crate) const SUPPORTABLE_CLAIMS: [i32; 11] = {
    use crate::constants::cat_keys;
    [
        cat_keys::CATR,
        cat_keys::CATIF,
        cat_keys::CATIFDATA,
        cat_keys::CATPOR,
        cat_keys::CATTPK,
        cat_keys::CATGEOCOORD,
        cat_keys::CATGEOALT,
        cat_keys::CATALPN,
        cat_keys::CATGEOISO3166,
        cat_keys::GEOHASH,
        cat_keys::CATREPLAY,
    ]
};

/// Builder for creating tokens
#[derive(Debug, Clone, Default)]
pub struct TokenBuilder {
    header: Header,
    claims: Claims,
    /// Set by `validate_claims`
    validate_claims: bool,
    /// Labels `moqt_at` and `moqt_label` named for a moqt claim, besides
    /// the default
    moqt_labels: Vec<i32>,
    /// Labels `moqt_reval` and `moqt_reval_label` named for a moqt-reval
    /// claim; empty means the default
    moqt_reval_labels: Vec<i32>,
    /// Set by `allow_unencrypted_precise_catnip`
    allow_precise_catnip: bool,
    /// Set by `allow_unencrypted_catgeocoord`
    allow_unencrypted_catgeocoord: bool,
    /// Set by `allow_unencrypted_precise_geohash`
    allow_precise_geohash: bool,
    /// Set by `catif_response`
    catif_response: bool,
    /// Set by `cwt_tag(false)`
    omit_cwt_tag: bool,
}

impl TokenBuilder {
    /// Create a new token builder
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the algorithm
    pub fn algorithm(mut self, alg: Algorithm) -> Self {
        self.header = self.header.with_algorithm(alg);
        self
    }

    /// Set the key identifier in the protected header
    pub fn protected_key_id(mut self, kid: KeyId) -> Self {
        self.header = self.header.with_protected_key_id(kid);
        self
    }

    /// Set the key identifier in the unprotected header
    pub fn unprotected_key_id(mut self, kid: KeyId) -> Self {
        self.header = self.header.with_unprotected_key_id(kid);
        self
    }

    /// Set the registered claims
    pub fn registered_claims(mut self, claims: RegisteredClaims) -> Self {
        self.claims = self.claims.with_registered_claims(claims);
        self
    }

    /// Add a custom claim with a string value
    pub fn custom_string<S: Into<String>>(mut self, key: impl Into<MapKey>, value: S) -> Self {
        self.claims = self.claims.with_custom_string(key, value);
        self
    }

    /// Add a custom claim with a binary value
    pub fn custom_binary<B: Into<Vec<u8>>>(mut self, key: impl Into<MapKey>, value: B) -> Self {
        self.claims = self.claims.with_custom_binary(key, value);
        self
    }

    /// Add a custom claim with an integer value
    pub fn custom_int(mut self, key: impl Into<MapKey>, value: i64) -> Self {
        self.claims = self.claims.with_custom_int(key, value);
        self
    }

    /// Add a custom claim with a nested map value
    pub fn custom_map<K: Into<MapKey>>(
        mut self,
        key: impl Into<MapKey>,
        value: impl IntoIterator<Item = (K, CborValue)>,
    ) -> Self {
        self.claims = self.claims.with_custom_map(key, value);
        self
    }

    /// Add a custom claim with a CborValue directly
    ///
    /// The value is signed as given, even for a CAT claim it doesn't follow
    /// the format of, unless [`TokenBuilder::validate_claims`] is set. That
    /// makes this, [`TokenBuilder::custom_int`] and
    /// [`TokenBuilder::custom_array`] the way to build deliberately
    /// malformed tokens, for negative tests and test vectors.
    pub fn custom_cbor(mut self, key: impl Into<MapKey>, value: CborValue) -> Self {
        self.claims.custom.insert(key.into(), value);
        self
    }

    /// Add a custom claim with an array value, signed as given unless
    /// [`TokenBuilder::validate_claims`] is set
    pub fn custom_array(mut self, key: impl Into<MapKey>, value: Vec<CborValue>) -> Self {
        self.claims
            .custom
            .insert(key.into(), CborValue::Array(value));
        self
    }

    /// Set the CATU (URI) claim
    pub fn catu(self, claim: CatuClaim) -> Self {
        self.custom_cbor(crate::constants::cat_keys::CATU, claim.to_cbor())
    }

    /// Set the MoQ Transport scope (moqt) claim, under its default label
    /// ([`moqt_keys::MOQT`](crate::constants::moqt_keys::MOQT))
    pub fn moqt(self, claim: MoqtClaim) -> Self {
        self.moqt_at(crate::constants::moqt_keys::MOQT, claim)
    }

    /// Set the MoQ Transport scope (moqt) claim under `label`, for
    /// deployments that don't use the draft's provisional label (see
    /// [`MoqtClaimLabels`])
    ///
    /// Prefer this to writing the claim with [`TokenBuilder::custom_cbor`]:
    /// [`TokenBuilder::validate_claims`] then knows the token is for MoQ.
    pub fn moqt_at(mut self, label: i32, claim: MoqtClaim) -> Self {
        self.claims.custom.insert(label.into(), claim.to_cbor());
        self.moqt_label(label)
    }

    /// Tell [`TokenBuilder::validate_claims`] that a claim under `label` is
    /// a `moqt` claim, so the token is for MoQ if it holds one
    ///
    /// For a `moqt` claim written some other way than with
    /// [`TokenBuilder::moqt_at`], such as with [`TokenBuilder::custom_cbor`],
    /// under a label other than the default
    /// ([`moqt_keys::MOQT`](crate::constants::moqt_keys::MOQT), which is
    /// always checked). Pass the label verifiers read the claim under (see
    /// [`MoqtClaimLabels`]).
    pub fn moqt_label(mut self, label: i32) -> Self {
        if label != crate::constants::moqt_keys::MOQT && !self.moqt_labels.contains(&label) {
            self.moqt_labels.push(label);
        }
        self
    }

    /// Tell [`TokenBuilder::validate_claims`] that a `moqt-reval` claim is
    /// under `label`, the label verifiers read it under (see
    /// [`MoqtClaimLabels`])
    ///
    /// Without it, `moqt-reval` is checked under the default label
    /// ([`moqt_keys::MOQT_REVAL`](crate::constants::moqt_keys::MOQT_REVAL)).
    /// A label named here isn't read as a `moqt` claim.
    pub fn moqt_reval_label(mut self, label: i32) -> Self {
        if !self.moqt_reval_labels.contains(&label) {
            self.moqt_reval_labels.push(label);
        }
        self
    }

    /// With [`TokenBuilder::validate_claims`], accept full IP addresses and
    /// prefixes longer than /24 (IPv4) or /56 (IPv6) in `catnip`, as
    /// [`catnip::parse_allowing_precise`] does
    ///
    /// **Not CTA-5007-B conformant**, as this crate's tokens are
    /// unencrypted: 4.6.9 makes a request with such a token invalid. This is
    /// the issuing side of
    /// [`VerificationOptions::allow_unencrypted_precise_catnip`], for claims
    /// built with [`catnip::create_allowing_precise`], and only verifiers
    /// that set that option accept the token. ASN ranges and ASN 0 are still
    /// refused. Off by default.
    ///
    /// [`catnip::parse_allowing_precise`]: crate::cat_claims::catnip::parse_allowing_precise
    /// [`catnip::create_allowing_precise`]: crate::cat_claims::catnip::create_allowing_precise
    pub fn allow_unencrypted_precise_catnip(mut self, allow: bool) -> Self {
        self.allow_precise_catnip = allow;
        self
    }

    /// With [`TokenBuilder::validate_claims`], accept a `catgeocoord` claim,
    /// which is otherwise refused
    ///
    /// **Not CTA-5007-B conformant.** 4.6.15 says issuers "MUST convey
    /// "catgeocoord" claims within an encrypted claim", and recipients MUST
    /// treat a request with an unencrypted one as invalid, to keep the
    /// client's location out of tokens that are often visible in URLs and
    /// logs. This crate's tokens aren't encrypted, so only recipients that
    /// have agreed the exception with their issuers accept the token. The
    /// claim's shape is still checked. Off by default.
    ///
    /// A `catgeocoord` in a [`catif`](crate::cat_claims::catif) token
    /// template is still refused: the recipient signs that token.
    pub fn allow_unencrypted_catgeocoord(mut self, allow: bool) -> Self {
        self.allow_unencrypted_catgeocoord = allow;
        self
    }

    /// With [`TokenBuilder::validate_claims`], accept `geohash` members
    /// longer than 4 characters, as
    /// [`geohash::create_allowing_precise`](crate::cat_claims::geohash::create_allowing_precise)
    /// builds them
    ///
    /// **Not CTA-5007-B conformant**: 4.6.16 requires such a claim to be
    /// encrypted, and this crate's tokens aren't, so only recipients that
    /// set [`VerificationOptions::allow_unencrypted_precise_geohash`] accept
    /// the token. Off by default.
    pub fn allow_unencrypted_precise_geohash(mut self, allow: bool) -> Self {
        self.allow_precise_geohash = allow;
        self
    }

    /// Say this token is one a recipient issues in response to a `catif`
    /// claim, such as the token embedded in a redirect, so that
    /// [`TokenBuilder::validate_claims`] accepts a `catifdata` claim in it
    ///
    /// CTA-5007-B 4.7.3 says issuers "MUST NOT" use `catifdata` "except in
    /// the context of a "catif" claim", so `validate_claims` otherwise
    /// refuses one. This is conformant: it names that context. The claim's
    /// shape is still checked (text, or an array of text, as
    /// [`catifdata::text`](crate::cat_claims::catifdata::text) and
    /// [`list`](crate::cat_claims::catifdata::list) build). Off by default.
    pub fn catif_response(mut self, is_response: bool) -> Self {
        self.catif_response = is_response;
        self
    }

    /// Set whether the signed token's encoding starts with the CWT tag (61)
    /// (default `true`)
    ///
    /// The tag is optional (RFC 8392 §6), and the CTA-5007-B Annex A example
    /// tokens don't carry it: they start with the COSE_Mac0 (17) or
    /// COSE_Sign1 (18) tag. Some recipients accept only that form, so
    /// `cwt_tag(false)` leaves the CWT tag out. The COSE structure tag is
    /// always written. The tag isn't covered by the signature or MAC, and
    /// [`Token::from_bytes`] accepts either form.
    ///
    /// ```
    /// use common_access_token::{Algorithm, RegisteredClaims, Token, TokenBuilder};
    ///
    /// let bytes = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_issuer("issuer"))
    ///     .cwt_tag(false)
    ///     .sign(b"an-hmac-key")
    ///     .unwrap()
    ///     .to_bytes()
    ///     .unwrap();
    /// assert_eq!(bytes[0], 0xd1); // COSE_Mac0, with no tag 61 before it
    /// assert!(Token::from_bytes(&bytes).is_ok());
    /// ```
    pub fn cwt_tag(mut self, include: bool) -> Self {
        self.omit_cwt_tag = !include;
        self
    }

    /// Check the claims at [`TokenBuilder::sign`] the way verifiers check
    /// them, so a token they would reject for its claims' format isn't
    /// signed
    ///
    /// Off by default: [`TokenBuilder::custom_cbor`],
    /// [`TokenBuilder::custom_int`] and [`TokenBuilder::custom_array`] sign
    /// any value, deliberately, so negative tests and test vectors can build
    /// malformed tokens. The claim helpers ([`catm::create`] and the like)
    /// already check what they build; this also covers claims built by hand
    /// or taken from elsewhere. `sign` then fails, before signing, with
    /// `Error::MalformedClaim` naming the claim, when:
    ///
    /// - `catv` isn't the unsigned integer 1, as verifiers check it
    ///   (`Error::UnsupportedVersion` instead for another version);
    /// - `catu` fails to parse, or holds a regex verifiers refuse (outside
    ///   POSIX ERE, over this crate's limits, or with text group values) or
    ///   a hash of the wrong length;
    /// - `catnetprint`, at the default label, isn't a map with an integer
    ///   type and a text value;
    /// - `cnf` isn't a confirmation method map with a 32-byte `jkt`;
    /// - `catreplay` isn't 0, 1 or 2, as [`catreplay::create`] checks;
    /// - `catm` isn't one to [`MAX_CATM_METHODS`] text methods, as
    ///   [`catm::create`] and the verifier check;
    /// - `catr` isn't a renewal map [`catr::create`] accepts;
    /// - `cath` isn't a claim [`cath::create`] would build;
    /// - `catif` isn't a claim [`catif::create`] would build;
    /// - `catdpop` fails [`catdpop::parse`], the verifier's check;
    /// - `catnip` fails [`catnip::parse_strict`], the verifier's default
    ///   check. This crate's tokens aren't encrypted, so a full address or a
    ///   prefix longer than /24 or /56 is refused, even one built with
    ///   [`catnip::create_allowing_precise`], unless
    ///   [`TokenBuilder::allow_unencrypted_precise_catnip`] is set;
    /// - the MAY claims (`catalpn`, `catgeoiso3166`, `catgeocoord`,
    ///   `catgeoalt`, `geohash`, `cattpk`, `catpor`) or `catifdata` aren't
    ///   values their builders would make, or `catifdata` is outside a
    ///   `catif` context;
    /// - the token carries a `moqt` claim, under the default label or one
    ///   given to [`TokenBuilder::moqt_at`] or [`TokenBuilder::moqt_label`],
    ///   and that claim doesn't parse, the `moqt-reval` claim doesn't parse,
    ///   or `catreplay` is 1 without both `cti` and `exp`:
    ///   draft-ietf-moq-c4m-02 §3 makes such a token single-connection, and
    ///   MoQ verifiers reject it;
    /// - the `catu` and `cath` claims, with those in `catif` token templates,
    ///   hold more than [`DEFAULT_MAX_REGEXES`] regexes between them, which
    ///   verifiers with the default
    ///   [`VerificationOptions::max_regexes`] reject.
    ///
    /// Other claims are signed as given. The registered claims are always
    /// checked (see [`TokenBuilder::sign`]).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{cat_keys, Algorithm, CborValue, Error, TokenBuilder};
    ///
    /// let key = b"my-secret-key-of-at-least-32-bytes";
    ///
    /// // catreplay 7 isn't defined, so verifiers reject the token
    /// let result = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATREPLAY, CborValue::Integer(7))
    ///     .validate_claims()
    ///     .sign(key);
    /// assert!(matches!(
    ///     result,
    ///     Err(Error::MalformedClaim { claim, .. }) if claim == "catreplay"
    /// ));
    ///
    /// // Without validate_claims it's signed, for a negative test
    /// TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .custom_cbor(cat_keys::CATREPLAY, CborValue::Integer(7))
    ///     .sign(key)
    ///     .unwrap();
    /// ```
    ///
    /// [`catm::create`]: crate::cat_claims::catm::create
    /// [`catreplay::create`]: crate::cat_claims::catreplay::create
    /// [`catr::create`]: crate::cat_claims::catr::create
    /// [`cath::create`]: crate::cat_claims::cath::create
    /// [`catif::create`]: crate::cat_claims::catif::create
    /// [`catdpop::parse`]: crate::cat_claims::catdpop::parse
    /// [`catnip::parse_strict`]: crate::cat_claims::catnip::parse_strict
    /// [`catnip::create_allowing_precise`]: crate::cat_claims::catnip::create_allowing_precise
    pub fn validate_claims(mut self) -> Self {
        self.validate_claims = true;
        self
    }

    /// Set the MoQ Transport revalidation interval (moqt-reval) in seconds
    pub fn moqt_reval(mut self, seconds: u64) -> Self {
        self.claims.custom.insert(
            crate::constants::moqt_keys::MOQT_REVAL.into(),
            CborValue::Integer(i64::try_from(seconds).unwrap_or(i64::MAX)),
        );
        self.moqt_reval_label(crate::constants::moqt_keys::MOQT_REVAL)
    }

    /// Set expiration time relative to now (in seconds)
    ///
    /// This is a convenience method that sets the expiration claim to the current time plus the specified number of seconds.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm, current_timestamp};
    ///
    /// let key = b"my-secret-key";
    ///
    /// // Token expires in 1 hour
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .expires_in_secs(3600)
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(!token.is_expired());
    /// ```
    pub fn expires_in_secs(mut self, seconds: u64) -> Self {
        let exp = current_timestamp() + seconds;
        self.claims.registered.exp = Some(exp);
        self
    }

    /// Set expiration time relative to now using a Duration
    ///
    /// This is a convenience method that sets the expiration claim to the current time plus the specified duration.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    /// use std::time::Duration;
    ///
    /// let key = b"my-secret-key";
    ///
    /// // Token expires in 1 hour
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .expires_in(Duration::from_secs(3600))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(!token.is_expired());
    /// ```
    pub fn expires_in(self, duration: std::time::Duration) -> Self {
        self.expires_in_secs(duration.as_secs())
    }

    /// Set token lifetime with issued-at and expiration claims
    ///
    /// This convenience method sets both the `iat` (issued at) and `exp` (expiration) claims.
    /// The issued-at is set to the current time, and expiration is set to current time plus the specified seconds.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    ///
    /// let key = b"my-secret-key";
    ///
    /// // Token valid for 1 hour
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .valid_for_secs(3600)
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(token.issued_at().is_some());
    /// assert!(token.expiration().is_some());
    /// ```
    pub fn valid_for_secs(mut self, seconds: u64) -> Self {
        let now = current_timestamp();
        self.claims.registered.iat = Some(now);
        self.claims.registered.exp = Some(now + seconds);
        self
    }

    /// Set token lifetime with issued-at and expiration claims using a Duration
    ///
    /// This convenience method sets both the `iat` (issued at) and `exp` (expiration) claims.
    /// The issued-at is set to the current time, and expiration is set to current time plus the specified duration.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{TokenBuilder, Algorithm};
    /// use std::time::Duration;
    ///
    /// let key = b"my-secret-key";
    ///
    /// // Token valid for 1 hour
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .valid_for(Duration::from_secs(3600))
    ///     .sign(key)
    ///     .unwrap();
    ///
    /// assert!(token.issued_at().is_some());
    /// assert!(token.expiration().is_some());
    /// ```
    pub fn valid_for(self, duration: std::time::Duration) -> Self {
        self.valid_for_secs(duration.as_secs())
    }

    /// Build and sign the token
    ///
    /// The `key` is interpreted according to the algorithm in the protected header:
    ///
    /// - **HmacSha256**: the raw symmetric MAC key bytes.
    /// - **Es256**: a PKCS#8 DER-encoded P-256 private key.
    /// - **Ps256**: a PKCS#8 DER-encoded RSA private key.
    ///
    /// The claims are encoded once, and the returned token reads them back
    /// from that encoding exactly as [`Token::from_bytes`] would, so a
    /// `custom_cbor` entry for a registered claim key takes precedence over
    /// the typed setter. Returns [`Error::InvalidRegisteredClaim`] if a
    /// registered claim set through `custom_cbor` has the wrong type (see
    /// [`RegisteredClaims::try_from_map`]), and [`Error::InvalidFormat`] if a
    /// header parameter is set in both the protected and unprotected headers
    /// (for example `protected_key_id` and `unprotected_key_id` together).
    /// With [`TokenBuilder::validate_claims`], it also returns the error of
    /// the first CAT claim verifiers would reject.
    pub fn sign(self, key: &[u8]) -> Result<Token, Error> {
        // Ensure we have an algorithm
        let alg = self.header.algorithm().ok_or_else(|| {
            Error::InvalidFormat("Missing algorithm in protected header".to_string())
        })?;
        // Don't sign a token that `from_bytes` would reject
        check_header_labels_unique(&self.header)?;

        // Read the claims back from the exact map being signed, as
        // `from_bytes` would, so the built token's view (`audiences()`,
        // `expiration()`, `verify_claims`) matches what a verifier decodes. A
        // `custom_cbor` entry overrides a registered claim with the same key,
        // and a malformed registered claim, which `from_bytes` would reject,
        // fails here instead of being signed.
        //
        // Check the nesting depth first, since `to_map` clones every value
        // recursively and the encoder's own check comes after that clone.
        check_claims_nesting(&self.claims)?;
        let map = self.claims.to_map();
        let claims = Claims::try_from_map(&map)?;
        if self.validate_claims {
            // Verifiers with the default options reject a token holding more
            // regexes than this, counting catif's templates for one that
            // supports catif. Counted first, as validating compiles them.
            use crate::constants::cat_keys;
            let mut regexes = RegexBudget {
                used: 0,
                max: DEFAULT_MAX_REGEXES,
            };
            for (key, name) in [
                (cat_keys::CATU, "catu"),
                (cat_keys::CATH, "cath"),
                (cat_keys::CATIF, "catif"),
            ] {
                if let Some(value) = claims.custom.get(&MapKey::from(key)) {
                    let count = if key == cat_keys::CATIF {
                        regexes_in_catif(value)
                    } else {
                        regexes_in_claim(value)
                    };
                    regexes.spend(
                        count,
                        name,
                        "verifiers accept by default (DEFAULT_MAX_REGEXES)",
                    )?;
                }
            }
            let mut moqt_labels = self.moqt_labels;
            moqt_labels.push(crate::constants::moqt_keys::MOQT);
            claims.validate(&crate::claims::ValidateOptions {
                moqt_labels: &moqt_labels,
                moqt_reval_labels: &self.moqt_reval_labels,
                allow_precise_catnip: self.allow_precise_catnip,
                allow_unencrypted_catgeocoord: self.allow_unencrypted_catgeocoord,
                allow_precise_geohash: self.allow_precise_geohash,
                in_catif_template: false,
                catif_response: self.catif_response,
            })?;
        }
        let payload_bytes = encode_map(&map)?;
        let baseline_payload_projection = claims.to_map();

        // Create token without signature. The payload is the encoded map
        // above, reused while the claims are unmutated, as for a decoded token.
        let token = Token {
            header: self.header,
            claims,
            signature: Vec::new(),
            original_payload_bytes: Some(payload_bytes),
            original_protected_bytes: None,
            baseline_payload_projection: Some(baseline_payload_projection),
            cwt_tag: !self.omit_cwt_tag,
        };

        // Compute signature input based on algorithm.
        // HMAC (MAC) algorithms use the COSE_Mac0 structure; asymmetric signature
        // algorithms use the COSE_Sign1 structure.
        let (_signature_input, signature) = match alg {
            Algorithm::HmacSha256 => {
                let mac_input = token.mac0_input()?;
                let mac = compute_hmac_sha256(key, &mac_input);
                (mac_input, mac)
            }
            // Es256 and Ps256 share the COSE_Sign1 input but stay as separate
            // arms (not `Es256 | Ps256` with a nested match) so each maps
            // directly to its own signing primitive — the one duplicated line is
            // clearer than a merged arm that re-introduces a nested `match alg`.
            Algorithm::Es256 => {
                let sign_input = token.sign1_input()?;
                let sig = compute_es256(key, &sign_input)?;
                (sign_input, sig)
            }
            Algorithm::Ps256 => {
                let sign_input = token.sign1_input()?;
                let sig = compute_ps256(key, &sign_input)?;
                (sign_input, sig)
            }
        };

        // Create final token with signature
        Ok(Token { signature, ..token })
    }
}

// Helper functions for CBOR encoding/decoding

/// Whether the cached original protected-header `bytes` still describe
/// `protected`.
///
/// Decodes the producer's original protected bstr and compares it, by logical
/// content (the header map), against the token's current protected header. A
/// mismatch means the public `header.protected` field was mutated after
/// decoding, so the cached bytes must not be reused. Undecodable original bytes
/// also count as a mismatch, falling back to a fresh encode.
///
/// Unlike the payload, the protected header round-trips through `HeaderMap`
/// losslessly, so comparing against the decoded original map is safe here (it
/// cannot misfire on an unmutated token the way a lossy `Claims` projection
/// could — see [`Token::get_payload_bytes`]).
fn protected_matches(bytes: &[u8], protected: &HeaderMap) -> bool {
    match decode_map(bytes) {
        Ok(decoded) => &decoded == protected,
        Err(_) => false,
    }
}

/// CBOR tag for a CWT (RFC 8392 §6)
const CWT_TAG: u64 = 61;

pub(crate) fn encode_map(map: &HeaderMap) -> Result<Vec<u8>, Error> {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);

    encode_map_direct(map, &mut enc)?;

    Ok(buf)
}

/// The error for a value nested deeper than the decoder accepts
fn nesting_error() -> Error {
    Error::InvalidFormat(format!(
        "CBOR nesting exceeds the maximum depth of {MAX_NESTING_DEPTH}"
    ))
}

/// Fails if a custom claim is nested deeper than the decoder accepts
///
/// Registered claims are scalars or arrays of text. This walks borrowed
/// values and stops at the limit, so it can run before anything that clones
/// or encodes the claims, which recurse once per level of the whole value.
fn check_claims_nesting(claims: &Claims) -> Result<(), Error> {
    check_map_nesting(&claims.custom, 0)
}

/// Fails if `map`, at nesting `depth`, or anything in it is nested deeper
/// than the decoder accepts, counting levels as [`encode_map_at`] does
fn check_map_nesting(map: &HeaderMap, depth: usize) -> Result<(), Error> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(nesting_error());
    }
    map.iter().try_for_each(|(key, value)| {
        check_key_nesting(key, depth)?;
        check_value_nesting(value, depth)
    })
}

/// Fails if `key`, in a map at nesting `depth`, is an array key the encoder
/// would refuse ([`encode_map_key`]): one at the depth limit, or one holding
/// another array. A key can only be one array deep, so this doesn't recurse.
fn check_key_nesting(key: &MapKey, depth: usize) -> Result<(), Error> {
    let MapKey::Array(keys) = key else {
        return Ok(());
    };
    if depth + 1 >= MAX_NESTING_DEPTH {
        return Err(nesting_error());
    }
    if keys.iter().any(|k| matches!(k, MapKey::Array(_))) {
        return Err(Error::InvalidFormat(
            "unsupported map key type: nested array".to_string(),
        ));
    }
    Ok(())
}

/// Fails if `value`, held by a container at nesting `depth`, is nested
/// deeper than the decoder accepts, counting levels as
/// [`encode_cbor_value`] does
fn check_value_nesting(value: &CborValue, depth: usize) -> Result<(), Error> {
    match value {
        CborValue::Map(map) => check_map_nesting(map, depth + 1),
        CborValue::Array(items) => {
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            items
                .iter()
                .try_for_each(|item| check_value_nesting(item, depth + 1))
        }
        CborValue::Tag(_, inner) => {
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            check_value_nesting(inner, depth + 1)
        }
        _ => Ok(()),
    }
}

/// Encode a CBOR value directly to the encoder. `depth` is the nesting depth
/// of the container holding it, counted as the decoder counts it (see
/// [`MAX_NESTING_DEPTH`]), so a value nested too deeply to decode fails here
/// instead of producing a token that can't be read back, and the encoder
/// never recurses past the limit.
fn encode_cbor_value(
    value: &CborValue,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
) -> Result<(), Error> {
    match value {
        CborValue::Integer(i) => {
            enc.i64(*i)?;
        }
        CborValue::Bytes(b) => {
            enc.bytes(b)?;
        }
        CborValue::Text(s) => {
            enc.str(s)?;
        }
        CborValue::Map(nested_map) => {
            encode_map_at(nested_map, enc, depth + 1)?;
        }
        CborValue::Array(arr) => {
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            enc.array(arr.len() as u64)?;
            for item in arr {
                encode_cbor_value(item, enc, depth + 1)?;
            }
        }
        CborValue::Null => {
            enc.null()?;
        }
        CborValue::Bool(b) => {
            enc.bool(*b)?;
        }
        CborValue::Float(f) => {
            encode_float(*f, enc)?;
        }
        CborValue::Undefined => {
            enc.undefined()?;
        }
        CborValue::Simple(n) => match n {
            0..=19 | 32..=255 => {
                enc.simple(*n)?;
            }
            // The assigned values, in their one-byte forms
            20 => {
                enc.bool(false)?;
            }
            21 => {
                enc.bool(true)?;
            }
            22 => {
                enc.null()?;
            }
            23 => {
                enc.undefined()?;
            }
            _ => {
                return Err(Error::InvalidFormat(format!(
                    "invalid CBOR simple value {n}"
                )))
            }
        },
        CborValue::Tag(tag, inner) => {
            // A tag counts as a level, as when decoding
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            enc.tag(minicbor::data::Tag::new(*tag))?;
            encode_cbor_value(inner, enc, depth + 1)?;
        }
    }
    Ok(())
}

/// Encode a float using the shortest of half, single, or double precision
/// that represents it exactly (RFC 8949 §4.2.2 preferred serialization).
fn encode_float(f: f64, enc: &mut Encoder<&mut Vec<u8>>) -> Result<(), Error> {
    if f.is_nan() || f64::from(half::f16::from_f64(f)) == f {
        enc.f16(f as f32)?;
    } else if f64::from(f as f32) == f {
        enc.f32(f as f32)?;
    } else {
        enc.f64(f)?;
    }
    Ok(())
}

fn encode_map_direct(map: &HeaderMap, enc: &mut Encoder<&mut Vec<u8>>) -> Result<(), Error> {
    encode_map_at(map, enc, 0)
}

/// Encode a map key, counting a key array as a nesting level
fn encode_map_key(
    key: &MapKey,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
) -> Result<(), Error> {
    match key {
        MapKey::Int(i) => {
            enc.i64(*i)?;
        }
        MapKey::Text(s) => {
            enc.str(s)?;
        }
        MapKey::Array(keys) => {
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            enc.array(keys.len() as u64)?;
            for k in keys {
                if matches!(k, MapKey::Array(_)) {
                    return Err(Error::InvalidFormat(
                        "unsupported map key type: nested array".to_string(),
                    ));
                }
                encode_map_key(k, enc, depth + 1)?;
            }
        }
    }
    Ok(())
}

/// Encode a map at nesting `depth` (see [`MAX_NESTING_DEPTH`])
fn encode_map_at(
    map: &HeaderMap,
    enc: &mut Encoder<&mut Vec<u8>>,
    depth: usize,
) -> Result<(), Error> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(nesting_error());
    }
    enc.map(map.len() as u64)?;

    for (key, value) in map {
        encode_map_key(key, enc, depth)?;
        encode_cbor_value(value, enc, depth)?;
    }

    Ok(())
}

/// Decode a map that must fill `bytes` exactly (a bstr-wrapped protected
/// header or payload); trailing data inside the bstr is rejected.
pub(crate) fn decode_map(bytes: &[u8]) -> Result<HeaderMap, Error> {
    let mut dec = Decoder::new(bytes);
    let map = decode_map_direct(&mut dec)?;
    if dec.position() != bytes.len() {
        return Err(Error::InvalidFormat(format!(
            "{} trailing bytes after encoded map",
            bytes.len() - dec.position()
        )));
    }
    Ok(map)
}

/// Reject a header parameter label that appears in both the protected and
/// unprotected headers (RFC 9052 §3). With a `kid` or `alg` in both, two
/// implementations could pick different values from the same signed token.
fn check_header_labels_unique(header: &Header) -> Result<(), Error> {
    match header
        .protected
        .keys()
        .find(|label| header.unprotected.contains_key(label))
    {
        Some(label) => Err(Error::InvalidFormat(format!(
            "header parameter {label} appears in both the protected and unprotected headers"
        ))),
        None => Ok(()),
    }
}

/// Header parameters this library processes, and so may be marked critical.
const UNDERSTOOD_HEADER_PARAMETERS: [i32; 2] = [labels::ALG, labels::KID];

/// Enforce COSE `crit` (RFC 9052 §3.1): it may only appear in the protected
/// header, must be a non-empty array of labels, and every label it lists must
/// be one this library understands and present in the protected header.
/// Unknown or unprotected critical parameters are rejected.
fn check_critical_headers(header: &Header) -> Result<(), Error> {
    if header.unprotected.contains_key(&MapKey::from(labels::CRIT)) {
        return Err(Error::UnsupportedCriticalHeader(
            "crit must be in the protected header".to_string(),
        ));
    }
    let crit = match header.protected.get(&MapKey::from(labels::CRIT)) {
        None => return Ok(()),
        Some(CborValue::Array(crit)) if !crit.is_empty() => crit,
        Some(_) => {
            return Err(Error::UnsupportedCriticalHeader(
                "crit must be a non-empty array of labels".to_string(),
            ))
        }
    };
    for label in crit {
        match label {
            CborValue::Integer(l)
                if i32::try_from(*l).is_ok_and(|l| UNDERSTOOD_HEADER_PARAMETERS.contains(&l)) =>
            {
                if !header.protected.contains_key(&MapKey::Int(*l)) {
                    return Err(Error::UnsupportedCriticalHeader(format!(
                        "critical header parameter {l} must be in the protected header"
                    )));
                }
            }
            CborValue::Integer(l) => {
                return Err(Error::UnsupportedCriticalHeader(format!(
                    "header parameter {l} is not understood"
                )))
            }
            CborValue::Text(l) => {
                return Err(Error::UnsupportedCriticalHeader(format!(
                    "header parameter \"{l}\" is not understood"
                )))
            }
            _ => {
                return Err(Error::UnsupportedCriticalHeader(
                    "crit labels must be integers or text".to_string(),
                ))
            }
        }
    }
    Ok(())
}

/// Convert a decoded CBOR unsigned integer, rejecting values above
/// `i64::MAX`. Casting would wrap them onto negative numbers, so an `alg` of
/// 2^64 - 7 would read as ES256 (-7).
fn unsigned_to_i64(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| {
        Error::InvalidFormat(format!(
            "unsigned integer {value} exceeds the supported range"
        ))
    })
}

/// The CATU components derived from a URI path (CTA-5007-B 4.6.10)
///
/// The filename is the final path segment, so it's empty for a path ending in
/// `/`. The parent path is everything before the separator that precedes the
/// filename. The stem runs up to, and the extension from, the filename's last
/// full stop; the extension keeps the full stop, and both are split from the
/// filename even when it starts with one (`.bashrc` has stem `""` and
/// extension `.bashrc`). Splitting at the last full stop means an extension
/// never contains two, as the spec's `.tar.gz` example notes. (The spec's stem
/// example, which gives `content` for `content.tar.gz`, contradicts its own
/// definition; this follows the definition, giving `content.tar`.)
struct PathParts<'a> {
    parent_path: &'a str,
    filename: &'a str,
    stem: &'a str,
    extension: &'a str,
}

impl<'a> PathParts<'a> {
    fn new(path: &'a str) -> Self {
        let (parent_path, filename) = match path.rfind('/') {
            Some(slash) => (&path[..slash], &path[slash + 1..]),
            None => ("", path),
        };
        let (stem, extension) = match filename.rfind('.') {
            Some(dot) => (&filename[..dot], &filename[dot..]),
            None => (filename, ""),
        };
        Self {
            parent_path,
            filename,
            stem,
            extension,
        }
    }
}

/// Normalize a host per RFC 3986 6.2.2.1-6.2.2.2: decode escaped unreserved
/// characters first, so `%45XAMPLE` and `EXAMPLE` both become `example`, then
/// lowercase everything except the hex digits of escapes that stay encoded,
/// which are uppercase. (url's parser already does this for http and https
/// hosts; this covers other schemes, whose hosts it leaves as written.)
fn normalize_host(host: &str) -> String {
    let decoded = normalize_percent_encoding(host);
    let mut out = String::with_capacity(decoded.len());
    let mut hex_digits_left = 0;
    for c in decoded.chars() {
        if hex_digits_left > 0 {
            hex_digits_left -= 1;
            out.push(c);
        } else {
            if c == '%' {
                hex_digits_left = 2;
            }
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// RFC 3986 6.2.2.1-6.2.2.2 percent-encoding normalization: decode escapes
/// of unreserved characters (`%63` becomes `c`) and uppercase the hex digits
/// of the rest (`%e3` becomes `%E3`). Reserved characters stay encoded, so
/// `%2F` can't turn into a path separator.
fn normalize_percent_encoding(input: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                let decoded = hi << 4 | lo;
                if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
                    out.push(decoded);
                } else {
                    out.push(b'%');
                    out.push(bytes[i + 1].to_ascii_uppercase());
                    out.push(bytes[i + 2].to_ascii_uppercase());
                }
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    // Only ASCII triples were replaced, with ASCII, so UTF-8 is preserved.
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

/// Check the shape of a `cnf` claim (RFC 8747, CTA-5007-B 4.8.1): a map
/// naming a confirmation method, with a `jkt` a 32-byte SHA-256 thumbprint.
pub(crate) fn check_cnf_shape(cnf: &CborValue) -> Result<(), Error> {
    use crate::constants::cnf_methods;
    let CborValue::Map(methods) = cnf else {
        return Err(Error::malformed(
            "cnf",
            "expected a map of confirmation methods",
        ));
    };
    // RFC 8747 3.1: the claim represents a proof-of-possession key.
    if methods.is_empty() {
        return Err(Error::malformed("cnf", "names no confirmation method"));
    }
    // CTA-5007-B 4.8.1: jkt is a SHA-256 thumbprint.
    match methods.get(&MapKey::from(cnf_methods::JKT)) {
        None => Ok(()),
        Some(CborValue::Bytes(jkt)) if jkt.len() == 32 => Ok(()),
        Some(other) => Err(Error::malformed(
            "cnf",
            format!("jkt must be a 32-byte SHA-256 thumbprint, got {other:?}"),
        )),
    }
}

/// The most `catm` members this crate processes. CTA-5007-B 4.6.11 requires
/// recipients to process at least 50, and a token with more members than the
/// recipient processes is invalid.
pub const MAX_CATM_METHODS: usize = 64;
const _: () = assert!(
    MAX_CATM_METHODS >= 50,
    "CTA-5007-B 4.6.11 requires at least 50"
);

/// Check a `catv` claim (CTA-5007-B 4.6.8). An absent claim means version 1.
/// The value must be the unsigned integer 1; another unsigned integer is a
/// version this crate doesn't support, and any other value is malformed.
pub(crate) fn check_catv(catv: Option<&CborValue>) -> Result<(), Error> {
    match catv {
        None | Some(CborValue::Integer(1)) => Ok(()),
        Some(CborValue::Integer(version)) if *version >= 0 => {
            Err(Error::UnsupportedVersion(*version as u64))
        }
        Some(other) => Err(Error::malformed(
            "catv",
            format!("expected the unsigned integer 1, got {other:?}"),
        )),
    }
}

/// The field value of the header `name` in `headers`, its field lines
/// combined (CTA-5007-B 4.6.13, RFC 9110 5.3), or `None` if it has none
///
/// Names compare case-insensitively. Each line's value is trimmed of
/// surrounding spaces and tabs, and lines are joined with `", "` in order,
/// except `Cookie`'s, joined with `"; "` (RFC 9113 8.2.3, RFC 9114 4.2.1).
fn combined_header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    let separator = if name.eq_ignore_ascii_case("cookie") {
        "; "
    } else {
        ", "
    };
    let mut lines = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim_matches([' ', '\t']))
        .peekable();
    lines.peek()?;
    let lines: Vec<&str> = lines.collect();
    if lines.iter().all(|line| line.is_empty()) {
        // Present but empty, however many lines
        return Some(String::new());
    }
    Some(lines.join(separator))
}

/// What a CTA-5007-B 4.6.10 match is checked against, for error messages
pub(crate) struct Matched<'a> {
    /// The claim, as messages name it: "CATU" or "CATH"
    claim: &'static str,
    /// What's matched: "path", or "header user-agent"
    name: &'a str,
    /// How a mismatch message describes the matched text: "URI component
    /// path '/a/b'", or "header user-agent" without its value
    subject: String,
    /// Leave the claim's own values and patterns out of messages. A cath
    /// member for `Authorization` or `Cookie` can hold a credential, and so
    /// can the request's value, so neither side is quoted.
    redact: bool,
    /// The error for a request the claim doesn't allow
    mismatch: fn(String) -> Error,
}

impl<'a> Matched<'a> {
    fn uri_component(name: &'a str, value: &str) -> Self {
        Self {
            claim: "CATU",
            name,
            subject: format!("URI component {name} '{value}'"),
            redact: false,
            mismatch: Error::InvalidUriClaim,
        }
    }

    pub(crate) fn header(name: &'a str) -> Self {
        Self {
            claim: "CATH",
            name,
            subject: name.to_string(),
            redact: true,
            mismatch: Error::InvalidHeaderClaim,
        }
    }

    /// The error for a malformed or unsupported claim
    fn malformed(&self, message: String) -> Error {
        Error::malformed(&self.claim.to_ascii_lowercase(), message)
    }

    /// ` 'text'`, or nothing when redacting
    fn quote(&self, text: &str) -> String {
        if self.redact {
            String::new()
        } else {
            format!(" '{text}'")
        }
    }
}

/// Verify text against its matches (a URI component for `catu`, a header
/// value for `cath`)
///
/// Per CTA-5007-B 4.6.10, every match must hold. The claim's shape (known
/// match types, values of the right type) was checked when it was parsed.
/// `compiled` holds the regexes [`prepare_matches`] compiled for `matches`,
/// if it was run; otherwise each regex is checked and compiled here, in
/// order with the other matches.
fn verify_matches(
    value: &str,
    matches: &[UriMatch],
    compiled: Option<&[Option<regex_lite::Regex>]>,
    target: &Matched<'_>,
) -> Result<(), Error> {
    use hmac_sha256::Hash as Sha256Hash;
    use rsa::sha2::{Digest, Sha512_256};

    let subject = &target.subject;
    let fail = |message: String| Err((target.mismatch)(message));
    for (i, m) in matches.iter().enumerate() {
        match m {
            UriMatch::Exact(text) => {
                if value != text.as_str() {
                    return fail(format!(
                        "{subject} does not exactly match required value{}",
                        target.quote(text)
                    ));
                }
            }
            UriMatch::Prefix(prefix) => {
                if !value.starts_with(prefix.as_str()) {
                    return fail(format!(
                        "{subject} does not start with required prefix{}",
                        target.quote(prefix)
                    ));
                }
            }
            UriMatch::Suffix(suffix) => {
                if !value.ends_with(suffix.as_str()) {
                    return fail(format!(
                        "{subject} does not end with required suffix{}",
                        target.quote(suffix)
                    ));
                }
            }
            UriMatch::Contains(contained) => {
                if !value.contains(contained.as_str()) {
                    return fail(format!(
                        "{subject} does not contain required text{}",
                        target.quote(contained)
                    ));
                }
            }
            UriMatch::Regex { pattern, groups } => {
                let owned;
                let regex = match compiled.and_then(|c| c.get(i)).and_then(Option::as_ref) {
                    Some(regex) => regex,
                    None => {
                        owned = prepare_regex(pattern, groups, target)?;
                        &owned
                    }
                };
                if !regex.is_match(value) {
                    return fail(format!(
                        "{subject} does not match required regex pattern{}",
                        target.quote(pattern)
                    ));
                }
            }
            UriMatch::Sha256(expected_hash) => {
                let hash = Sha256Hash::hash(value.as_bytes());

                if !ct_codecs::verify(&hash, expected_hash.as_slice()) {
                    return fail(format!(
                        "{subject} SHA-256 hash does not match expected value"
                    ));
                }
            }
            UriMatch::Sha512_256(expected_hash) => {
                // SHA-512/256 (FIPS 180-4 6.7) has its own initial hash
                // values; it isn't SHA-512 truncated to 32 bytes.
                let hash = Sha512_256::digest(value.as_bytes());

                if !ct_codecs::verify(&hash[..], &expected_hash[..]) {
                    return fail(format!(
                        "{subject} SHA-512/256 hash does not match expected value"
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Check every regex in `matches` and compile it, and every hash's length,
/// before any is matched, so a malformed one is reported whatever the request
/// holds. The result lines
/// up with `matches`: `Some` for each regex.
pub(crate) fn prepare_matches(
    matches: &[UriMatch],
    target: &Matched<'_>,
) -> Result<Vec<Option<regex_lite::Regex>>, Error> {
    matches
        .iter()
        .map(|m| match m {
            UriMatch::Regex { pattern, groups } => prepare_regex(pattern, groups, target).map(Some),
            // A hash of another length never matches; it's malformed, not a
            // request the claim excludes.
            UriMatch::Sha256(hash) | UriMatch::Sha512_256(hash) if hash.len() != 32 => Err(target
                .malformed(format!(
                    "a {} match for {} must be 32 bytes, got {}",
                    m.type_name(),
                    target.name,
                    hash.len()
                ))),
            _ => Ok(None),
        })
        .collect()
}

/// Parse a `catu` claim and compile its regexes (one entry per component,
/// lined up with its matches), checking every regex and every hash's length,
/// as verifiers do. Fails with `Error::MalformedClaim`.
pub(crate) fn check_catu(value: &CborValue) -> Result<CatuRegexes, Error> {
    let claim = CatuClaim::from_cbor(value)?;
    let compiled = claim
        .components()
        .map(|(component, matches)| {
            prepare_matches(matches, &Matched::uri_component(component.as_str(), ""))
        })
        .collect::<Result<_, _>>()?;
    Ok((claim, compiled))
}

/// A parsed `catu` claim and its compiled regexes, by component
type CatuRegexes = (CatuClaim, Vec<Vec<Option<regex_lite::Regex>>>);

/// The claims [`Token::check_well_formed`] parsed that `verify_claims`
/// matches next, kept so their regexes are compiled once. Each is `None`
/// when the token lacks the claim or the check didn't read it.
#[derive(Default)]
struct WellFormed<'a> {
    catu: Option<CatuRegexes>,
    cath: Option<Vec<crate::cat_claims::cath::Member<'a>>>,
}

/// Check and compile a regular-expression match (CTA-5007-B 4.6.10), for
/// `catu` or `cath`.
///
/// The pattern is unanchored and case-sensitive. The entries after it name
/// capture groups, in order. A null entry matches anything; a claim listing
/// more entries than the pattern has groups is rejected, even if the extra
/// entries are null.
///
/// A text entry, which requires its group to have captured exactly that
/// text, is rejected as unsupported. The spec's patterns are POSIX EREs,
/// whose captures follow leftmost-longest rules; `regex-lite` captures
/// leftmost-first, and the two can disagree even when they match the same
/// text (`(a|ab)(bc|c)` on `abc`). Comparing against the wrong capture could
/// accept a request the issuer excluded, so the claim fails closed instead.
fn prepare_regex(
    pattern: &str,
    groups: &[Option<String>],
    target: &Matched<'_>,
) -> Result<regex_lite::Regex, Error> {
    let Matched {
        claim,
        name,
        redact,
        ..
    } = *target;
    let invalid = |message: String| target.malformed(message);
    // A cath pattern can be built around a credential, so messages name the
    // header instead of quoting it.
    let which = if redact {
        format!("for {name}")
    } else {
        format!("'{pattern}'")
    };
    check_posix_ere(pattern).map_err(|reason| {
        // The reason can quote part of the pattern (a class name, an
        // escaped character), so it's left out when redacting.
        if redact {
            invalid(format!(
                "Unsupported {claim} regex syntax for {name}: the pattern uses syntax \
                 outside POSIX ERE"
            ))
        } else {
            invalid(format!(
                "Unsupported {claim} regex syntax in '{pattern}': {reason}"
            ))
        }
    })?;
    let regex = compile_catu_regex(pattern, claim, &invalid).map_err(|e| {
        if redact {
            invalid(format!(
                "Invalid regex pattern for {name}, or over this crate's resource limits"
            ))
        } else {
            e
        }
    })?;
    // captures_len counts the implicit group 0, the whole match.
    let group_count = regex.captures_len() - 1;
    if groups.len() > group_count {
        return Err(invalid(format!(
            "Regex pattern {which} has {group_count} groups but the {claim} claim lists {} group values",
            groups.len()
        )));
    }
    if let Some(index) = groups.iter().position(Option::is_some) {
        return Err(invalid(format!(
            "Unsupported {claim} regex group constraint on group {} for {name}: \
             POSIX capture semantics aren't implemented",
            index + 1
        )));
    }
    Ok(regex)
}

/// The longest CATU regular expression, in bytes, that this crate compiles
///
/// CTA-5007-B 4.6.10 requires recipients to limit the computation a regex
/// claim can consume. This is a cheap first check; the compiled-size and
/// nesting limits below bound the work a pattern can cause.
pub const MAX_CATU_REGEX_LEN: usize = 1024;

/// The largest compiled size, in bytes, of a CATU regular expression
///
/// Matching takes time proportional to the compiled size times the length of
/// the URI component, so this bounds the work a single pattern can cause.
pub const MAX_CATU_REGEX_SIZE: usize = 64 * 1024;

/// The deepest nesting of groups and repetitions in a CATU regular expression
pub const MAX_CATU_REGEX_NEST: u32 = 32;

/// The default for [`VerificationOptions::max_regexes`]: the most regexes a
/// token's `catu` and `cath` claims may hold between them
///
/// [`TokenBuilder::validate_claims`] refuses to sign a token holding more, as
/// verifiers with the default options would reject it.
pub const DEFAULT_MAX_REGEXES: usize = 32;

/// How many regexes a `catu` or `cath` claim value holds: the entries under
/// match type 4 in each component's or header's match map
///
/// A value of the wrong shape counts what it can; parsing reports the shape.
fn regexes_in_claim(value: &CborValue) -> usize {
    let regex = MapKey::from(crate::constants::match_types::REGEX);
    match value {
        CborValue::Map(map) => map
            .values()
            .filter(|conditions| matches!(conditions, CborValue::Map(m) if m.contains_key(&regex)))
            .count(),
        _ => 0,
    }
}

/// How many regexes the token templates of a `catif` claim hold: the
/// `catu` and `cath` claims of each claim set (a `Part::Token`) in an
/// action's header values, and of the `catif` claims those carry in turn
///
/// Only that structure is followed, so other claims' payloads, even ones
/// that happen to use the `catu` or `cath` keys inside, aren't counted. A
/// value of the wrong shape counts what it can; parsing reports the shape.
fn regexes_in_catif(value: &CborValue) -> usize {
    let CborValue::Map(actions) = value else {
        return 0;
    };
    actions
        .values()
        .map(|action| match action {
            // [status, ? {header name: value}, ? kid]
            CborValue::Array(action) => match action.get(1) {
                Some(CborValue::Map(headers)) => headers
                    .values()
                    .map(|header| match header {
                        CborValue::Array(parts) => parts
                            .iter()
                            .map(|part| match part {
                                CborValue::Map(claims) => regexes_in_claim_set(claims),
                                _ => 0,
                            })
                            .sum(),
                        _ => 0,
                    })
                    .sum(),
                _ => 0,
            },
            _ => 0,
        })
        .sum()
}

/// How many regexes a claim set's `catu` and `cath` claims hold, with those
/// in its `catif` claim's templates
fn regexes_in_claim_set(claims: &HeaderMap) -> usize {
    use crate::constants::cat_keys;
    let claim = |key: i32| claims.get(&MapKey::from(key));
    claim(cat_keys::CATU).map_or(0, regexes_in_claim)
        + claim(cat_keys::CATH).map_or(0, regexes_in_claim)
        + claim(cat_keys::CATIF).map_or(0, regexes_in_catif)
}

/// The regexes a check may compile, counted claim by claim against a limit
struct RegexBudget {
    used: usize,
    max: usize,
}

impl RegexBudget {
    /// Count `regexes` from `claim`, failing once the total exceeds the limit
    fn spend(&mut self, regexes: usize, claim: &str, limit: &str) -> Result<(), Error> {
        self.used = self.used.saturating_add(regexes);
        if self.used > self.max {
            return Err(Error::malformed(
                claim,
                format!(
                    "the token holds at least {} catu and cath regexes, more than the {} {limit}",
                    self.used, self.max
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    /// How many patterns `compile_catu_regex` has compiled on this thread,
    /// so tests can check that verifying compiles each one once
    pub(crate) static REGEX_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Compile a CATU pattern within this crate's resource limits
fn compile_catu_regex(
    pattern: &str,
    claim: &str,
    invalid: &dyn Fn(String) -> Error,
) -> Result<regex_lite::Regex, Error> {
    if pattern.len() > MAX_CATU_REGEX_LEN {
        return Err(invalid(format!(
            "{claim} regex pattern is longer than {MAX_CATU_REGEX_LEN} bytes"
        )));
    }
    #[cfg(test)]
    REGEX_COMPILES.with(|count| count.set(count.get() + 1));
    regex_lite::RegexBuilder::new(pattern)
        .size_limit(MAX_CATU_REGEX_SIZE)
        .nest_limit(MAX_CATU_REGEX_NEST)
        .build()
        .map_err(|_| {
            invalid(format!(
                "Invalid regex pattern, or over this crate's resource limits: {pattern}"
            ))
        })
}

/// Reject CATU regex syntax that POSIX ERE (the syntax CTA-5007-B 4.6.10
/// specifies) and the Rust regex engine read differently, so a pattern
/// never matches URIs its issuer didn't intend.
///
/// Accepted: literals; `.` `^` `$` `|` `(` `)` `*` `+` `?` and `{m}`
/// `{m,}` `{m,n}`; a backslash before ASCII punctuation (`\.` `\/` `\*`),
/// which both read as that character; and bracket expressions (`[a-z]`,
/// `[^0-9]`, a leading `]` as a literal) with the POSIX character classes
/// such as `[[:digit:]]`.
///
/// Rejected, although the Rust engine would compile them:
/// - a backslash inside a bracket expression, which POSIX reads literally
///   (`[\d]` is a backslash or a `d`) and Rust as an escape;
/// - a `[` inside a bracket expression other than a `[:class:]`, which
///   POSIX reads literally and Rust as a nested class, and the set
///   operators `&&` `--` `~~`; collating elements `[.x.]` and equivalence
///   classes `[=x=]`, which Rust doesn't support;
/// - a backslash before a letter, digit, space or non-ASCII character:
///   `\d` `\w` `\s` `\b` `\p{..}` `\x..` `\A` `\z` `\Q` and the like,
///   which aren't POSIX ERE, and back-references;
/// - `(?` groups and flags (`(?i)`, `(?:..)`, named groups);
/// - `{,n}`, and any other `{` that doesn't begin an interval `{m}` `{m,}`
///   `{m,n}` (the Rust engine also reads `{1, 2}`, with spaces, as one);
///   `\{` is a literal `{`;
/// - a repetition operator (`*` `+` `?` or an interval) straight after
///   another (`*?` `+?` `??` `**` `a{2}*` `{m,n}?`), or with nothing to
///   repeat: first in the pattern, or right after `(`, `|` or `^`.
///   IEEE Std 1003.1-2017 9.4.6, the edition CTA-5007-B 4.6.10 cites,
///   leaves these undefined; the Rust engine gives them meanings, such as
///   `a+?` for a shortest match of one or more, that other recipients
///   needn't share.
fn check_posix_ere(pattern: &str) -> Result<(), String> {
    /// What came before a character, for the repetition rules
    #[derive(PartialEq)]
    enum Prev {
        /// Nothing to repeat: the start, `(`, `|` or `^`
        Nothing,
        /// A repetition operator
        Repetition,
        /// Something that can be repeated
        Operand,
    }
    let repetition = |prev: &Prev| match prev {
        Prev::Operand => Ok(()),
        Prev::Repetition => Err(
            "adjacent repetition operators (such as *? +? ** or {m,n}?) \
                                 are undefined in POSIX ERE"
                .to_string(),
        ),
        Prev::Nothing => Err(
            "a repetition operator with nothing to repeat (first, or right \
                              after (, | or ^) is undefined in POSIX ERE"
                .to_string(),
        ),
    };
    let chars: Vec<char> = pattern.chars().collect();
    let mut prev = Prev::Nothing;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => match chars.get(i + 1) {
                Some(c) if c.is_ascii_punctuation() => {
                    i += 2;
                    prev = Prev::Operand;
                }
                Some(c) => return Err(format!("the escape \\{c} isn't POSIX ERE")),
                None => return Err("a trailing backslash".to_string()),
            },
            '(' if chars.get(i + 1) == Some(&'?') => {
                return Err("(? groups and flags aren't POSIX ERE".to_string())
            }
            '(' | '|' | '^' => {
                i += 1;
                prev = Prev::Nothing;
            }
            '*' | '+' | '?' => {
                repetition(&prev)?;
                i += 1;
                prev = Prev::Repetition;
            }
            '{' if chars.get(i + 1) == Some(&',') => return Err("{,n} isn't POSIX ERE".to_string()),
            // A `{` that doesn't begin an interval is undefined in POSIX ERE,
            // and the Rust engine reads more as one (`{1, 2}`, with spaces),
            // so it has to be escaped (`\{`) to be a literal.
            '{' => {
                let end = interval_end(&chars, i).ok_or_else(|| {
                    "a { that doesn't begin an interval ({m}, {m,} or {m,n}) isn't \
                     POSIX ERE; escape it as \\{ for a literal"
                        .to_string()
                })?;
                repetition(&prev)?;
                i = end;
                prev = Prev::Repetition;
            }
            '[' => {
                i = check_posix_bracket(&chars, i)?;
                prev = Prev::Operand;
            }
            _ => {
                i += 1;
                prev = Prev::Operand;
            }
        }
    }
    Ok(())
}

/// If `chars[start]` (a `{`) begins an interval (`{m}`, `{m,}` or `{m,n}`),
/// the index just past its `}`
fn interval_end(chars: &[char], start: usize) -> Option<usize> {
    let digits = |from: usize| {
        (from..chars.len())
            .find(|&j| !chars[j].is_ascii_digit())
            .unwrap_or(chars.len())
    };
    let mut i = digits(start + 1);
    if i == start + 1 {
        return None;
    }
    if chars.get(i) == Some(&',') {
        i = digits(i + 1);
    }
    (chars.get(i) == Some(&'}')).then_some(i + 1)
}

/// Checks the bracket expression starting at `chars[start]` (a `[`) and
/// returns the index just past its closing `]`.
fn check_posix_bracket(chars: &[char], start: usize) -> Result<usize, String> {
    const CLASSES: [&str; 12] = [
        "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space",
        "upper", "xdigit",
    ];
    let mut i = start + 1;
    if chars.get(i) == Some(&'^') {
        i += 1;
    }
    // A `]` first in the list is a literal, in both dialects.
    if chars.get(i) == Some(&']') {
        i += 1;
    }
    loop {
        let next = chars.get(i + 1).copied();
        match chars.get(i) {
            None => return Err("an unterminated bracket expression".to_string()),
            Some(']') => return Ok(i + 1),
            Some('\\') => {
                return Err(
                    "a backslash in a bracket expression is literal in POSIX ERE".to_string(),
                )
            }
            Some('[') => match next {
                Some(':') => {
                    let name_start = i + 2;
                    let end = (name_start..chars.len().saturating_sub(1))
                        .find(|&j| chars[j] == ':' && chars[j + 1] == ']')
                        .ok_or("an unterminated [: character class")?;
                    let name: String = chars[name_start..end].iter().collect();
                    if !CLASSES.contains(&name.as_str()) {
                        return Err(format!("[:{name}:] isn't a POSIX character class"));
                    }
                    i = end + 2;
                }
                Some('.') | Some('=') => {
                    return Err(
                        "collating elements and equivalence classes aren't supported".to_string(),
                    )
                }
                _ => return Err("a [ in a bracket expression is literal in POSIX ERE".to_string()),
            },
            Some(&c @ ('&' | '-' | '~')) if next == Some(c) => {
                return Err(format!(
                    "{c}{c} in a bracket expression is a set operation, not POSIX ERE"
                ))
            }
            Some(_) => i += 1,
        }
    }
}

/// Maximum nesting depth of maps and arrays accepted when decoding.
///
/// Decoding recurses once per level, so without a bound a token nesting
/// containers deeply enough overflows the stack and aborts the process. CWT,
/// COSE and CAT structures nest only a few levels; 32 leaves ample headroom.
const MAX_NESTING_DEPTH: usize = 32;

/// Upper bound on the capacity reserved up front for a decoded array.
const MAX_PREALLOCATED_ITEMS: usize = 16;

/// Read a definite container length, rejecting lengths the remaining input
/// can't possibly hold (each item takes at least `min_item_bytes`). This keeps
/// a declared length from driving allocation or iteration beyond the input.
fn container_len(
    dec: &Decoder<'_>,
    len: Option<u64>,
    min_item_bytes: u64,
    kind: &str,
) -> Result<usize, Error> {
    let len = len.ok_or_else(|| {
        Error::InvalidFormat(format!("indefinite-length {kind}s are not supported"))
    })?;
    let remaining = (dec.input().len() - dec.position()) as u64;
    if len > remaining / min_item_bytes {
        return Err(Error::InvalidFormat(format!(
            "{kind} declares {len} items but only {remaining} bytes remain"
        )));
    }
    // Bounded by the input length, so this fits in usize
    Ok(len as usize)
}

/// Decode a single CBOR value of any supported type at nesting `depth`
/// (see [`MAX_NESTING_DEPTH`])
fn decode_value(dec: &mut Decoder<'_>, depth: usize) -> Result<CborValue, Error> {
    use minicbor::data::Type;

    let datatype = dec.datatype()?;
    let value = match datatype {
        // Values above i64::MAX are rejected rather than wrapped onto negative
        // numbers
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
            CborValue::Integer(unsigned_to_i64(dec.u64()?)?)
        }
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => CborValue::Integer(dec.i64()?),
        Type::Bytes => CborValue::Bytes(dec.bytes()?.to_vec()),
        Type::String => CborValue::Text(dec.str()?.to_string()),
        Type::Map => CborValue::Map(decode_map_nested(dec, depth + 1)?),
        Type::Array => CborValue::Array(decode_array(dec, depth + 1)?),
        Type::Null => {
            dec.null()?;
            CborValue::Null
        }
        Type::Bool => CborValue::Bool(dec.bool()?),
        Type::Undefined => {
            dec.undefined()?;
            CborValue::Undefined
        }
        // Unassigned simple values (0-19, 32-255); 20-23 decode as Bool,
        // Null and Undefined above
        Type::Simple => match (dec.input()[dec.position()], dec.simple()?) {
            // RFC 8949 §3.3: values below 32 take the one-byte form, so a
            // two-byte f8 encoding of one isn't well-formed. The initial
            // byte is read before simple() consumes the value.
            (0xf8, n) if n < 32 => {
                return Err(Error::InvalidFormat(format!(
                    "simple value {n} encoded in two bytes isn't well-formed CBOR"
                )))
            }
            (_, n @ (0..=19 | 32..=255)) => CborValue::Simple(n),
            (_, n) => {
                return Err(Error::InvalidFormat(format!(
                    "invalid CBOR simple value {n}"
                )))
            }
        },
        // Floating-point value (any width widens losslessly to f64)
        Type::F16 | Type::F32 | Type::F64 => CborValue::Float(dec.f64()?),
        Type::Tag => {
            // A tag wraps one value and recurses like a container, so it
            // counts toward the nesting limit; otherwise a long run of tags
            // could still overflow the stack
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(Error::InvalidFormat(format!(
                    "CBOR nesting exceeds the maximum depth of {MAX_NESTING_DEPTH}"
                )));
            }
            let tag = dec.tag()?;
            CborValue::Tag(tag.as_u64(), Box::new(decode_value(dec, depth + 1)?))
        }
        _ => {
            return Err(Error::InvalidFormat(format!(
                "Unsupported CBOR type: {datatype:?}"
            )))
        }
    };
    Ok(value)
}

/// Decode a CBOR array
fn decode_array(dec: &mut Decoder<'_>, depth: usize) -> Result<Vec<CborValue>, Error> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(Error::InvalidFormat(format!(
            "CBOR nesting exceeds the maximum depth of {MAX_NESTING_DEPTH}"
        )));
    }
    let array_len = dec.array()?;
    let array_len = container_len(dec, array_len, 1, "array")?;
    // Don't size the Vec from the declared length: nested arrays would each
    // reserve room for the whole remaining input at once, multiplying memory
    // use far beyond the input size before the token is rejected. Grow as
    // items are actually decoded instead.
    let mut array = Vec::with_capacity(array_len.min(MAX_PREALLOCATED_ITEMS));

    for _ in 0..array_len {
        array.push(decode_value(dec, depth)?);
    }

    Ok(array)
}

/// Decode a map key: an integer, text, or an array of integers and text (a
/// `catif` label set). Any other key type is rejected rather than coerced.
/// A key array counts as a nesting level.
fn decode_map_key(dec: &mut Decoder<'_>, depth: usize) -> Result<MapKey, Error> {
    use minicbor::data::Type;

    match dec.datatype()? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
            Ok(MapKey::Int(unsigned_to_i64(dec.u64()?)?))
        }
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => Ok(MapKey::Int(dec.i64()?)),
        Type::String => Ok(MapKey::Text(dec.str()?.to_string())),
        Type::Array => {
            if depth + 1 >= MAX_NESTING_DEPTH {
                return Err(nesting_error());
            }
            let len = dec.array()?;
            let len = container_len(dec, len, 1, "array")?;
            let mut keys = Vec::with_capacity(len.min(MAX_PREALLOCATED_ITEMS));
            for _ in 0..len {
                match dec.datatype()? {
                    Type::Array => {
                        return Err(Error::InvalidFormat(
                            "unsupported map key type: nested array".to_string(),
                        ))
                    }
                    _ => keys.push(decode_map_key(dec, depth + 1)?),
                }
            }
            Ok(MapKey::Array(keys))
        }
        other => Err(Error::InvalidFormat(format!(
            "unsupported map key type: {other:?}"
        ))),
    }
}

fn decode_map_direct(dec: &mut Decoder<'_>) -> Result<HeaderMap, Error> {
    decode_map_nested(dec, 0)
}

/// Decode a CBOR map at nesting `depth` (see [`MAX_NESTING_DEPTH`])
fn decode_map_nested(dec: &mut Decoder<'_>, depth: usize) -> Result<HeaderMap, Error> {
    if depth >= MAX_NESTING_DEPTH {
        return Err(Error::InvalidFormat(format!(
            "CBOR nesting exceeds the maximum depth of {MAX_NESTING_DEPTH}"
        )));
    }
    let map_len = dec.map()?;
    // Each entry is a key and a value, at least one byte each
    let map_len = container_len(dec, map_len, 2, "map")?;
    let mut map = HeaderMap::new();

    for _ in 0..map_len {
        let key = decode_map_key(dec, depth)?;
        let value = decode_value(dec, depth)?;

        // A map with duplicate keys is not valid CBOR (RFC 8949 §5.6), and
        // COSE header labels must be unique (RFC 9052 §3). Keeping the last
        // value would let a parser that keeps the first one read a different
        // claim set (another `exp` or `alg`) from the same signed bytes.
        if map.contains_key(&key) {
            return Err(Error::InvalidFormat(format!("duplicate map key {key}")));
        }
        map.insert(key, value);
    }

    Ok(map)
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::utils::compute_hmac_sha256;

    const KEY: &[u8] = b"cose-hardening-key";

    /// Build a tagged COSE_Mac0 token, MACed with `KEY`, from raw parts.
    fn mac0(protected: &HeaderMap, unprotected: &HeaderMap, payload: &[u8]) -> Vec<u8> {
        mac0_raw(&encode_map(protected).unwrap(), unprotected, payload)
    }

    /// Like `mac0`, but with the protected header already encoded
    fn mac0_raw(protected: &[u8], unprotected: &HeaderMap, payload: &[u8]) -> Vec<u8> {
        let mut input = Vec::new();
        let mut enc = Encoder::new(&mut input);
        enc.array(4).unwrap();
        enc.str("MAC0").unwrap();
        enc.bytes(protected).unwrap();
        enc.bytes(&[]).unwrap();
        enc.bytes(payload).unwrap();
        let mac = compute_hmac_sha256(KEY, &input);

        let mut out = Vec::new();
        let mut enc = Encoder::new(&mut out);
        enc.tag(minicbor::data::Tag::new(61)).unwrap();
        enc.tag(minicbor::data::Tag::new(17)).unwrap();
        enc.array(4).unwrap();
        enc.bytes(protected).unwrap();
        encode_map_direct(unprotected, &mut enc).unwrap();
        enc.bytes(payload).unwrap();
        enc.bytes(&mac).unwrap();
        out
    }

    fn hs256_header() -> HeaderMap {
        HeaderMap::from([(labels::ALG.into(), CborValue::Integer(5))])
    }

    fn empty_payload() -> Vec<u8> {
        encode_map(&HeaderMap::new()).unwrap()
    }

    fn verify(bytes: &[u8]) -> Result<(), Error> {
        Token::from_bytes(bytes)?.verify_with_key(VerifyingKey::HmacSha256(KEY))
    }

    #[test]
    fn test_well_formed_token_verifies() {
        assert!(verify(&mac0(&hs256_header(), &HeaderMap::new(), &empty_payload())).is_ok());
    }

    #[test]
    fn test_trailing_bytes_after_structure_are_rejected() {
        let mut bytes = mac0(&hs256_header(), &HeaderMap::new(), &empty_payload());
        bytes.extend_from_slice(b"junk");
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_trailing_bytes_inside_payload_are_rejected() {
        let mut payload = empty_payload();
        payload.push(0x00);
        let bytes = mac0(&hs256_header(), &HeaderMap::new(), &payload);
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_out_of_range_alg_does_not_alias_hmac() {
        // 2^32 + 5 truncates to 5 (HMAC 256/256) under an `as i32` cast
        let protected = HeaderMap::from([(labels::ALG.into(), CborValue::Integer((1 << 32) + 5))]);
        let bytes = mac0(&protected, &HeaderMap::new(), &empty_payload());
        let token = Token::from_bytes(&bytes).unwrap();
        assert_eq!(token.header.algorithm(), None);
        assert!(verify(&bytes).is_err());
    }

    #[test]
    fn test_unsigned_values_above_i64_max_are_rejected() {
        // {1: 2^64 - 7}: wrapping would alias ES256 (-7)
        let protected = [
            0xa1, 0x01, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf9,
        ];
        let bytes = mac0_raw(&protected, &HeaderMap::new(), &empty_payload());
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::InvalidFormat(_))
        ));
        // The same value in the unprotected header and in a claim value
        let huge = [
            0xa1, 0x18, 0x63, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf9,
        ];
        let bytes = mac0(&hs256_header(), &HeaderMap::new(), &huge);
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::InvalidFormat(_))
        ));
        // i64::MAX itself still decodes
        let max = [
            0xa1, 0x18, 0x63, 0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        assert!(verify(&mac0(&hs256_header(), &HeaderMap::new(), &max)).is_ok());
    }

    #[test]
    fn test_critical_parameters_must_be_protected() {
        let mut protected = hs256_header();
        protected.insert(
            labels::CRIT.into(),
            CborValue::Array(vec![CborValue::Integer(labels::KID as i64)]),
        );
        let kid = HeaderMap::from([(labels::KID.into(), CborValue::Bytes(b"key-1".to_vec()))]);
        let bytes = mac0(&protected, &kid, &empty_payload());
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::UnsupportedCriticalHeader(_))
        ));

        protected.extend(kid);
        assert!(verify(&mac0(&protected, &HeaderMap::new(), &empty_payload())).is_ok());
    }

    #[test]
    fn test_labels_in_both_header_buckets_are_rejected() {
        // RFC 9052 §3: a label must not appear in both headers
        let kid = || CborValue::Bytes(b"key-1".to_vec());
        let mut protected = hs256_header();
        protected.insert(labels::KID.into(), kid());
        let unprotected = HeaderMap::from([(labels::KID.into(), kid())]);
        assert!(matches!(
            Token::from_bytes(&mac0(&protected, &unprotected, &empty_payload())),
            Err(Error::InvalidFormat(_))
        ));
        // alg in both, even with the same value
        let unprotected = hs256_header();
        assert!(matches!(
            Token::from_bytes(&mac0(&hs256_header(), &unprotected, &empty_payload())),
            Err(Error::InvalidFormat(_))
        ));
        // Different labels in each header are fine
        let unprotected = HeaderMap::from([(labels::KID.into(), kid())]);
        assert!(verify(&mac0(&hs256_header(), &unprotected, &empty_payload())).is_ok());

        // The builder refuses to sign such a token
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .protected_key_id(KeyId::binary(b"key-1".to_vec()))
            .unprotected_key_id(KeyId::binary(b"key-1".to_vec()))
            .sign(KEY);
        assert!(matches!(built, Err(Error::InvalidFormat(_))));
    }

    #[test]
    fn test_understood_critical_parameters_are_accepted() {
        let mut protected = hs256_header();
        protected.insert(
            labels::CRIT.into(),
            CborValue::Array(vec![CborValue::Integer(labels::ALG as i64)]),
        );
        assert!(verify(&mac0(&protected, &HeaderMap::new(), &empty_payload())).is_ok());
    }

    #[test]
    fn test_unknown_critical_parameter_is_rejected() {
        for label in [CborValue::Integer(99), CborValue::Text("ext".into())] {
            let mut protected = hs256_header();
            protected.insert(99.into(), CborValue::Integer(1));
            protected.insert(labels::CRIT.into(), CborValue::Array(vec![label]));
            let bytes = mac0(&protected, &HeaderMap::new(), &empty_payload());
            assert!(matches!(
                Token::from_bytes(&bytes),
                Err(Error::UnsupportedCriticalHeader(_))
            ));
        }
    }

    #[test]
    fn test_malformed_or_unprotected_crit_is_rejected() {
        let malformed = [
            CborValue::Array(vec![]),
            CborValue::Integer(1),
            CborValue::Array(vec![CborValue::Null]),
        ];
        for crit in malformed {
            let mut protected = hs256_header();
            protected.insert(labels::CRIT.into(), crit);
            let bytes = mac0(&protected, &HeaderMap::new(), &empty_payload());
            assert!(matches!(
                Token::from_bytes(&bytes),
                Err(Error::UnsupportedCriticalHeader(_))
            ));
        }

        let unprotected = HeaderMap::from([(
            labels::CRIT.into(),
            CborValue::Array(vec![CborValue::Integer(labels::ALG as i64)]),
        )]);
        let bytes = mac0(&hs256_header(), &unprotected, &empty_payload());
        assert!(matches!(
            Token::from_bytes(&bytes),
            Err(Error::UnsupportedCriticalHeader(_))
        ));
    }

    #[test]
    fn test_out_of_range_catreplay_does_not_alias_permitted() {
        // 2^32 truncates to 0 (replay permitted) under an `as i32` cast
        let token = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_int(crate::constants::cat_keys::CATREPLAY, 1 << 32)
            .sign(KEY)
            .unwrap();
        let options = VerificationOptions::new()
            .verify_catreplay(true)
            .token_seen_before(true);
        assert!(matches!(
            token.verify_claims(&options),
            Err(Error::MalformedClaim { claim, .. }) if claim == "catreplay"
        ));
    }
}

#[cfg(test)]
mod decode_limit_tests {
    use super::*;

    /// A COSE_Mac0-shaped array whose protected header, unprotected header and
    /// payload are supplied as raw encoded bytes (the protected header and
    /// payload are wrapped in byte strings here).
    fn cose(protected_map: &[u8], unprotected_map: &[u8], payload_map: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = Encoder::new(&mut out);
        enc.array(4).unwrap();
        enc.bytes(protected_map).unwrap();
        out.extend_from_slice(unprotected_map);
        let mut enc = Encoder::new(&mut out);
        enc.bytes(payload_map).unwrap();
        enc.bytes(&[]).unwrap();
        out
    }

    const HS256: &[u8] = &[0xa1, 0x01, 0x05];
    const EMPTY: &[u8] = &[0xa0];

    /// `{99: <value>}`. Label 99 is unassigned, so the map can sit in the
    /// unprotected header next to `HS256` without repeating a label.
    fn map_with(value: &[u8]) -> Vec<u8> {
        let mut m = vec![0xa1, 0x18, 0x63];
        m.extend_from_slice(value);
        m
    }

    /// `n` nested single-element arrays around an empty array (n + 1 arrays)
    fn nested_arrays(n: usize) -> Vec<u8> {
        let mut v = vec![0x81; n];
        v.push(0x80);
        v
    }

    /// Each malformed value in each position (protected header, unprotected
    /// header, payload) is rejected with `InvalidFormat`.
    fn assert_rejected_everywhere(value: &[u8]) {
        let inner = map_with(value);
        for bytes in [
            cose(&inner, EMPTY, EMPTY),
            cose(HS256, &inner, EMPTY),
            cose(HS256, EMPTY, &inner),
        ] {
            assert!(matches!(
                Token::from_bytes(&bytes),
                Err(Error::InvalidFormat(_))
            ));
        }
    }

    #[test]
    fn test_huge_declared_array_length_is_rejected_without_allocating() {
        // array(2^64 - 1): previously a capacity-overflow panic
        assert_rejected_everywhere(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        // array(2^32) with a few bytes following
        assert_rejected_everywhere(&[0x9b, 0, 0, 0, 1, 0, 0, 0, 0, 0x01, 0x02]);
    }

    #[test]
    fn test_huge_declared_map_length_is_rejected() {
        assert_rejected_everywhere(&[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        // map(3) with room for only one entry
        assert_rejected_everywhere(&[0xa3, 0x01, 0x02]);
    }

    #[test]
    fn test_deep_nesting_is_rejected_without_overflowing_the_stack() {
        // Previously a stack overflow that aborted the process
        assert_rejected_everywhere(&nested_arrays(200_000));
        // Alternating maps and arrays
        let mut v = Vec::new();
        for _ in 0..100_000 {
            v.extend_from_slice(&[0xa1, 0x01, 0x81]);
        }
        v.push(0x80);
        assert_rejected_everywhere(&v);
    }

    #[test]
    fn test_deep_tag_nesting_is_rejected_without_overflowing_the_stack() {
        // 1(1(1(...(0)))): each tag recurses, so tags count toward the limit
        let mut v = vec![0xc1; 200_000];
        v.push(0x00);
        assert_rejected_everywhere(&v);
        // Within the limit, tags still decode
        let mut ok = vec![0xc1; 30];
        ok.push(0x00);
        assert!(Token::from_bytes(&cose(HS256, &map_with(&ok), EMPTY)).is_ok());
    }

    #[test]
    fn test_nesting_depth_boundary() {
        // The header map is depth 0 and `nested_arrays(n)` is n + 1 arrays, so
        // nested_arrays(30) reaches depth 31 (allowed) and 31 reaches depth 32
        let ok = cose(HS256, &map_with(&nested_arrays(30)), EMPTY);
        assert!(Token::from_bytes(&ok).is_ok());
        let too_deep = cose(HS256, &map_with(&nested_arrays(31)), EMPTY);
        assert!(matches!(
            Token::from_bytes(&too_deep),
            Err(Error::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_indefinite_length_containers_are_rejected() {
        // [_ 1, 2] and {_ 1: 2}
        assert_rejected_everywhere(&[0x9f, 0x01, 0x02, 0xff]);
        assert_rejected_everywhere(&[0xbf, 0x01, 0x02, 0xff]);
    }

    #[test]
    fn test_indefinite_length_root_maps_are_rejected() {
        // Nested indefinite containers above hit the unsupported-type branches,
        // so these cover the definite-length check on the root maps:
        // {_ 1: 5}, and the same map unterminated
        for root in [&[0xbf, 0x01, 0x05, 0xff][..], &[0xbf, 0x01, 0x05]] {
            for bytes in [
                cose(root, EMPTY, EMPTY),
                cose(HS256, root, EMPTY),
                cose(HS256, EMPTY, root),
            ] {
                assert!(matches!(
                    Token::from_bytes(&bytes),
                    Err(Error::InvalidFormat(_))
                ));
            }
        }
    }

    #[test]
    fn test_truncated_strings_are_rejected() {
        // bstr / tstr declaring 2^64 - 1 bytes. minicbor rejects these itself,
        // so the error is `CborDecode`.
        for value in [
            [0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            [0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            let inner = map_with(&value);
            for bytes in [
                cose(&inner, EMPTY, EMPTY),
                cose(HS256, &inner, EMPTY),
                cose(HS256, EMPTY, &inner),
            ] {
                assert!(matches!(
                    Token::from_bytes(&bytes),
                    Err(Error::InvalidFormat(_) | Error::CborDecode(_))
                ));
            }
        }
    }

    #[test]
    fn test_nested_claims_still_decode() {
        // A realistic catu-style nested claim well within the limit
        let token = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(
                crate::constants::cat_keys::CATU,
                CborValue::map([(
                    crate::constants::uri_components::PATH,
                    CborValue::map([(
                        crate::constants::match_types::PREFIX,
                        CborValue::Text("/videos/".into()),
                    )]),
                )]),
            )
            .sign(b"key")
            .unwrap();
        assert!(Token::from_bytes(&token.to_bytes().unwrap()).is_ok());
    }
}
