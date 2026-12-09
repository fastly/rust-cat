//! Error types for the Common Access Token library

use std::io::Error as IoError;
use thiserror::Error;

/// Errors that can occur when working with Common Access Tokens
///
/// This enum is marked `#[non_exhaustive]`: new error variants can be added
/// without it being a breaking change, so downstream `match` expressions must
/// include a wildcard arm. [`Error::category`] sorts every variant into an
/// [`ErrorCategory`], for callers choosing a response.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// Error during CBOR encoding
    #[error("CBOR encoding error: {0}")]
    CborEncode(#[from] minicbor::encode::Error<IoError>),

    /// Error during CBOR encoding with infallible writer
    #[error("CBOR encoding error: {0}")]
    CborEncodeInfallible(#[from] minicbor::encode::Error<std::convert::Infallible>),

    /// Error during CBOR decoding
    #[error("CBOR decode error: {0}")]
    CborDecode(#[from] minicbor::decode::Error),

    /// Invalid token format
    #[error("Invalid token format: {0}")]
    InvalidFormat(String),

    /// Invalid algorithm
    #[error("Invalid algorithm: {0}")]
    InvalidAlgorithm(String),

    /// A critical header parameter (COSE `crit`, RFC 9052 §3.1) is malformed
    /// or not understood by this library
    #[error("Unsupported critical header parameter: {0}")]
    UnsupportedCriticalHeader(String),

    /// Invalid cryptographic key
    #[error("Invalid key: {0}")]
    InvalidKey(String),

    /// Signature verification failed
    #[error("Signature verification failed. The token's signature does not match the expected signature")]
    SignatureVerification,

    /// The COSE structure tag disagrees with the protected header's algorithm,
    /// e.g. a COSE_Mac0 (17) token declaring a signature algorithm
    #[error(
        "COSE structure tag {tag} does not match algorithm {algorithm:?} (expected tag {expected})"
    )]
    StructureTagMismatch {
        /// The COSE structure tag on the token (17 or 18)
        tag: u64,
        /// The algorithm declared in the protected header
        algorithm: crate::header::Algorithm,
        /// The tag that algorithm requires
        expected: u64,
    },

    /// Missing required claim
    #[error("Missing required claim: {0}. The token does not contain a required claim")]
    MissingClaim(String),

    /// Token expired
    #[error("Token expired. The token's expiration time (exp) is in the past")]
    Expired,

    /// Token not yet valid
    #[error("Token not yet valid. The token's not-before time (nbf) is in the future")]
    NotYetValid,

    /// Invalid issuer
    #[error("Invalid issuer. The token's issuer (iss) does not match the expected issuer")]
    InvalidIssuer,

    /// Invalid audience
    #[error("Invalid audience. The token's audience (aud) does not match the expected audience")]
    InvalidAudience,

    /// A claim value given to verification that's neither a malformed claim
    /// ([`Error::MalformedClaim`]) nor missing context
    /// ([`Error::UnverifiedClaim`]): a request URI, given with
    /// [`VerificationOptions::uri`], that doesn't parse as a URI
    ///
    /// [`VerificationOptions::uri`]: crate::VerificationOptions::uri
    #[error("Invalid claim value: {0}")]
    InvalidClaimValue(String),

    /// A registered claim (RFC 8392 §3.1) is present but has the wrong type or
    /// an invalid value
    #[error("Invalid registered claim: {0}")]
    InvalidRegisteredClaim(String),

    /// A CAT claim is malformed, or encodes something CTA-5007-B forbids or
    /// this crate doesn't support, so the token is invalid whatever the
    /// request
    ///
    /// The issuer minted a bad token, so a recipient can answer "malformed
    /// token" rather than "unauthorized", or count issuer errors apart from
    /// requests a token excludes. It's raised wherever a claim is read or
    /// built: by [`Token::verify_claims`] and [`Token::check_well_formed`];
    /// by accessors and parsers such as [`Token::catu_claim`],
    /// [`Token::moqt_claim`] and [`catnip::parse_strict`]; by claim builders
    /// such as [`catm::create`]; and by [`TokenBuilder::sign`] with
    /// [`TokenBuilder::validate_claims`].
    ///
    /// Examples: a `catu` or `cath` regex outside POSIX ERE, over this
    /// crate's limits, or with text group values; a hash of the wrong
    /// length; an unknown URI component or match type; a `catnip` full
    /// address or over-long prefix in an unencrypted token; a `cnf` of the
    /// wrong shape; a `catv` that isn't an unsigned integer; a `catreplay`
    /// other than 0, 1 or 2; a `catdpop` critical setting this crate doesn't
    /// understand; a malformed `moqt` or `moqt-reval`. A `catv` naming
    /// another version is [`Error::UnsupportedVersion`] instead.
    ///
    /// [`Token::verify_claims`]: crate::Token::verify_claims
    /// [`Token::check_well_formed`]: crate::Token::check_well_formed
    /// [`Token::catu_claim`]: crate::Token::catu_claim
    /// [`Token::moqt_claim`]: crate::Token::moqt_claim
    /// [`catnip::parse_strict`]: crate::cat_claims::catnip::parse_strict
    /// [`catm::create`]: crate::cat_claims::catm::create
    /// [`TokenBuilder::sign`]: crate::TokenBuilder::sign
    /// [`TokenBuilder::validate_claims`]: crate::TokenBuilder::validate_claims
    #[error("Malformed {claim} claim: {reason}")]
    MalformedClaim {
        /// The claim's name, as [`claim_name`](crate::claim_name) gives it:
        /// `"catu"`, `"cath"`, `"catnip"`, `"moqt"`, `"moqt-reval"`,
        /// `"cnf"`, `"catv"` and so on
        claim: String,
        /// Why the claim is malformed. For `cath` it never quotes the
        /// claim's patterns or values, which can be built around a
        /// credential.
        reason: String,
    },

    /// The request's URI doesn't satisfy the token's `catu` claim
    /// (CTA-5007-B 4.6.10). A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid URI claim: {0}")]
    InvalidUriClaim(String),

    /// The request's headers don't satisfy the token's `cath` claim
    /// (CTA-5007-B 4.6.13). A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid header claim: {0}")]
    InvalidHeaderClaim(String),

    /// The request's TLS ALPN doesn't satisfy the token's `catalpn` claim
    /// (CTA-5007-B 4.6.12). A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid ALPN claim: {0}")]
    InvalidAlpnClaim(String),

    /// No certificate the client presented has the public key the token's
    /// `cattpk` claim names (CTA-5007-B 4.6.18). A malformed claim is
    /// [`Error::MalformedClaim`].
    #[error("Invalid TLS public key claim: {0}")]
    InvalidTlsKeyClaim(String),

    /// The client's location doesn't satisfy the token's geographic claim
    /// (`catgeoiso3166`, `catgeocoord`, `geohash` or `catgeoalt`, CTA-5007-B
    /// 4.6.14-4.6.17). A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid geographic claim: {0}")]
    InvalidGeoClaim(String),

    /// The request's HTTP method isn't one the token's `catm` claim lists
    /// (CTA-5007-B 4.6.11). A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid method claim: {0}")]
    InvalidMethodClaim(String),

    /// Token replay violation
    #[error("Token replay violation: {0}")]
    ReplayViolation(String),

    /// The client's network fingerprint doesn't satisfy the token's
    /// `catnetprint` claim. A malformed claim is [`Error::MalformedClaim`].
    #[error("Invalid Network Fingerprint claim: {0}")]
    InvalidNetworkFingerprintClaim(String),

    /// The client isn't in a network the token's `catnip` claim lists
    /// (CTA-5007-B 4.6.9). A malformed claim, including one with entries
    /// 4.6.9 forbids, is [`Error::MalformedClaim`].
    #[error("Invalid network claim: {0}")]
    InvalidNetworkClaim(String),

    /// MoQ Transport action not authorized by any moqt scope
    #[error("MoQ action not authorized: {0}")]
    MoqtNotAuthorized(String),

    /// MoQ Transport revalidation interval cannot be honored by this recipient
    #[error("MoQ revalidation not supported: {0}")]
    MoqtRevalidationUnsupported(String),

    /// MoQ token is bound to a client key (`cnf`) but no verified DPoP proof
    /// was confirmed
    #[error("MoQ DPoP proof required: {0}")]
    MoqtDpopRequired(String),

    /// The token carries a claim the verifier must check but wasn't given
    /// the context for: an `aud` with no expected audience set, a
    /// restrictive claim (such as `catu`) without its request detail, or a
    /// check enabled (such as with [`VerificationOptions::verify_catm`])
    /// without the request detail it needs
    ///
    /// [`VerificationOptions::verify_catm`]: crate::VerificationOptions::verify_catm
    #[error("Unverified claim: {0}")]
    UnverifiedClaim(String),

    /// The token's `catv` claim names a version of the CAT specification
    /// this crate doesn't support. Only version 1 exists (CTA-5007-B 4.6.8).
    #[error("Unsupported CAT version: {0}")]
    UnsupportedVersion(u64),

    /// The verification options contradict each other, such as
    /// `skip_audience_check` together with an expected audience, or
    /// `allow_missing_aud` together with `require_aud`. Reported
    /// before any claim is checked, so it doesn't depend on the token.
    #[error("Invalid verification options: {0}")]
    InvalidOptions(String),

    /// Other error
    #[error("Other error: {0}")]
    Other(String),
}

/// What kind of failure an [`Error`](enum@Error) is, for choosing a response
///
/// CTA-5007-B 4.3.1.2 tells a valid token (well-formed, with every claim's
/// syntax met and a valid signature) from an acceptable one, whose claims
/// all hold for this request or don't concern this recipient. A category
/// describes the error, not the token, and follows that split:
///
/// - [`Malformed`](ErrorCategory::Malformed) and
///   [`Untrusted`](ErrorCategory::Untrusted) errors mean the token is not
///   valid, and a `catif` claim (4.9.1) never applies to it.
/// - [`Unauthorized`](ErrorCategory::Unauthorized),
///   [`Expired`](ErrorCategory::Expired),
///   [`NotYetValid`](ErrorCategory::NotYetValid) and
///   [`Unverifiable`](ErrorCategory::Unverifiable) errors are for a token
///   that is valid but unacceptable, if it's valid at all.
/// - [`Recipient`](ErrorCategory::Recipient) is neither: it's the
///   recipient's own configuration or a bug.
///
/// So the split tells a recipient whether `catif` may apply only once it
/// knows the token is valid: [`Token::verify_with_key`] succeeded, and
/// [`Token::check_well_formed`] passed with the same options, including
/// their `supported_claims`. [`Token::verify_claims`] alone doesn't check
/// the signature, and it reports `exp`, `nbf`, `iss` and `aud` before claim
/// shapes, so an `Expired` or `Unauthorized` error from it doesn't by itself
/// show the token is well-formed.
///
/// [`Token::verify_with_key`]: crate::Token::verify_with_key
/// [`Token::check_well_formed`]: crate::Token::check_well_formed
/// [`Token::verify_claims`]: crate::Token::verify_claims
///
/// A recipient that maps errors to its protocol's responses usually answers
/// each kind differently: a malformed token is the issuer's bug, an excluded
/// request is refused, an expired token can be renewed, and a recipient's
/// own misconfiguration is an internal error. [`Error::category`] gives the
/// kind, so a new [`Error`](enum@Error) variant comes with one rather than
/// falling into a caller's catch-all arm.
///
/// This enum is marked `#[non_exhaustive]`, like [`Error`](enum@Error), so a
/// `match` on it needs a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCategory {
    /// The token or one of its claims is invalid, whatever the request: it
    /// doesn't decode, its COSE structure or header is wrong, or a claim is
    /// malformed or names something this crate doesn't support. A token
    /// being built or signed that would be invalid is this too.
    ///
    /// A recipient typically answers "bad token". It's the issuer's error,
    /// not the client's, and the same token fails for every request. The
    /// token isn't valid (CTA-5007-B 4.3.1.2), so its `catif` claim doesn't
    /// apply (4.9.1).
    Malformed,

    /// The token isn't signed with a key and algorithm this recipient
    /// accepts: its signature doesn't verify with the recipient's key
    /// ([`Error::SignatureVerification`]), or its `alg` isn't the key's
    /// ([`Error::InvalidAlgorithm`]). It may be forged, or meant for a
    /// recipient with another key.
    ///
    /// The token isn't valid (CTA-5007-B 4.3.1.2), so its `catif` claim
    /// doesn't apply (4.9.1). A recipient may answer it as unauthorized on
    /// the wire, as it may a [`Malformed`](ErrorCategory::Malformed) token,
    /// but it's a category of its own so that logs and metrics can tell a
    /// forged or wrong-key token apart from a garbled one.
    Untrusted,

    /// The token excludes this request or this recipient: its issuer or
    /// audience isn't this recipient's, a claim the recipient
    /// requires is missing, or a restrictive claim (`catu`, `cath`, `catnip`,
    /// `moqt` and so on) doesn't hold for the request.
    ///
    /// A recipient typically refuses the request as unauthorized. Once the
    /// token is known to be valid (see [`ErrorCategory`]), its `catif` claim
    /// may apply (CTA-5007-B 4.9.1).
    Unauthorized,

    /// The token's `exp` is in the past ([`Error::Expired`])
    ///
    /// A recipient typically refuses the request, or has the client renew
    /// the token. Once the token is known to be valid, its `catif` claim may
    /// apply.
    Expired,

    /// The token's `nbf` is in the future ([`Error::NotYetValid`])
    ///
    /// A recipient typically refuses the request; the same token may be
    /// accepted later. Once the token is known to be valid, its `catif`
    /// claim may apply.
    NotYetValid,

    /// The token may be fine, but this recipient can't check or honour it:
    /// a claim the recipient wasn't given the context for
    /// ([`Error::UnverifiedClaim`]), a proof of possession for a `cnf`
    /// claim that wasn't confirmed ([`Error::UnverifiedClaim`], or
    /// [`Error::MoqtDpopRequired`] under `moqt`), a `moqt-reval` interval it
    /// can't keep, or a request URI that doesn't parse
    /// ([`Error::InvalidClaimValue`]). Part of the request URI can come from
    /// the client, so the client can cause the last.
    ///
    /// A recipient usually refuses the request as unauthorized, since a
    /// claim it can't check isn't shown to hold (CTA-5007-B 4.3.1.2), but
    /// logs it apart from a real mismatch: it often means the recipient's
    /// integration is missing a detail rather than that the client was
    /// excluded. Once the token is known to be valid, its `catif` claim may
    /// apply (4.9.1).
    Unverifiable,

    /// The recipient's own configuration, or a bug: contradictory
    /// verification options, an unusable key it supplied, or a failure to
    /// encode or sign. For an issuer signing a token, this is the issuer's
    /// own configuration. It says nothing about whether the token is valid.
    ///
    /// A recipient typically treats this as an internal error, not the
    /// client's fault, and doesn't cache the response.
    Recipient,
}

impl Error {
    /// What kind of failure this is: see [`ErrorCategory`]
    ///
    /// ```
    /// use common_access_token::{
    ///     current_timestamp, Algorithm, ErrorCategory, RegisteredClaims, Token, TokenBuilder,
    ///     VerificationOptions, VerifyingKey,
    /// };
    ///
    /// let key = b"a-shared-secret-of-at-least-32-bytes";
    /// let token = TokenBuilder::new()
    ///     .algorithm(Algorithm::HmacSha256)
    ///     .registered_claims(RegisteredClaims::new().with_expiration(current_timestamp() - 60))
    ///     .sign(key)?;
    /// let token = Token::from_bytes(&token.to_bytes()?)?;
    /// token.verify_with_key(VerifyingKey::hmac_sha256(key)?)?;
    ///
    /// let error = token
    ///     .verify_claims(&VerificationOptions::new())
    ///     .unwrap_err();
    /// let status = match error.category() {
    ///     ErrorCategory::Malformed => 400,
    ///     ErrorCategory::Recipient => 500,
    ///     // Untrusted, Unauthorized, Expired, NotYetValid, Unverifiable,
    ///     // and any category added later
    ///     _ => 401,
    /// };
    /// assert_eq!(error.category(), ErrorCategory::Expired);
    /// assert_eq!(status, 401);
    /// # Ok::<(), common_access_token::Error>(())
    /// ```
    pub fn category(&self) -> ErrorCategory {
        // Exhaustive, with no wildcard arm, so a new variant doesn't compile
        // until it's given a category here.
        match self {
            Error::CborDecode(_)
            | Error::InvalidFormat(_)
            | Error::UnsupportedCriticalHeader(_)
            | Error::StructureTagMismatch { .. }
            | Error::InvalidRegisteredClaim(_)
            | Error::MalformedClaim { .. }
            | Error::UnsupportedVersion(_) => ErrorCategory::Malformed,

            Error::SignatureVerification | Error::InvalidAlgorithm(_) => ErrorCategory::Untrusted,

            Error::InvalidIssuer
            | Error::InvalidAudience
            | Error::MissingClaim(_)
            | Error::InvalidUriClaim(_)
            | Error::InvalidHeaderClaim(_)
            | Error::InvalidAlpnClaim(_)
            | Error::InvalidTlsKeyClaim(_)
            | Error::InvalidGeoClaim(_)
            | Error::InvalidMethodClaim(_)
            | Error::ReplayViolation(_)
            | Error::InvalidNetworkFingerprintClaim(_)
            | Error::InvalidNetworkClaim(_)
            | Error::MoqtNotAuthorized(_) => ErrorCategory::Unauthorized,

            Error::Expired => ErrorCategory::Expired,

            Error::NotYetValid => ErrorCategory::NotYetValid,

            Error::UnverifiedClaim(_)
            | Error::MoqtDpopRequired(_)
            | Error::MoqtRevalidationUnsupported(_)
            | Error::InvalidClaimValue(_) => ErrorCategory::Unverifiable,

            Error::InvalidOptions(_)
            | Error::InvalidKey(_)
            | Error::CborEncode(_)
            | Error::CborEncodeInfallible(_)
            | Error::Other(_) => ErrorCategory::Recipient,
        }
    }

    /// The claim an [`Error::MalformedClaim`] names, for tests
    #[cfg(test)]
    pub(crate) fn malformed_claim(&self) -> Option<&str> {
        match self {
            Error::MalformedClaim { claim, .. } => Some(claim),
            _ => None,
        }
    }

    /// The reason of the [`Error::MalformedClaim`] for `claim` that `result`
    /// fails with; panics on anything else. For tests.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn malformed_reason<T: std::fmt::Debug>(
        result: Result<T, Error>,
        claim: &str,
    ) -> String {
        match result {
            Err(Error::MalformedClaim {
                claim: name,
                reason,
            }) if name == claim => reason,
            other => panic!("expected a malformed {claim} claim, got {other:?}"),
        }
    }

    /// An [`Error::MalformedClaim`] for the claim named `claim`
    pub(crate) fn malformed(claim: &str, reason: impl Into<String>) -> Self {
        Error::MalformedClaim {
            claim: claim.to_string(),
            reason: reason.into(),
        }
    }
}
