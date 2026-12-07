//! Error types for the Common Access Token library

use std::io::Error as IoError;
use thiserror::Error;

/// Errors that can occur when working with Common Access Tokens
///
/// This enum is marked `#[non_exhaustive]`: new error variants can be added
/// without it being a breaking change, so downstream `match` expressions must
/// include a wildcard arm.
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

impl Error {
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
