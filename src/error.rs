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

    /// Invalid claim value
    #[error("Invalid claim value: {0}")]
    InvalidClaimValue(String),

    /// A registered claim (RFC 8392 §3.1) is present but has the wrong type or
    /// an invalid value
    #[error("Invalid registered claim: {0}")]
    InvalidRegisteredClaim(String),

    /// Invalid URI claim
    #[error("Invalid URI claim: {0}")]
    InvalidUriClaim(String),

    /// The `cath` (request header) claim is malformed, or the request's
    /// headers don't satisfy it (CTA-5007-B 4.6.13)
    #[error("Invalid header claim: {0}")]
    InvalidHeaderClaim(String),

    /// The `catalpn` claim is malformed, or the request's TLS ALPN doesn't
    /// satisfy it (CTA-5007-B 4.6.12)
    #[error("Invalid ALPN claim: {0}")]
    InvalidAlpnClaim(String),

    /// A geographic claim (`catgeoiso3166`, `geohash`) is malformed, or the
    /// client's location doesn't satisfy it (CTA-5007-B 4.6.14, 4.6.16)
    #[error("Invalid geographic claim: {0}")]
    InvalidGeoClaim(String),

    /// Invalid method claim
    #[error("Invalid method claim: {0}")]
    InvalidMethodClaim(String),

    /// Invalid renewal claim
    #[error("Invalid renewal claim: {0}")]
    InvalidRenewalClaim(String),

    /// Token replay violation
    #[error("Token replay violation: {0}")]
    ReplayViolation(String),

    /// Invalid Network Fingerprint (catnetprint) claim
    #[error("Invalid Network Fingerprint claim: {0}")]
    InvalidNetworkFingerprintClaim(String),

    /// The client isn't in a network the CATNIP claim allows, or the claim is
    /// malformed or carries entries CTA-5007-B 4.6.9 forbids
    #[error("Invalid network claim: {0}")]
    InvalidNetworkClaim(String),

    /// Invalid MoQ Transport (moqt or moqt-reval) claim
    #[error("Invalid MoQ claim: {0}")]
    InvalidMoqtClaim(String),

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

    /// The token carries a claim the verifier was required to check but
    /// wasn't configured for, such as an `aud` with no expected audience set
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
