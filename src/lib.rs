//! # Common Access Token (CAT)
//!
//! A Rust implementation of the Common Access Token specification, which is based on CBOR Object Signing and Encryption (COSE).
//!
//! ## Overview
//!
//! Common Access Tokens are compact, secure tokens designed for efficient transmission in resource-constrained environments.
//! They use CBOR encoding for smaller token sizes compared to JSON-based tokens like JWT.
//!
//! ## Features
//!
//! - CBOR-encoded tokens for compact representation
//! - Support for both COSE_Sign1 and COSE_Mac0 structures
//! - HMAC-SHA256 (HS256) authentication, plus ECDSA P-256 (ES256) and RSASSA-PSS (PS256) signatures
//! - Protected and unprotected headers
//! - Standard registered claims (issuer, subject, audience, expiration, etc.)
//! - Custom claims with string, binary, integer, and nested map values
//! - CAT-specific claims for URI validation (CATU), HTTP method restrictions (CATM),
//!   replay protection (CATREPLAY), and token renewal (CATR)
//! - Comprehensive token verification including CAT-specific claim validation
//! - Media over QUIC Transport scopes (`moqt`, `moqt-reval`) from draft-ietf-moq-c4m; see [`moqt`]
//!
//! ## Basic Example
//!
//! ```rust
//! use common_access_token::{Algorithm, KeyId, RegisteredClaims, TokenBuilder, VerificationOptions, VerifyingKey};
//! use common_access_token::current_timestamp;
//!
//! // Create a key for signing and verification
//! let key = b"my-secret-key-for-hmac-sha256";
//! let now = current_timestamp();
//!
//! // Create a token
//! let token = TokenBuilder::new()
//!     .algorithm(Algorithm::HmacSha256)
//!     .protected_key_id(KeyId::string("example-key-id"))
//!     .registered_claims(
//!         RegisteredClaims::new()
//!             .with_issuer("example-issuer")
//!             .with_subject("example-subject")
//!             .with_audience("example-audience")
//!             .with_expiration(now + 3600) // 1 hour from now
//!     )
//!     .custom_string(100, "custom-value")
//!     .sign(key)
//!     .expect("Failed to sign token");
//!
//! // Encode token to bytes
//! let token_bytes = token.to_bytes().expect("Failed to encode token");
//!
//! // Decode and verify the token
//! let decoded_token = common_access_token::Token::from_bytes(&token_bytes)
//!     .expect("Failed to decode token");
//!
//! // Verify the signature
//! decoded_token.verify_with_key(VerifyingKey::HmacSha256(key)).expect("Failed to verify signature");
//!
//! // Verify the claims
//! let options = VerificationOptions::new()
//!     .verify_exp(true)
//!     .expected_issuer("example-issuer")
//!     .expected_audience("example-audience");
//!
//! decoded_token.verify_claims(&options).expect("Failed to verify claims");
//! ```
//!
//! ## CAT-Specific Claims Example
//!
//! ```rust
//! use common_access_token::{
//!     Algorithm, KeyId, RegisteredClaims, TokenBuilder, VerificationOptions, VerifyingKey,
//!     cat_keys, catm, catr, catreplay, catu, uri_components, current_timestamp,
//!     catnetprint, FingerprintType
//! };
//! use std::collections::BTreeMap;
//!
//! // Create a key for signing and verification
//! let key = b"my-secret-key-for-hmac-sha256";
//! let now = current_timestamp();
//!
//! // Create CATU claim (URI restrictions)
//! let mut catu_components = BTreeMap::new();
//! // Restrict to https scheme
//! catu_components.insert(uri_components::SCHEME, catu::exact_match("https"));
//! // Restrict to example.com host
//! catu_components.insert(uri_components::HOST, catu::suffix_match(".example.com"));
//! // Restrict to paths starting with /api
//! catu_components.insert(uri_components::PATH, catu::prefix_match("/api"));
//!
//! // Create CATM claim (HTTP method restrictions)
//! let allowed_methods = vec!["GET", "HEAD"];
//!
//! // Create a token with CAT-specific claims
//! let token = TokenBuilder::new()
//!     .algorithm(Algorithm::HmacSha256)
//!     .protected_key_id(KeyId::string("example-key-id"))
//!     .registered_claims(
//!         RegisteredClaims::new()
//!             .with_issuer("example-issuer")
//!             .with_expiration(now + 3600)
//!     )
//!     // Add CAT-specific claims
//!     .custom_cbor(cat_keys::CATU, catu::create(catu_components))
//!     .custom_array(cat_keys::CATM, catm::create(allowed_methods).unwrap())
//!     .custom_cbor(cat_keys::CATREPLAY, catreplay::prohibited())
//!     .custom_cbor(cat_keys::CATNETPRINT, catnetprint::create(FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"))
//!     .sign(key)
//!     .expect("Failed to sign token");
//!
//! // Encode token to bytes
//! let token_bytes = token.to_bytes().expect("Failed to encode token");
//!
//! // Decode and verify the token
//! let decoded_token = common_access_token::Token::from_bytes(&token_bytes)
//!     .expect("Failed to decode token");
//!
//! // Verify signature
//! decoded_token.verify_with_key(VerifyingKey::HmacSha256(key)).expect("Failed to verify signature");
//!
//! // Verify standard claims and CAT-specific claims
//! let options = VerificationOptions::new()
//!     .verify_exp(true)
//!     .expected_issuer("example-issuer")
//!     // Add CAT-specific claim verification
//!     .verify_catu(true)
//!     .uri("https://api.example.com/api/users")
//!     .verify_catm(true)
//!     .http_method("GET")
//!     .verify_catreplay(true)
//!     .token_seen_before(false)
//!     // The token restricts the client's network fingerprint too. Pass
//!     // every piece of request context: a restrictive claim the verifier
//!     // can't check is rejected. Give each fingerprint computed for the
//!     // client; the claim is checked against the one of its type.
//!     .client_fingerprints([
//!         (FingerprintType::JA3, "e7d705a3286e19ea42f587b344ee6865"),
//!         (FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
//!     ]);
//!
//! decoded_token.verify_claims(&options).expect("Failed to verify all claims");
//! ```

// The crate has no unsafe code, and keeps it that way.
#![forbid(unsafe_code)]

pub mod cat_claims;
pub mod catu_claim;
pub mod claims;
pub mod constants;
pub mod error;
pub mod header;
pub mod moqt;
pub mod token;
pub mod utils;

#[cfg(test)]
mod tests_clock;

pub use cat_claims::{
    catalpn, catdpop, catgeoalt, catgeocoord, catgeoiso3166, cath, catif, catifdata, catm,
    catnetprint, catnip, catpor, catr, catreplay, cattpk, catu, catv, geohash,
};
pub use catu_claim::{CatuClaim, UriComponent, UriMatch};
pub use claims::{Audience, Claims, RegisteredClaims};
pub use constants::{
    cat_keys, claim_label, claim_name, cnf_methods, cose_algs, cose_labels, cwt_keys, match_types,
    moqt_actions, moqt_keys, moqt_match_types, netprint_params, renewal_params, renewal_types,
    replay_values, uri_components, FingerprintType,
};
pub use error::{Error, ErrorCategory};
pub use header::{
    Algorithm, AlgorithmClass, CborValue, Header, HeaderMap, KeyId, MapKey, VerifyingKey,
};
pub use token::{Token, TokenBuilder, VerificationOptions};
pub use utils::current_timestamp;

pub use moqt::{
    parse_moqt_reval, BinMatch, MoqtAction, MoqtClaim, MoqtClaimLabels, MoqtRequest,
    MoqtRevalidation, MoqtScope, MoqtTarget,
};

/// Re-export minicbor for users of this crate
pub use minicbor;

#[cfg(test)]
mod tests_cose;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_audience;
#[cfg(test)]
mod tests_builders;
#[cfg(test)]
mod tests_catdpop;
#[cfg(test)]
mod tests_cath;
#[cfg(test)]
mod tests_catif;
#[cfg(test)]
mod tests_catm;
#[cfg(test)]
mod tests_catnetprint;
#[cfg(test)]
mod tests_catnip;
#[cfg(test)]
mod tests_cattpk;
#[cfg(test)]
mod tests_catu;
#[cfg(test)]
mod tests_catu_claim;
#[cfg(test)]
mod tests_catv;
#[cfg(test)]
mod tests_cbor_tags;
#[cfg(test)]
mod tests_claims_map;
#[cfg(test)]
mod tests_client_fingerprints;
#[cfg(test)]
mod tests_cnf;
#[cfg(test)]
mod tests_cta_vectors;
#[cfg(test)]
mod tests_encode_depth;
#[cfg(test)]
mod tests_error_category;
#[cfg(test)]
mod tests_geo;
#[cfg(test)]
mod tests_hmac_context;
#[cfg(test)]
mod tests_kid;
#[cfg(test)]
mod tests_map_keys;
#[cfg(test)]
mod tests_may_claims;
#[cfg(test)]
mod tests_may_verification;
#[cfg(test)]
mod tests_moqt;
#[cfg(test)]
mod tests_names;
#[cfg(test)]
mod tests_refuse_unchecked;
#[cfg(test)]
mod tests_regex_limit;
#[cfg(test)]
mod tests_restrictive;
#[cfg(test)]
mod tests_supported_claims;
#[cfg(test)]
mod tests_well_formed;
