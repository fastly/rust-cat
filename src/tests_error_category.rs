//! `Error::category` sorts every variant into the kind of failure a
//! recipient answers differently: a malformed token, one not signed with a
//! key it accepts, a request the token excludes, expiry, missing context, or
//! the recipient's own configuration.

use std::collections::BTreeMap;

use crate::{
    cat_keys, catu, cnf_methods, current_timestamp, cwt_keys, header::Algorithm,
    token::TokenBuilder, uri_components, CborValue, Error, ErrorCategory, MoqtAction, MoqtClaim,
    MoqtRequest, MoqtScope, RegisteredClaims, Token, VerificationOptions, VerifyingKey,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn text(s: &str) -> String {
    s.to_string()
}

#[test]
fn every_variant_has_its_category() {
    use ErrorCategory::*;
    let cases = [
        (
            Error::CborDecode(minicbor::decode::Error::end_of_input()),
            Malformed,
        ),
        (Error::InvalidFormat(text("x")), Malformed),
        (Error::UnsupportedCriticalHeader(text("x")), Malformed),
        (
            Error::StructureTagMismatch {
                tag: 17,
                algorithm: Algorithm::Es256,
                expected: 18,
            },
            Malformed,
        ),
        (Error::InvalidRegisteredClaim(text("x")), Malformed),
        (Error::malformed("catu", "x"), Malformed),
        (Error::UnsupportedVersion(2), Malformed),
        (Error::SignatureVerification, Untrusted),
        (Error::InvalidAlgorithm(text("x")), Untrusted),
        (Error::InvalidIssuer, Unauthorized),
        (Error::InvalidAudience, Unauthorized),
        (Error::MissingClaim(text("exp")), Unauthorized),
        (Error::InvalidUriClaim(text("x")), Unauthorized),
        (Error::InvalidHeaderClaim(text("x")), Unauthorized),
        (Error::InvalidAlpnClaim(text("x")), Unauthorized),
        (Error::InvalidTlsKeyClaim(text("x")), Unauthorized),
        (Error::InvalidGeoClaim(text("x")), Unauthorized),
        (Error::InvalidMethodClaim(text("x")), Unauthorized),
        (Error::ReplayViolation(text("x")), Unauthorized),
        (
            Error::InvalidNetworkFingerprintClaim(text("x")),
            Unauthorized,
        ),
        (Error::InvalidNetworkClaim(text("x")), Unauthorized),
        (Error::MoqtNotAuthorized(text("x")), Unauthorized),
        (Error::Expired, Expired),
        (Error::NotYetValid, NotYetValid),
        (Error::UnverifiedClaim(text("x")), Unverifiable),
        (Error::MoqtDpopRequired(text("x")), Unverifiable),
        (Error::MoqtRevalidationUnsupported(text("x")), Unverifiable),
        (Error::InvalidClaimValue(text("x")), Unverifiable),
        (Error::InvalidOptions(text("x")), Recipient),
        (Error::InvalidKey(text("x")), Recipient),
        (
            Error::CborEncode(minicbor::encode::Error::message("x")),
            Recipient,
        ),
        (
            Error::CborEncodeInfallible(minicbor::encode::Error::message("x")),
            Recipient,
        ),
        (Error::Other(text("x")), Recipient),
    ];
    // One case per variant. `category` has no wildcard arm, so a new variant
    // won't compile without a category; add its case here too.
    assert_eq!(cases.len(), 33);
    for (error, category) in cases {
        assert_eq!(error.category(), category, "{error:?}");
    }
}

/// A signed, decoded token with `claims` and, if given, one custom claim
fn decoded(claims: RegisteredClaims, custom: Option<(i32, CborValue)>) -> Token {
    let mut builder = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(claims);
    if let Some((key, value)) = custom {
        builder = builder.custom_cbor(key, value);
    }
    let token = builder.sign(KEY).unwrap();
    Token::from_bytes(&token.to_bytes().unwrap()).unwrap()
}

/// A `catu` claim matching the host exactly
fn catu_host(host: &str) -> CborValue {
    let mut components = BTreeMap::new();
    components.insert(uri_components::HOST, catu::exact_match(host));
    catu::create(components)
}

#[test]
fn an_expired_token_is_expired() {
    let token = decoded(
        RegisteredClaims::new().with_expiration(current_timestamp() - 60),
        None,
    );
    let error = token
        .verify_claims(&VerificationOptions::new())
        .unwrap_err();
    assert_eq!(error.category(), ErrorCategory::Expired);
}

#[test]
fn a_token_not_yet_valid_is_not_yet_valid() {
    let token = decoded(
        RegisteredClaims::new().with_not_before(current_timestamp() + 3600),
        None,
    );
    let error = token
        .verify_claims(&VerificationOptions::new())
        .unwrap_err();
    assert_eq!(error.category(), ErrorCategory::NotYetValid);
}

#[test]
fn a_bad_signature_is_untrusted() {
    let token = decoded(RegisteredClaims::new(), None);
    let other_key = b"another-key-for-hmac-sha256-algorithm";
    let error = token
        .verify_with_key(VerifyingKey::HmacSha256(other_key))
        .unwrap_err();
    assert!(matches!(error, Error::SignatureVerification), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Untrusted);
}

#[test]
fn an_algorithm_other_than_the_keys_is_untrusted() {
    let token = decoded(RegisteredClaims::new(), None);
    let error = token
        .verify_with_key(VerifyingKey::Es256(b"not checked: alg is compared first"))
        .unwrap_err();
    assert!(matches!(error, Error::InvalidAlgorithm(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Untrusted);
}

#[test]
fn a_request_the_token_excludes_is_unauthorized() {
    let token = decoded(
        RegisteredClaims::new(),
        Some((cat_keys::CATU, catu_host("cdn.example.com"))),
    );
    let options = VerificationOptions::new().uri("https://other.example.com/a");
    let error = token.verify_claims(&options).unwrap_err();
    assert!(matches!(error, Error::InvalidUriClaim(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Unauthorized);
}

#[test]
fn a_malformed_claim_is_malformed() {
    // catv must be the unsigned integer 1 (CTA-5007-B 4.6.8).
    let token = decoded(
        RegisteredClaims::new(),
        Some((cat_keys::CATV, CborValue::Text("1".into()))),
    );
    let error = token
        .verify_claims(&VerificationOptions::new())
        .unwrap_err();
    assert_eq!(error.malformed_claim(), Some("catv"));
    assert_eq!(error.category(), ErrorCategory::Malformed);
}

#[test]
fn a_token_that_does_not_decode_is_malformed() {
    let error = Token::from_bytes(&[0x84, 0x40]).unwrap_err();
    assert_eq!(error.category(), ErrorCategory::Malformed);
}

#[test]
fn missing_context_is_unverifiable() {
    // A catu claim, but no request URI to check it against.
    let token = decoded(
        RegisteredClaims::new(),
        Some((cat_keys::CATU, catu_host("cdn.example.com"))),
    );
    let error = token
        .verify_claims(&VerificationOptions::new())
        .unwrap_err();
    assert!(matches!(error, Error::UnverifiedClaim(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Unverifiable);
}

#[test]
fn an_unconfirmed_proof_of_possession_is_unverifiable_with_or_without_moqt() {
    // The crate knows only that no proof was confirmed, not that the client
    // failed one, so it's the same category under MoQ as elsewhere.
    let cnf = CborValue::map(BTreeMap::from([(
        cnf_methods::JKT,
        CborValue::Bytes(vec![0xab; 32]),
    )]));
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .moqt(MoqtClaim::new(vec![MoqtScope::new([
            MoqtAction::Subscribe,
        ])]))
        .custom_cbor(cwt_keys::CNF, cnf)
        .sign(KEY)
        .unwrap();
    let token = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();

    let error = token
        .verify_claims(&VerificationOptions::new())
        .unwrap_err();
    assert!(matches!(error, Error::UnverifiedClaim(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Unverifiable);

    let moqt = VerificationOptions::new()
        .verify_moqt(true)
        .moqt_request(MoqtRequest::track(MoqtAction::Subscribe, ["a"], "t"));
    let error = token.verify_claims(&moqt).unwrap_err();
    assert!(matches!(error, Error::MoqtDpopRequired(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Unverifiable);
}

#[test]
fn contradictory_options_are_the_recipients() {
    let token = decoded(RegisteredClaims::new(), None);
    let options = VerificationOptions::new()
        .skip_audience_check(true)
        .expected_audience("cdn");
    let error = token.verify_claims(&options).unwrap_err();
    assert!(matches!(error, Error::InvalidOptions(_)), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Recipient);
}
