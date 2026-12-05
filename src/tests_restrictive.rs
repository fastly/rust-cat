//! Restrictive CAT claims fail closed (CTA-5007-B 4.3.1.2, 4.3.1.4): a token
//! with catu, catm, catnip or catnetprint is rejected unless the context to
//! check the claim is given, or the caller declares the claim not relevant.

use crate::cat_claims::catnip;
use crate::constants::{cat_keys, cwt_keys, uri_components};
use crate::moqt::{MoqtAction, MoqtClaim, MoqtRequest, MoqtScope};
use crate::{
    catm, catnetprint, catu, header::Algorithm, token::TokenBuilder, CborValue, Error,
    FingerprintType, Token, VerificationOptions,
};
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
const JA4: &str = "t13d1516h2_8daaf6152771_b186095e22b6";

fn decoded(builder: TokenBuilder) -> Token {
    let built = builder.algorithm(Algorithm::HmacSha256).sign(KEY).unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn catu_claim() -> CborValue {
    let mut components = BTreeMap::new();
    components.insert(uri_components::HOST, catu::exact_match("cdn.example.com"));
    catu::create(components)
}

/// One token per restrictive claim, with the context that satisfies it.
fn cases() -> Vec<(&'static str, i32, Token, VerificationOptions)> {
    vec![
        (
            "catu",
            cat_keys::CATU,
            decoded(TokenBuilder::new().custom_cbor(cat_keys::CATU, catu_claim())),
            VerificationOptions::new().uri("https://cdn.example.com/a"),
        ),
        (
            "catm",
            cat_keys::CATM,
            decoded(
                TokenBuilder::new()
                    .custom_array(cat_keys::CATM, catm::create(vec!["GET"]).unwrap()),
            ),
            VerificationOptions::new().http_method("GET"),
        ),
        (
            "catnip",
            cat_keys::CATNIP,
            decoded(TokenBuilder::new().custom_array(
                cat_keys::CATNIP,
                catnip::create(vec!["203.0.113.0/24"]).unwrap(),
            )),
            VerificationOptions::new().client_ip("203.0.113.7".parse().unwrap()),
        ),
        (
            "catnetprint",
            cat_keys::CATNETPRINT,
            decoded(TokenBuilder::new().custom_cbor(
                cat_keys::CATNETPRINT,
                catnetprint::create(FingerprintType::JA4, JA4),
            )),
            VerificationOptions::new()
                .fingerprint_type(FingerprintType::JA4)
                .fingerprint_value(JA4),
        ),
    ]
}

#[test]
fn a_restrictive_claim_without_its_context_is_unverified() {
    for (name, key, token, with_context) in cases() {
        match token.verify_claims(&VerificationOptions::new()) {
            Err(Error::UnverifiedClaim(m)) => assert!(m.starts_with(name), "{name}: {m}"),
            other => panic!("{name}: expected UnverifiedClaim, got {other:?}"),
        }
        // The context runs the check, with no verify_* flag needed.
        token
            .verify_claims(&with_context)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Declared not relevant, it's accepted without context.
        token
            .verify_claims(&VerificationOptions::new().not_relevant([key]))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn the_context_alone_runs_the_check() {
    let token = decoded(TokenBuilder::new().custom_cbor(cat_keys::CATU, catu_claim()));
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new().uri("https://evil.example/a")),
        Err(Error::InvalidUriClaim(_))
    ));
    // The 0.5 flags still work, and still require their context.
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new().verify_catu(true)),
        Err(Error::UnverifiedClaim(m)) if m.contains("No URI provided")
    ));
}

#[test]
fn not_relevant_is_limited_and_must_not_contradict_the_context() {
    let bare = decoded(TokenBuilder::new());
    for key in [
        cwt_keys::AUD,
        cat_keys::CATV,
        cwt_keys::CNF,
        cat_keys::CATREPLAY,
        cat_keys::CATGEOISO3166,
        12345,
    ] {
        assert!(
            matches!(
                bare.verify_claims(&VerificationOptions::new().not_relevant([key])),
                Err(Error::InvalidOptions(_))
            ),
            "key {key}"
        );
    }
    for (name, key, _, with_context) in cases() {
        assert!(
            matches!(
                bare.verify_claims(&with_context.not_relevant([key])),
                Err(Error::InvalidOptions(m)) if m.contains(name)
            ),
            "{name}"
        );
    }
    assert!(matches!(
        bare.verify_claims(
            &VerificationOptions::new()
                .verify_catm(true)
                .not_relevant([cat_keys::CATM])
        ),
        Err(Error::InvalidOptions(_))
    ));
}

#[test]
fn catnetprint_is_named_by_its_key_whatever_label_it_is_read_under() {
    let token = decoded(
        TokenBuilder::new().custom_cbor(-70000, catnetprint::create(FingerprintType::JA4, JA4)),
    );
    let at = || VerificationOptions::new().catnetprint_label(-70000);
    assert!(matches!(
        token.verify_claims(&at()),
        Err(Error::UnverifiedClaim(_))
    ));
    token
        .verify_claims(&at().not_relevant([cat_keys::CATNETPRINT]))
        .unwrap();
    // Under the default label the claim at -70000 is unknown, and ignored.
    token.verify_claims(&VerificationOptions::new()).unwrap();
}

#[test]
fn claims_this_crate_does_not_implement_are_ignored() {
    // CTA-5007-B 4.3.1.5: recipients ignore claims they don't understand.
    let token = decoded(
        TokenBuilder::new()
            .custom_array(cat_keys::CATGEOISO3166, vec![CborValue::Text("US".into())])
            .custom_array(cat_keys::CATALPN, vec![CborValue::Bytes(b"h2".to_vec())])
            .custom_cbor(cat_keys::GEOHASH, CborValue::Text("9q8yy".into()))
            .custom_cbor(cat_keys::CATREPLAY, CborValue::Integer(1)),
    );
    // catreplay outside MoQ stays opt-in (4.6.6 makes rejection a MAY).
    token.verify_claims(&VerificationOptions::new()).unwrap();
}

#[test]
fn under_moq_catm_does_not_apply_but_catu_does() {
    let scope = || MoqtClaim::new(vec![MoqtScope::new([MoqtAction::Subscribe])]);
    let request = || MoqtRequest::track(MoqtAction::Subscribe, ["example.com"], "video");
    let moq = || {
        VerificationOptions::new()
            .verify_moqt(true)
            .moqt_request(request())
    };

    let with_catm = decoded(
        TokenBuilder::new()
            .custom_array(cat_keys::CATM, catm::create(vec!["GET"]).unwrap())
            .moqt(scope()),
    );
    with_catm.verify_claims(&moq()).expect("catm doesn't apply");
    // A method the caller does pass is still checked.
    assert!(matches!(
        with_catm.verify_claims(&moq().http_method("POST")),
        Err(Error::InvalidMethodClaim(_))
    ));

    let with_catu = decoded(
        TokenBuilder::new()
            .custom_cbor(cat_keys::CATU, catu_claim())
            .moqt(scope()),
    );
    assert!(matches!(
        with_catu.verify_claims(&moq()),
        Err(Error::UnverifiedClaim(m)) if m.starts_with("catu")
    ));
    // The relay passes the connection URI (for WebTransport, the session URL).
    with_catu
        .verify_claims(&moq().uri("https://cdn.example.com/moq"))
        .unwrap();
}
