//! The catnetprint claim key: a provisional private-use value, which
//! verifiers can override.

use crate::{
    cat_keys, catnetprint, header::Algorithm, moqt_keys, token::TokenBuilder, Error,
    FingerprintType, Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
const JA4: &str = "t13d1516h2_8daaf6152771_b186095e22b6";

fn token_at(label: i32) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(label, catnetprint::create(FingerprintType::JA4, JA4))
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn options(value: &str) -> VerificationOptions {
    VerificationOptions::new()
        .verify_catnetprint(true)
        .fingerprint_type(FingerprintType::JA4)
        .fingerprint_value(value)
}

#[test]
fn the_key_is_private_use_and_clear_of_moqt() {
    // RFC 8392 9.1: keys below -65536 are reserved for private use.
    assert_eq!(cat_keys::CATNETPRINT, -66000);
    assert_ne!(cat_keys::CATNETPRINT, moqt_keys::MOQT);
    assert_ne!(cat_keys::CATNETPRINT, moqt_keys::MOQT_REVAL);
}

#[test]
fn a_decoded_token_is_checked_under_the_default_key() {
    let token = token_at(cat_keys::CATNETPRINT);
    token.verify_claims(&options(JA4)).expect("matching");
    assert!(matches!(
        token.verify_claims(&options("other")),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
}

#[test]
fn verifiers_can_read_the_claim_under_another_key() {
    let token = token_at(-70000);
    // Under the default key the token has no fingerprint claim to check.
    token
        .verify_claims(&options("other"))
        .expect("not read at the default key");
    assert!(matches!(
        token.verify_claims(&options("other").catnetprint_label(-70000)),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
    token
        .verify_claims(&options(JA4).catnetprint_label(-70000))
        .expect("matching");
}

#[test]
fn the_former_key_324_is_no_longer_read() {
    let token = token_at(324);
    token
        .verify_claims(&options("other"))
        .expect("324 is an unknown claim now");
}
