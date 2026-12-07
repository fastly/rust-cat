//! The `cattpk` (TLS public key) claim, CTA-5007-B 4.6.18, checked against
//! the keys of the client's certificate chain
//! (`VerificationOptions::client_certificate_keys`)

use crate::constants::cat_keys;
use crate::{
    cattpk, header::Algorithm, token::TokenBuilder, CborValue, Error, Token, VerificationOptions,
};
use p256::pkcs8::EncodePublicKey;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

/// A P-256 public key, as DER SubjectPublicKeyInfo
fn spki(seed: u8) -> Vec<u8> {
    p256::SecretKey::from_slice(&[seed; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn token(claim: CborValue) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATTPK, claim)
        .sign(KEY)
        .unwrap()
}

fn presenting(keys: Vec<Vec<u8>>) -> VerificationOptions {
    VerificationOptions::new().client_certificate_keys(keys)
}

#[track_caller]
fn tls_key_message(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidTlsKeyClaim(msg)) => msg,
        other => panic!("expected InvalidTlsKeyClaim, got {other:?}"),
    }
}

#[test]
fn a_matching_certificate_anywhere_in_the_chain_satisfies_the_claim() {
    let t = token(cattpk::create(&spki(1)).unwrap());
    t.verify_claims(&presenting(vec![spki(1)])).unwrap();
    // 4.6.18: "a certificate in the client certificate chain"
    t.verify_claims(&presenting(vec![spki(2), spki(3), spki(1)]))
        .unwrap();
}

#[test]
fn a_chain_without_the_key_is_rejected() {
    let t = token(cattpk::create(&spki(1)).unwrap());
    assert_eq!(
        tls_key_message(t.verify_claims(&presenting(vec![spki(2), spki(3)]))),
        "cattpk: no certificate in the client's chain has the token's public key"
    );
    // A well-formed claim: the failure is the client's
    t.check_well_formed(&presenting(vec![spki(2)])).unwrap();
}

#[test]
fn no_certificate_rejects_every_cattpk_token() {
    let t = token(cattpk::create(&spki(1)).unwrap());
    assert_eq!(
        tls_key_message(t.verify_claims(&presenting(vec![]))),
        "cattpk: the token requires a client certificate, and the client presented none"
    );
}

#[test]
fn without_the_keys_the_claim_is_ignored() {
    // Recipients MAY support cattpk (4.6.18), and 4.5 has them ignore claims
    // they don't
    let t = token(cattpk::create(&spki(1)).unwrap());
    t.verify_claims(&VerificationOptions::new()).unwrap();
    // A malformed claim too, unless cattpk is supported
    let malformed = token(CborValue::Bytes(vec![1, 2, 3]));
    malformed
        .verify_claims(&VerificationOptions::new())
        .unwrap();
    Error::malformed_reason(
        malformed.verify_claims(&VerificationOptions::new().supported_claims([cat_keys::CATTPK])),
        "cattpk",
    );
}

#[test]
fn a_malformed_claim_is_malformed_once_the_keys_are_given() {
    for claim in [
        CborValue::Bytes(vec![1, 2, 3]),
        CborValue::Text("key".into()),
    ] {
        let t = token(claim);
        for result in [
            t.check_well_formed(&presenting(vec![spki(1)])),
            t.verify_claims(&presenting(vec![spki(1)])),
            t.verify_claims(&presenting(vec![])),
        ] {
            Error::malformed_reason(result, "cattpk");
        }
    }
}

#[test]
fn keys_are_compared_byte_for_byte() {
    // The same key, as an SPKI with its point compressed: a different, still
    // valid, encoding
    use p256::elliptic_curve::sec1::ToSec1Point;
    let point = p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_sec1_point(true);
    let mut compressed = vec![
        0x30, 0x39, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x22, 0x00,
    ];
    compressed.extend_from_slice(point.as_bytes());
    assert!(crate::cat_claims::cattpk::check_key(&compressed).is_ok());
    assert_ne!(compressed, spki(1));

    let t = token(cattpk::create(&spki(1)).unwrap());
    tls_key_message(t.verify_claims(&presenting(vec![compressed])));
}

#[test]
fn a_key_that_isnt_an_spki_is_an_invalid_option() {
    let t = token(cattpk::create(&spki(1)).unwrap());
    let options = presenting(vec![spki(1), b"a certificate".to_vec()]);
    match t.verify_claims(&options) {
        Err(Error::InvalidOptions(msg)) => assert!(
            msg.starts_with("client_certificate_keys: key 1 isn't a DER SubjectPublicKeyInfo"),
            "{msg}"
        ),
        other => panic!("expected InvalidOptions, got {other:?}"),
    }
    // Checked whether or not the token has a cattpk claim
    let plain = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    assert!(matches!(
        plain.check_well_formed(&options),
        Err(Error::InvalidOptions(_))
    ));
}
