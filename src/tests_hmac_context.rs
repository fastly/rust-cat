//! HMAC tokens are verified over the COSE_Mac0 structure only (RFC 9052
//! 6.3); the legacy "Signature1" form needs an explicit, non-conformant
//! opt-in.

use crate::tests::build_hmac_token_bytes;
use crate::{Error, Token, VerifyingKey};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
/// Protected header {1: 5} (alg: HMAC 256/256).
const PROTECTED: &[u8] = &[0xa1, 0x01, 0x05];
/// {1: "issuer"}
const PAYLOAD: &[u8] = &[0xa1, 0x01, 0x66, b'i', b's', b's', b'u', b'e', b'r'];

fn token(context: &str) -> Token {
    Token::from_bytes(&build_hmac_token_bytes(context, PROTECTED, PAYLOAD, KEY)).unwrap()
}

#[test]
fn a_mac0_token_verifies_either_way() {
    let token = token("MAC0");
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .unwrap();
    token.verify_hmac_allowing_legacy_sign1(KEY).unwrap();
}

#[test]
fn a_mac_over_signature1_needs_the_legacy_opt_in() {
    let token = token("Signature1");
    assert!(matches!(
        token.verify_with_key(VerifyingKey::HmacSha256(KEY)),
        Err(Error::SignatureVerification)
    ));
    token.verify_hmac_allowing_legacy_sign1(KEY).unwrap();
}

#[test]
fn the_legacy_opt_in_still_checks_the_key() {
    for context in ["MAC0", "Signature1"] {
        assert!(matches!(
            token(context).verify_hmac_allowing_legacy_sign1(b"another-key-another-key-another-k"),
            Err(Error::SignatureVerification)
        ));
    }
    // Any other context is rejected by both.
    let other = token("Signature");
    assert!(other.verify_hmac_allowing_legacy_sign1(KEY).is_err());
}
