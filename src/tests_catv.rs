//! The `catv` claim (CTA-5007-B 4.6.8): an absent claim is version 1, a
//! present one must be the unsigned integer 1, and "A recipient MUST reject a
//! token with an unsupported version number". Skipping the check is an
//! explicit, non-conformant opt-out.

use crate::tests::build_mac0_token_bytes;
use crate::{cat_keys, catv, header::Algorithm, token::TokenBuilder, CborValue, Error, Token};
use crate::{VerificationOptions, VerifyingKey};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
/// Protected header {1: 5} (alg: HMAC 256/256).
const PROTECTED: &[u8] = &[0xa1, 0x01, 0x05];
/// The claim key 310, as a CBOR unsigned integer.
const CATV_KEY: &[u8] = &[0x19, 0x01, 0x36];

/// A signed, decoded token whose only claim is `catv`, encoded as given.
fn with_catv(value: &[u8]) -> Result<Token, Error> {
    let mut payload = vec![0xa1];
    payload.extend_from_slice(CATV_KEY);
    payload.extend_from_slice(value);
    let token = Token::from_bytes(&build_mac0_token_bytes(PROTECTED, &payload, KEY))?;
    token.verify_with_key(VerifyingKey::HmacSha256(KEY))?;
    Ok(token)
}

fn verify(token: &Token) -> Result<(), Error> {
    token.verify_claims(&VerificationOptions::new())
}

fn verify_skipping(token: &Token) -> Result<(), Error> {
    token.verify_claims(&VerificationOptions::new().skip_catv_check(true))
}

#[test]
fn version_1_is_accepted() {
    // An absent catv is version 1.
    let token = Token::from_bytes(&build_mac0_token_bytes(PROTECTED, &[0xa0], KEY)).unwrap();
    verify(&token).expect("no catv");
    verify(&with_catv(&[0x01]).unwrap()).expect("catv 1");
    // A non-preferred encoding of 1 is still the unsigned integer 1.
    verify(&with_catv(&[0x18, 0x01]).unwrap()).expect("catv 1, one-byte argument");
    verify(&with_catv(&[0x1a, 0, 0, 0, 1]).unwrap()).expect("catv 1, four-byte argument");
}

#[test]
fn other_versions_are_unsupported() {
    for (value, version) in [
        (&[0x02][..], 2),
        (&[0x00][..], 0),
        (&[0x1a, 0xff, 0xff, 0xff, 0xff][..], u64::from(u32::MAX)),
    ] {
        let token = with_catv(value).unwrap();
        match verify(&token) {
            Err(Error::UnsupportedVersion(v)) => assert_eq!(v, version),
            other => panic!("catv {version}: expected UnsupportedVersion, got {other:?}"),
        }
        verify_skipping(&token).expect("skipped");
    }
}

#[test]
fn values_of_other_types_are_malformed() {
    for (value, what) in [
        (&[0x20][..], "-1"),
        (&[0x61, b'1'][..], "text \"1\""),
        (&[0xf9, 0x3c, 0x00][..], "f16 1.0"),
        (&[0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0][..], "f64 1.0"),
        (&[0xf5][..], "true"),
        (&[0xf6][..], "null"),
        (&[0xc1, 0x01][..], "tag 1 around 1"),
        (&[0x81, 0x01][..], "[1]"),
        (&[0xa0][..], "{}"),
        (&[0x41, 0x01][..], "bytes h'01'"),
    ] {
        let token = with_catv(value).unwrap_or_else(|e| panic!("{what}: {e}"));
        match verify(&token) {
            Err(Error::MalformedClaim { claim, reason: m }) if claim == "catv" => {
                assert!(m.contains("unsigned integer 1"), "{what}: {m}")
            }
            other => panic!("{what}: expected a malformed catv, got {other:?}"),
        }
        verify_skipping(&token).unwrap_or_else(|e| panic!("{what} skipped: {e}"));
    }
}

#[test]
fn an_unsigned_integer_beyond_i64_fails_to_decode() {
    let result = with_catv(&[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert!(matches!(result, Err(Error::InvalidFormat(_))), "{result:?}");
}

#[test]
fn the_version_is_checked_before_other_claims() {
    // {4: 1000 (exp), 310: 2}
    let payload = [0xa2, 0x04, 0x19, 0x03, 0xe8, 0x19, 0x01, 0x36, 0x02];
    let token = Token::from_bytes(&build_mac0_token_bytes(PROTECTED, &payload, KEY)).unwrap();
    let at = |options: VerificationOptions| token.verify_claims(&options.now(2000));
    assert!(matches!(
        at(VerificationOptions::new()),
        Err(Error::UnsupportedVersion(2))
    ));
    // Skipping the version check leaves the others in place.
    assert!(matches!(
        at(VerificationOptions::new().skip_catv_check(true)),
        Err(Error::Expired)
    ));
}

#[test]
fn builder_tokens_round_trip() {
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATV, catv::create())
        .sign(KEY)
        .unwrap();
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    verify(&decoded).expect("catv::create() is version 1");

    // The builder still mints other versions, for testing recipients.
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATV, CborValue::Integer(2))
        .sign(KEY)
        .unwrap();
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert!(matches!(
        verify(&decoded),
        Err(Error::UnsupportedVersion(2))
    ));
}
