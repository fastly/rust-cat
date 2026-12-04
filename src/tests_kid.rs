//! Key IDs (RFC 9052 3.1): a `kid` is a byte string, so `KeyId::String` is
//! written as its UTF-8 bytes; a text `kid` from an older token still decodes.

use std::collections::HashSet;

use crate::tests::build_mac0_token_bytes;
use crate::{
    header::Algorithm, token::TokenBuilder, CborValue, Header, KeyId, MapKey, Token, VerifyingKey,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

#[test]
fn a_string_key_id_is_written_as_bytes() {
    let header = Header::new()
        .with_protected_key_id(KeyId::string("k1"))
        .with_unprotected_key_id(KeyId::string("k2"));
    assert_eq!(
        header.protected.get(&MapKey::from(4)),
        Some(&CborValue::Bytes(b"k1".to_vec()))
    );
    assert_eq!(
        header.unprotected.get(&MapKey::from(4)),
        Some(&CborValue::Bytes(b"k2".to_vec()))
    );
}

#[test]
fn string_and_binary_key_ids_produce_the_same_token() {
    let sign = |kid: KeyId| {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .protected_key_id(kid)
            .sign(KEY)
            .unwrap()
            .to_bytes()
            .unwrap()
    };
    assert_eq!(
        sign(KeyId::string("key-2026")),
        sign(KeyId::binary(b"key-2026".to_vec()))
    );
}

#[test]
fn a_decoded_string_key_id_still_matches_and_reads_as_text() {
    let bytes = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .protected_key_id(KeyId::string("key-2026"))
        .sign(KEY)
        .unwrap()
        .to_bytes()
        .unwrap();
    let token = Token::from_bytes(&bytes).unwrap();
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .unwrap();
    let kid = token.header.key_id().unwrap();
    assert!(matches!(kid, KeyId::Binary(_)));
    // Equal to the key ID it was made from, and usable as a map key.
    assert_eq!(kid, KeyId::string("key-2026"));
    let known: HashSet<KeyId> = [KeyId::string("key-2026")].into();
    assert!(known.contains(&kid));
    assert_eq!(token.header.key_id_text().as_deref(), Some("key-2026"));
}

#[test]
fn a_text_key_id_from_an_older_token_still_decodes() {
    // Protected header {1: 5 (HMAC 256/256), 4: "k1"}, as earlier versions
    // wrote a string key ID.
    let protected = [0xa2, 0x01, 0x05, 0x04, 0x62, b'k', b'1'];
    let bytes = build_mac0_token_bytes(&protected, &[0xa0], KEY);
    let token = Token::from_bytes(&bytes).unwrap();
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .unwrap();
    assert!(matches!(token.header.key_id(), Some(KeyId::String(_))));
    assert_eq!(token.header.key_id(), Some(KeyId::binary(b"k1".to_vec())));
    assert_eq!(token.header.key_id_text().as_deref(), Some("k1"));
    // Re-encoding an unmodified token keeps the signed bytes.
    assert_eq!(token.to_bytes().unwrap(), bytes);
}

#[test]
fn binary_key_ids_that_are_not_utf8_have_no_text() {
    let kid = KeyId::binary(vec![0xff, 0x00]);
    assert_eq!(kid.as_text(), None);
    assert_eq!(Header::new().with_protected_key_id(kid).key_id_text(), None);
    assert_ne!(KeyId::binary(vec![1]), KeyId::string("1"));
}
