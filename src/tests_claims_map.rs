//! Boolean claim values, and `Token::claims_map`.

use crate::tests::build_mac0_token_bytes;
use crate::{
    cat_keys, header::Algorithm, token::TokenBuilder, Audience, CborValue, MapKey,
    RegisteredClaims, Token, VerificationOptions, VerifyingKey,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
/// Protected header {1: 5} (alg: HMAC 256/256).
const PROTECTED: &[u8] = &[0xa1, 0x01, 0x05];

#[test]
fn unknown_claims_with_booleans_are_decoded_and_ignored() {
    // {1: "issuer", 999: true, 1000: [false, {1: true}]}
    let payload = [
        0xa3, 0x01, 0x66, b'i', b's', b's', b'u', b'e', b'r', 0x19, 0x03, 0xe7, 0xf5, 0x19, 0x03,
        0xe8, 0x82, 0xf4, 0xa1, 0x01, 0xf5,
    ];
    let bytes = build_mac0_token_bytes(PROTECTED, &payload, KEY);
    let token = Token::from_bytes(&bytes).expect("a token with boolean claims decodes");
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .expect("MAC");
    token
        .verify_claims(&VerificationOptions::new().expected_issuer("issuer"))
        .expect("unknown claims are ignored");
    assert_eq!(token.get_custom_claim(999), Some(&CborValue::Bool(true)));
    let mut nested = std::collections::BTreeMap::new();
    nested.insert(1, CborValue::Bool(true));
    assert_eq!(
        token.get_custom_claim(1000),
        Some(&CborValue::Array(vec![
            CborValue::Bool(false),
            CborValue::map(nested)
        ]))
    );
    // Re-encoding reproduces the signed bytes.
    assert_eq!(token.to_bytes().unwrap(), bytes);
}

#[test]
fn boolean_claims_encode_as_cbor_simple_values() {
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(999, CborValue::Bool(true))
        .custom_cbor(1000, CborValue::Bool(false))
        .sign(KEY)
        .unwrap();
    let map = token.claims_map().unwrap();
    assert_eq!(map.get(&MapKey::from(999)), Some(&CborValue::Bool(true)));
    assert_eq!(map.get(&MapKey::from(1000)), Some(&CborValue::Bool(false)));
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    decoded
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .unwrap();
    assert_eq!(decoded.get_custom_claim(999), Some(&CborValue::Bool(true)));
    // 0xf5 is true, 0xf4 is false (RFC 8949 3.3).
    let bytes = decoded.to_bytes().unwrap();
    assert!(bytes.windows(4).any(|w| w == [0x19, 0x03, 0xe7, 0xf5]));
    assert!(bytes.windows(4).any(|w| w == [0x19, 0x03, 0xe8, 0xf4]));
}

#[test]
fn claims_map_keeps_registered_claims_as_encoded() {
    // {1: "iss", 3: ["a", "b"], 4: 1900000000.5 (f64), 312: {}}
    let mut payload = vec![
        0xa4, 0x01, 0x63, b'i', b's', b's', 0x03, 0x82, 0x61, b'a', 0x61, b'b',
    ];
    payload.extend_from_slice(&[0x04, 0xfb]);
    payload.extend_from_slice(&1_900_000_000.5f64.to_be_bytes());
    payload.extend_from_slice(&[0x19, 0x01, 0x38, 0xa0]);
    let token = Token::from_bytes(&build_mac0_token_bytes(PROTECTED, &payload, KEY)).unwrap();

    let map = token.claims_map().unwrap();
    assert_eq!(
        map.get(&MapKey::from(1)),
        Some(&CborValue::Text("iss".into()))
    );
    assert_eq!(
        map.get(&MapKey::from(3)),
        Some(&CborValue::Array(vec![
            CborValue::Text("a".into()),
            CborValue::Text("b".into())
        ]))
    );
    assert_eq!(
        map.get(&MapKey::from(4)),
        Some(&CborValue::Float(1_900_000_000.5))
    );
    assert_eq!(
        map.get(&MapKey::from(cat_keys::CATU)),
        Some(&CborValue::Map(Default::default()))
    );
    assert_eq!(map.len(), 4);
    // The typed view keeps the array aud, but holds exp as whole seconds.
    assert_eq!(
        token.audience(),
        Some(&crate::Audience::from(vec!["a", "b"]))
    );
    assert_eq!(token.audiences(), vec!["a", "b"]);
    assert_eq!(token.expiration(), Some(1_900_000_000));
}

#[test]
fn claims_map_follows_modified_claims() {
    let mut token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_issuer("before"))
        .custom_cbor(100, CborValue::Integer(1))
        .sign(KEY)
        .unwrap();
    assert_eq!(
        token.claims_map().unwrap().get(&MapKey::from(1)),
        Some(&CborValue::Text("before".into()))
    );
    token.claims.registered.iss = Some("after".into());
    token.claims.custom.remove(&MapKey::from(100));
    let map = token.claims_map().unwrap();
    assert_eq!(
        map.get(&MapKey::from(1)),
        Some(&CborValue::Text("after".into()))
    );
    assert_eq!(map.get(&MapKey::from(100)), None);
}

#[test]
fn modifying_claims_keeps_an_array_aud() {
    // {3: ["relay-a", "relay-b"], 4: 2000000000}
    let mut payload = vec![0xa2, 0x03, 0x82, 0x67];
    payload.extend_from_slice(b"relay-a");
    payload.push(0x67);
    payload.extend_from_slice(b"relay-b");
    payload.extend_from_slice(&[0x04, 0x1a, 0x77, 0x35, 0x94, 0x00]);
    let mut token = Token::from_bytes(&build_mac0_token_bytes(PROTECTED, &payload, KEY)).unwrap();

    // A renewal-style edit. Before Audience, the array lived outside `Claims`
    // and re-encoding dropped it, leaving a token with no audience restriction.
    token.claims.registered.exp = Some(2_000_000_300);
    let rebuilt = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert_eq!(rebuilt.expiration(), Some(2_000_000_300));
    assert_eq!(rebuilt.audiences(), vec!["relay-a", "relay-b"]);
    assert_eq!(
        rebuilt.claims_map().unwrap().get(&MapKey::from(3)),
        Some(&CborValue::Array(vec![
            CborValue::Text("relay-a".into()),
            CborValue::Text("relay-b".into())
        ]))
    );
    assert!(matches!(
        rebuilt.verify_claims(
            &VerificationOptions::new()
                .now(1)
                .expected_audience("someone-else")
        ),
        Err(crate::Error::InvalidAudience)
    ));
}

#[test]
fn audiences_can_be_built_in_either_form() {
    for (claims, form) in [
        (
            RegisteredClaims::new().with_audience("a"),
            CborValue::Text("a".into()),
        ),
        (
            RegisteredClaims::new().with_audiences(["a"]),
            CborValue::Array(vec![CborValue::Text("a".into())]),
        ),
        (
            RegisteredClaims::new().with_audiences(Vec::<String>::new()),
            CborValue::Array(vec![]),
        ),
    ] {
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .registered_claims(claims)
            .sign(KEY)
            .unwrap();
        let decoded = Token::from_bytes(&built.to_bytes().unwrap()).unwrap();
        assert_eq!(
            decoded.claims_map().unwrap().get(&MapKey::from(3)),
            Some(&form)
        );
        assert_eq!(decoded.audience(), built.audience());
    }
    // An empty array names no audience: present, but matching nothing.
    let empty = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_audiences(Vec::<String>::new()))
        .sign(KEY)
        .unwrap();
    assert_eq!(empty.audience(), Some(&Audience::Many(vec![])));
    assert!(empty.audiences().is_empty());
    assert!(matches!(
        empty.verify_claims(&VerificationOptions::new().expected_audience("a")),
        Err(crate::Error::InvalidAudience)
    ));
}
