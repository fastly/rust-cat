//! Text and array map keys (RFC 8392, RFC 9052; CTA-5007-B §4.6.13 and
//! §4.9.1), and CBOR simple values.

use crate::claims::ClaimsMap;
use crate::tests::build_mac0_token_bytes;
use crate::token::{decode_map, encode_map};
use crate::{
    header::Algorithm, token::TokenBuilder, CborValue, Error, MapKey, Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
/// Protected header {1: 5} (alg: HMAC 256/256).
const PROTECTED: &[u8] = &[0xa1, 0x01, 0x05];

fn decode_payload(payload: &[u8]) -> Result<Token, Error> {
    Token::from_bytes(&build_mac0_token_bytes(PROTECTED, payload, KEY))
}

#[test]
fn map_key_order_is_int_then_text_then_array() {
    let mut keys = vec![
        MapKey::Array(vec![MapKey::from(1)]),
        MapKey::from("b"),
        MapKey::from(10),
        MapKey::Array(vec![]),
        MapKey::from("a"),
        MapKey::from(-1),
    ];
    keys.sort();
    assert_eq!(
        keys,
        vec![
            MapKey::from(-1),
            MapKey::from(10),
            MapKey::from("a"),
            MapKey::from("b"),
            MapKey::Array(vec![]),
            MapKey::Array(vec![MapKey::from(1)]),
        ]
    );
    // Structural: an integer and the text of its digits are different keys
    assert_ne!(MapKey::from(1), MapKey::from("1"));
}

#[test]
fn mixed_key_maps_encode_in_key_order() {
    let map = ClaimsMap::from([
        (MapKey::Array(vec![MapKey::from(1)]), CborValue::Integer(3)),
        (MapKey::from("b"), CborValue::Integer(1)),
        (MapKey::from(2), CborValue::Integer(2)),
    ]);
    // {2: 2, "b": 1, [1]: 3}
    let bytes = encode_map(&map).unwrap();
    assert_eq!(
        bytes,
        [0xa3, 0x02, 0x02, 0x61, b'b', 0x01, 0x81, 0x01, 0x03]
    );
    assert_eq!(decode_map(&bytes).unwrap(), map);
}

#[test]
fn text_and_array_keys_round_trip_through_a_token() {
    let value = CborValue::map([
        (MapKey::from(4), CborValue::Integer(1)),
        (MapKey::from("Location"), CborValue::Text("x".into())),
        (
            MapKey::Array(vec![MapKey::from(322), MapKey::from("a")]),
            CborValue::Bool(true),
        ),
    ]);
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor("note", CborValue::Text("hi".into()))
        .custom_cbor(900, value.clone())
        .sign(KEY)
        .unwrap();
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert_eq!(
        decoded.get_custom_string("note"),
        Some("hi"),
        "a text claim label"
    );
    assert_eq!(decoded.get_custom_claim(900), Some(&value));
    let claim = decoded.get_custom_claim(900).unwrap();
    assert_eq!(claim.get("Location"), Some(&CborValue::Text("x".into())));
    assert_eq!(
        claim.get(vec![MapKey::from(322), MapKey::from("a")]),
        Some(&CborValue::Bool(true))
    );
    assert_eq!(claim.get("4"), None, "text \"4\" isn't integer 4");
}

#[test]
fn text_labelled_claims_are_not_registered_claims() {
    // {1: "issuer", "aud": "x", "exp": 1}
    let payload = [
        0xa3, 0x01, 0x66, b'i', b's', b's', b'u', b'e', b'r', 0x63, b'a', b'u', b'd', 0x61, b'x',
        0x63, b'e', b'x', b'p', 0x01,
    ];
    let token = decode_payload(&payload).expect("text claim labels decode");
    assert_eq!(token.claims.registered.iss.as_deref(), Some("issuer"));
    assert_eq!(token.claims.registered.aud, None);
    assert_eq!(token.expiration(), None);
    assert!(token.has_custom_claim("aud"));
    // Unknown claims are ignored (CTA-5007-B §4.3.1.5); the text "exp" of 1
    // doesn't expire the token
    let options = VerificationOptions::new()
        .expected_issuer("issuer")
        .require_exp(false)
        .now(1_000);
    token
        .verify_claims(&options)
        .expect("unknown claims ignored");
    // ...and the text "aud" doesn't satisfy an expected audience
    assert!(token
        .verify_claims(&options.clone().expected_audience("x"))
        .is_err());
}

#[test]
fn text_header_labels_decode_and_round_trip() {
    let mut token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    token
        .header
        .unprotected
        .insert("hint".into(), CborValue::Text("v".into()));
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert_eq!(
        decoded.header.unprotected.get(&MapKey::from("hint")),
        Some(&CborValue::Text("v".into()))
    );
}

#[test]
fn a_text_label_in_crit_is_not_understood() {
    // Protected header {1: 5, 2: ["foo"], "foo": 1}
    let protected = [
        0xa3, 0x01, 0x05, 0x02, 0x81, 0x63, b'f', b'o', b'o', 0x63, b'f', b'o', b'o', 0x01,
    ];
    let bytes = build_mac0_token_bytes(&protected, &[0xa0], KEY);
    assert!(matches!(
        Token::from_bytes(&bytes),
        Err(Error::UnsupportedCriticalHeader(msg)) if msg.contains("\"foo\" is not understood")
    ));
}

#[test]
fn unsupported_map_key_types_are_rejected() {
    for (name, payload) in [
        ("bytes", &[0xa1, 0x41, 0x00, 0x01][..]),
        ("float", &[0xa1, 0xf9, 0x3c, 0x00, 0x01]),
        ("bool", &[0xa1, 0xf5, 0x01]),
        ("null", &[0xa1, 0xf6, 0x01]),
        ("undefined", &[0xa1, 0xf7, 0x01]),
        ("map", &[0xa1, 0xa0, 0x01]),
        ("tag", &[0xa1, 0xc1, 0x01, 0x01]),
        ("nested array", &[0xa1, 0x81, 0x81, 0x01, 0x01]),
        ("float in an array", &[0xa1, 0x81, 0xf9, 0x3c, 0x00, 0x01]),
        // Within a claim value, too: {900: {h'00': 1}}
        (
            "bytes, nested",
            &[0xa1, 0x19, 0x03, 0x84, 0xa1, 0x41, 0x00, 0x01],
        ),
    ] {
        assert!(
            matches!(
                decode_payload(payload),
                Err(Error::InvalidFormat(msg)) if msg.contains("unsupported map key type")
            ),
            "{name}"
        );
    }
    // Integer keys beyond i64 can't be held
    assert!(
        decode_payload(&[0xa1, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01])
            .is_err()
    );
}

#[test]
fn duplicate_text_and_array_keys_are_rejected() {
    // {"a": 1, "a": 2} and {[1]: 1, [1]: 2}
    for payload in [
        &[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02][..],
        &[0xa2, 0x81, 0x01, 0x01, 0x81, 0x01, 0x02],
    ] {
        assert!(matches!(
            decode_payload(payload),
            Err(Error::InvalidFormat(msg)) if msg.contains("duplicate map key")
        ));
    }
    // An integer and its digits as text are distinct: {1: "i", "1": 2}
    let token = decode_payload(&[0xa2, 0x01, 0x61, b'i', 0x61, b'1', 0x02]).unwrap();
    assert_eq!(token.get_custom_int("1"), Some(2));
}

/// The claims map, holding `levels` maps nested at key 0, the innermost with
/// the key `[0]`. That innermost map is at nesting depth `levels`.
fn nested_with_array_key(levels: usize) -> (ClaimsMap, Vec<u8>) {
    let mut value = CborValue::map([(MapKey::Array(vec![MapKey::from(0)]), CborValue::Integer(0))]);
    for _ in 1..levels {
        value = CborValue::map([(0, value)]);
    }
    let mut bytes = [0xa1, 0x00].repeat(levels);
    bytes.extend([0xa1, 0x81, 0x00, 0x00]);
    (ClaimsMap::from([(MapKey::from(0), value)]), bytes)
}

#[test]
fn an_array_key_counts_as_a_nesting_level() {
    let mut accepted = Vec::new();
    for levels in 25..35 {
        let (map, bytes) = nested_with_array_key(levels);
        let encoded = encode_map(&map);
        let decoded = decode_map(&bytes);
        assert_eq!(encoded.is_ok(), decoded.is_ok(), "{levels} levels");
        // sign checks the depth before cloning the claims, counting the key
        // the same way.
        let signed = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(0, map[&MapKey::from(0)].clone())
            .sign(KEY);
        assert_eq!(signed.is_ok(), decoded.is_ok(), "{levels} levels, signed");
        if let Ok(encoded) = encoded {
            assert_eq!(encoded, bytes);
            accepted.push(levels);
        } else {
            assert!(matches!(decoded, Err(Error::InvalidFormat(m)) if m.contains("nesting")));
        }
    }
    // The array key at depth 31 would be a container at depth 32
    assert_eq!(accepted, (25..31).collect::<Vec<_>>());
}

#[test]
fn a_nested_array_key_is_refused_when_signing() {
    let key = MapKey::Array(vec![MapKey::Array(vec![MapKey::from(1)])]);
    let result = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(0, CborValue::map([(key, CborValue::Integer(1))]))
        .sign(KEY);
    assert!(matches!(result, Err(Error::InvalidFormat(m)) if m.contains("nested array")));
}

#[test]
fn simple_values_decode_and_reencode() {
    for (bytes, value) in [
        (&[0xe0][..], CborValue::Simple(0)),
        (&[0xf3], CborValue::Simple(19)),
        (&[0xf4], CborValue::Bool(false)),
        (&[0xf5], CborValue::Bool(true)),
        (&[0xf6], CborValue::Null),
        (&[0xf7], CborValue::Undefined),
        (&[0xf8, 0x20], CborValue::Simple(32)),
        (&[0xf8, 0xff], CborValue::Simple(255)),
    ] {
        // {100: value}
        let mut payload = vec![0xa1, 0x18, 0x64];
        payload.extend_from_slice(bytes);
        let token = decode_payload(&payload).unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
        assert_eq!(token.get_custom_claim(100), Some(&value), "{bytes:02x?}");
        // Unknown claims holding them are ignored
        token
            .verify_claims(&VerificationOptions::new().require_exp(false))
            .unwrap();
        assert_eq!(encode_map(&token.claims_map().unwrap()).unwrap(), payload);
    }
}

#[test]
fn reserved_simple_values_are_rejected() {
    // Two-byte simple values 24-31 aren't well-formed (RFC 8949 §3.3)
    for n in 24..=31u8 {
        assert!(decode_payload(&[0xa1, 0x18, 0x64, 0xf8, n]).is_err(), "{n}");
        let map = ClaimsMap::from([(MapKey::from(100), CborValue::Simple(n))]);
        assert!(encode_map(&map).is_err(), "{n}");
    }
}

#[test]
fn two_byte_encodings_of_one_byte_simple_values_are_rejected() {
    // RFC 8949 §3.3: f8 followed by a byte below 32 isn't well-formed, even
    // for values that are valid in their one-byte form (e0-f7)
    for n in 0..32u8 {
        assert!(
            matches!(
                decode_payload(&[0xa1, 0x18, 0x64, 0xf8, n]),
                Err(Error::InvalidFormat(_))
            ),
            "f8 {n:02x}"
        );
    }
}

#[test]
fn a_one_byte_simple_value_after_an_f8_byte_decodes() {
    // The f8 check looks at the simple value's own initial byte, not the
    // byte before it: here f8 ends the previous item.
    // {248: simple 16}
    let token = decode_payload(&[0xa1, 0x18, 0xf8, 0xf0]).unwrap();
    assert_eq!(token.get_custom_claim(248), Some(&CborValue::Simple(16)));
    // {100: [simple 248, simple 16]}
    let token = decode_payload(&[0xa1, 0x18, 0x64, 0x82, 0xf8, 0xf8, 0xf0]).unwrap();
    assert_eq!(
        token.get_custom_claim(100),
        Some(&CborValue::Array(vec![
            CborValue::Simple(248),
            CborValue::Simple(16)
        ]))
    );
}

#[test]
fn assigned_simple_values_encode_in_their_own_forms() {
    for (n, byte) in [(20, 0xf4), (21, 0xf5), (22, 0xf6), (23, 0xf7)] {
        let map = ClaimsMap::from([(MapKey::from(100), CborValue::Simple(n))]);
        assert_eq!(encode_map(&map).unwrap(), [0xa1, 0x18, 0x64, byte], "{n}");
    }
    let map = ClaimsMap::from([(MapKey::from(100), CborValue::Undefined)]);
    assert_eq!(encode_map(&map).unwrap(), [0xa1, 0x18, 0x64, 0xf7]);
}
