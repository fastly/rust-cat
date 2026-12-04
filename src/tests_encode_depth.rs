//! Encoding refuses claim values nested deeper than decoding accepts, so a
//! token that signs can always be read back, and encoding never recurses
//! without bound.

use std::collections::BTreeMap;

use crate::{header::Algorithm, token::TokenBuilder, CborValue, Error, Token};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

/// `levels` containers, each wrapping the next, around an integer: arrays,
/// tags or maps in turn when `mixed`
fn nested(levels: usize, mixed: bool) -> CborValue {
    let mut value = CborValue::Integer(1);
    for i in 0..levels {
        value = match (mixed, i % 3) {
            (true, 1) => CborValue::Tag(1000, Box::new(value)),
            (true, 2) => CborValue::map(BTreeMap::from([(0, value)])),
            _ => CborValue::Array(vec![value]),
        };
    }
    value
}

fn sign(value: CborValue) -> Result<Token, Error> {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(900, value)
        .sign(KEY)
}

#[test]
fn the_deepest_value_that_decodes_also_signs() {
    // The claims map is depth 0, so a claim value can nest 31 levels.
    for mixed in [false, true] {
        let token = sign(nested(31, mixed)).expect("31 levels sign");
        let decoded = Token::from_bytes(&token.to_bytes().unwrap()).expect("and decode");
        assert_eq!(decoded.get_custom_claim(900), Some(&nested(31, mixed)));
    }
}

#[test]
fn one_level_deeper_is_refused_when_signing() {
    for mixed in [false, true] {
        assert!(
            matches!(sign(nested(32, mixed)), Err(Error::InvalidFormat(m)) if m.contains("nesting")),
            "mixed={mixed}"
        );
    }
}

#[test]
fn a_far_deeper_value_is_refused() {
    // The depth is checked on the borrowed claims, stopping at the limit,
    // before `sign` clones or encodes them. Kept to a few hundred levels:
    // dropping the value still recurses once per level, as for any nested
    // `CborValue`, which would overflow wasm's small stack.
    assert!(matches!(
        sign(nested(300, false)),
        Err(Error::InvalidFormat(_))
    ));
}

#[test]
fn deep_header_values_are_refused_too() {
    let mut token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    token
        .header
        .unprotected
        .insert(99.into(), nested(32, false));
    assert!(matches!(token.to_bytes(), Err(Error::InvalidFormat(_))));
}

#[test]
fn deep_claims_added_after_signing_are_refused() {
    // `Token::claims` is public, so `to_bytes` checks the depth again before
    // cloning the claims to compare them with what was signed.
    let mut token = sign(CborValue::Integer(1)).unwrap();
    token.claims.custom.insert(901.into(), nested(32, true));
    assert!(matches!(token.to_bytes(), Err(Error::InvalidFormat(m)) if m.contains("nesting")));
    token.claims.custom.insert(901.into(), nested(31, true));
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).expect("31 levels decode");
    assert_eq!(decoded.get_custom_claim(901), Some(&nested(31, true)));
}
