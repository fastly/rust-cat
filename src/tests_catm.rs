//! The `catm` claim (CTA-5007-B 4.6.11): `[ + tstr ]`, compared
//! case-sensitively, with a documented member limit.

use crate::token::MAX_CATM_METHODS;
use crate::VerificationOptions;
use crate::{cat_keys, header::Algorithm, token::TokenBuilder, CborValue, Error, Token};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn with_catm(members: Vec<CborValue>) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_array(cat_keys::CATM, members)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn verify(token: &Token, method: &str) -> Result<(), Error> {
    token.verify_claims(
        &VerificationOptions::new()
            .verify_catm(true)
            .http_method(method),
    )
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.into())
}

#[test]
fn methods_match_exactly() {
    let token = with_catm(vec![text("GET"), text("HEAD")]);
    verify(&token, "GET").unwrap();
    verify(&token, "HEAD").unwrap();
    for method in ["get", "Get", "POST", "GET "] {
        assert!(
            matches!(verify(&token, method), Err(Error::InvalidMethodClaim(_))),
            "{method:?}"
        );
    }
    // An extension method in lowercase matches only itself.
    let custom = with_catm(vec![text("purge")]);
    verify(&custom, "purge").unwrap();
    assert!(verify(&custom, "PURGE").is_err());
}

#[test]
fn malformed_claims_are_invalid() {
    for (members, what) in [
        (vec![], "empty"),
        (vec![CborValue::Integer(1), text("GET")], "integer member"),
        (
            vec![text("GET"), CborValue::Bytes(b"POST".to_vec())],
            "bytes member",
        ),
        (vec![text("GET"), CborValue::Null], "null member"),
    ] {
        let token = with_catm(members);
        assert!(
            matches!(verify(&token, "GET"), Err(Error::MalformedClaim { claim, .. }) if claim == "catm"),
            "{what}"
        );
    }
}

#[test]
fn members_beyond_the_limit_make_the_token_invalid() {
    let at_limit: Vec<_> = (0..MAX_CATM_METHODS)
        .map(|i| text(&format!("M{i}")))
        .collect();
    verify(&with_catm(at_limit.clone()), "M0").unwrap();
    let mut over = at_limit;
    over.push(text("GET"));
    assert!(matches!(
        verify(&with_catm(over), "GET"),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catm"
    ));
}
