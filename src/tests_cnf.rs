//! Proof of possession (RFC 8747, CTA-5007-B 4.8.1): a token with a `cnf`
//! claim is rejected unless the caller confirms it verified the proof, and a
//! malformed `cnf` is rejected either way.

use std::collections::BTreeMap;

use crate::{
    cnf_methods, cwt_keys, header::Algorithm, token::TokenBuilder, CborValue, Error, Token,
    VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn with_cnf(cnf: CborValue) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cwt_keys::CNF, cnf)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn method(label: i32, value: CborValue) -> CborValue {
    CborValue::map(BTreeMap::from([(label, value)]))
}

fn jkt(len: usize) -> CborValue {
    method(cnf_methods::JKT, CborValue::Bytes(vec![0xab; len]))
}

#[test]
fn a_token_without_cnf_needs_no_proof() {
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    token.verify_claims(&VerificationOptions::new()).unwrap();
}

#[test]
fn a_bound_token_needs_a_verified_proof() {
    for cnf in [
        jkt(32),
        method(cnf_methods::CKT, CborValue::Bytes(vec![1; 32])),
    ] {
        let token = with_cnf(cnf);
        match token.verify_claims(&VerificationOptions::new()) {
            Err(Error::UnverifiedClaim(m)) => assert!(m.starts_with("cnf"), "{m}"),
            other => panic!("expected UnverifiedClaim, got {other:?}"),
        }
        token
            .verify_claims(&VerificationOptions::new().dpop_verified(true))
            .expect("proof verified");
    }
}

#[test]
fn a_malformed_cnf_is_rejected_even_with_a_proof() {
    for (cnf, what) in [
        (CborValue::Integer(1), "not a map"),
        (CborValue::Map(BTreeMap::new()), "no method"),
        (jkt(31), "short jkt"),
        (jkt(33), "long jkt"),
        (
            method(cnf_methods::JKT, CborValue::Text("abc".into())),
            "text jkt",
        ),
    ] {
        let token = with_cnf(cnf);
        for options in [
            VerificationOptions::new(),
            VerificationOptions::new().dpop_verified(true),
        ] {
            match token.verify_claims(&options) {
                Err(Error::MalformedClaim { claim, reason: m }) if claim == "cnf" => assert!(
                    m.contains("confirmation method") || m.contains("jkt must be"),
                    "{what}: {m}"
                ),
                other => panic!("{what}: expected a malformed cnf, got {other:?}"),
            }
        }
    }
}

#[test]
fn a_confirmation_can_be_revoked() {
    let token = with_cnf(jkt(32));
    assert!(matches!(
        token.verify_claims(
            &VerificationOptions::new()
                .dpop_verified(true)
                .dpop_verified(false)
        ),
        Err(Error::UnverifiedClaim(_))
    ));
    let mut options = VerificationOptions::new().dpop_verified(true);
    options.dpop_verified = false;
    assert!(matches!(
        token.verify_claims(&options),
        Err(Error::UnverifiedClaim(_))
    ));
}
