//! `VerificationOptions::client_fingerprints`: the catnetprint claim is
//! checked against whichever of the client's fingerprints it names, and a
//! type that wasn't given fails closed (CTA-5007-B 4.3.1.2).

use crate::constants::{cat_keys, netprint_params};
use crate::{
    catnetprint, header::Algorithm, token::TokenBuilder, CborValue, Error, FingerprintType, MapKey,
    Token, VerificationOptions,
};
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";
const JA3: &str = "e7d705a3286e19ea42f587b344ee6865";
const JA4: &str = "t13d1516h2_8daaf6152771_b186095e22b6";
const JA4H: &str = "ge11nn05enus_9ed1ff1f7b03_cd8dafe26982_000000000000";

fn token_at(label: i32, claim: CborValue) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(label, claim)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn claim_token(kind: FingerprintType, value: &str) -> Token {
    token_at(cat_keys::CATNETPRINT, catnetprint::create(kind, value))
}

fn no_claim() -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

/// What a recipient that computes JA3, JA4 and JA4H would pass
fn several() -> VerificationOptions {
    VerificationOptions::new().client_fingerprints([
        (FingerprintType::JA3, JA3),
        (FingerprintType::JA4, JA4),
        (FingerprintType::JA4H, JA4H),
    ])
}

fn invalid_options(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidOptions(m)) => m,
        other => panic!("expected InvalidOptions, got {other:?}"),
    }
}

#[test]
fn the_fingerprint_of_the_claims_type_is_compared() {
    for (kind, value) in [
        (FingerprintType::JA3, JA3),
        (FingerprintType::JA4, JA4),
        (FingerprintType::JA4H, JA4H),
    ] {
        let token = claim_token(kind, value);
        token
            .verify_claims(&several())
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        token.check_well_formed(&several()).unwrap();
    }
}

#[test]
fn a_different_value_of_that_type_is_a_mismatch() {
    // The JA4 value is given as the JA3 fingerprint: the claim's type picks
    // the value, so this doesn't match.
    let token = claim_token(FingerprintType::JA3, JA4);
    match token.verify_claims(&several()) {
        Err(Error::InvalidNetworkFingerprintClaim(m)) => assert!(m.contains(JA3), "{m}"),
        other => panic!("expected InvalidNetworkFingerprintClaim, got {other:?}"),
    }
    let token = claim_token(FingerprintType::JA4, "t13d1516h2_8daaf6152771_02713d6af862");
    assert!(matches!(
        token.verify_claims(&several()),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
}

#[test]
fn a_type_that_wasnt_given_is_unverified() {
    let token = claim_token(FingerprintType::JA4L, "4321_42");
    match token.verify_claims(&several()) {
        Err(Error::UnverifiedClaim(m)) => {
            assert!(m.starts_with("catnetprint: "), "{m}");
            assert!(m.contains("JA4L fingerprint"), "{m}");
        }
        other => panic!("expected UnverifiedClaim, got {other:?}"),
    }
    // The claim is well-formed: what's missing is context.
    token.check_well_formed(&several()).unwrap();

    // A type this crate doesn't know is named by its number.
    let mut map = BTreeMap::new();
    map.insert(
        MapKey::from(netprint_params::FINGERPRINT_TYPE),
        CborValue::Integer(99),
    );
    map.insert(
        MapKey::from(netprint_params::FINGERPRINT_VALUE),
        CborValue::Text("abc".to_string()),
    );
    let unknown = token_at(cat_keys::CATNETPRINT, CborValue::Map(map));
    match unknown.verify_claims(&several()) {
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("type 99"), "{m}"),
        other => panic!("expected UnverifiedClaim, got {other:?}"),
    }
}

#[test]
fn values_are_compared_case_insensitively() {
    claim_token(FingerprintType::JA4, &JA4.to_uppercase())
        .verify_claims(&several())
        .unwrap();
    claim_token(FingerprintType::JA3, JA3)
        .verify_claims(
            &VerificationOptions::new()
                .client_fingerprints([(FingerprintType::JA3, JA3.to_uppercase())]),
        )
        .unwrap();
}

#[test]
fn a_token_without_the_claim_passes() {
    no_claim().verify_claims(&several()).unwrap();
    no_claim().check_well_formed(&several()).unwrap();
}

#[test]
fn a_malformed_claim_is_malformed_whatever_was_given() {
    let bad = token_at(cat_keys::CATNETPRINT, CborValue::Text(JA4.to_string()));
    for result in [
        bad.verify_claims(&several()),
        bad.check_well_formed(&several()),
    ] {
        assert!(
            matches!(&result, Err(Error::MalformedClaim { claim, .. }) if claim == "catnetprint"),
            "{result:?}"
        );
    }
}

#[test]
fn an_empty_list_is_the_same_as_none() {
    let token = claim_token(FingerprintType::JA4, JA4);
    let empty =
        VerificationOptions::new().client_fingerprints(Vec::<(FingerprintType, String)>::new());
    match token.verify_claims(&empty) {
        // The generic message for missing context, not the per-type one
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("but no client_fingerprints"), "{m}"),
        other => panic!("expected UnverifiedClaim, got {other:?}"),
    }
    // And with the single pair, which it doesn't conflict with
    let paired = empty
        .clone()
        .fingerprint_type(FingerprintType::JA4)
        .fingerprint_value(JA4)
        .client_fingerprints(Vec::<(FingerprintType, &str)>::new());
    token.verify_claims(&paired).unwrap();
    // A later call replaces the list.
    let replaced = several().client_fingerprints([(FingerprintType::JA3, JA3)]);
    assert_eq!(replaced.client_fingerprints.len(), 1);
    assert!(matches!(
        token.verify_claims(&replaced),
        Err(Error::UnverifiedClaim(_))
    ));
}

#[test]
fn a_type_given_twice_is_invalid() {
    let options = VerificationOptions::new().client_fingerprints([
        (FingerprintType::JA4, JA4),
        (FingerprintType::JA3, JA3),
        (FingerprintType::JA4, JA4),
    ]);
    let m = invalid_options(no_claim().check_well_formed(&options));
    assert!(m.contains("JA4 is given more than once"), "{m}");
    // Reported by both, whether or not the token has the claim
    for token in [claim_token(FingerprintType::JA3, JA3), no_claim()] {
        invalid_options(token.verify_claims(&options));
        invalid_options(token.check_well_formed(&options));
    }
}

#[test]
fn mixing_with_the_single_pair_is_invalid() {
    let list = [(FingerprintType::JA4, JA4)];
    for options in [
        VerificationOptions::new()
            .fingerprint_type(FingerprintType::JA4)
            .fingerprint_value(JA4)
            .client_fingerprints(list),
        VerificationOptions::new()
            .client_fingerprints(list)
            .fingerprint_type(FingerprintType::JA4),
        VerificationOptions::new()
            .client_fingerprints(list)
            .fingerprint_value(JA4),
    ] {
        let m = invalid_options(no_claim().check_well_formed(&options));
        assert!(
            m.starts_with("client_fingerprints and fingerprint_type"),
            "{m}"
        );
        invalid_options(no_claim().verify_claims(&options));
    }
}

#[test]
fn not_relevant_still_exempts_the_claim() {
    let token = claim_token(FingerprintType::JA4, JA4);
    token
        .verify_claims(&VerificationOptions::new().not_relevant([cat_keys::CATNETPRINT]))
        .unwrap();
    // But not alongside the fingerprints, which say it is relevant
    let m = invalid_options(token.verify_claims(&several().not_relevant([cat_keys::CATNETPRINT])));
    assert!(m.contains("not_relevant lists catnetprint"), "{m}");
}

#[test]
fn the_claim_is_read_under_catnetprint_label() {
    let token = token_at(
        -70000,
        catnetprint::create(FingerprintType::JA4L, "4321_42"),
    );
    // Not read at the default key, so nothing restricts the client
    token.verify_claims(&several()).unwrap();
    let relabelled = several().catnetprint_label(-70000);
    assert!(matches!(
        token.verify_claims(&relabelled),
        Err(Error::UnverifiedClaim(_))
    ));
    token
        .verify_claims(
            &relabelled
                .clone()
                .client_fingerprints([(FingerprintType::JA4L, "4321_42")]),
        )
        .unwrap();
    assert!(matches!(
        token.verify_claims(&relabelled.client_fingerprints([(FingerprintType::JA4L, "1234_42")])),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
}

#[test]
fn verify_catnetprint_uses_the_list_too() {
    let options = several().verify_catnetprint(true);
    claim_token(FingerprintType::JA4H, JA4H)
        .verify_claims(&options)
        .unwrap();
    no_claim().verify_claims(&options).unwrap();
}

#[test]
fn the_single_pair_is_unchanged() {
    let pair = |kind| {
        VerificationOptions::new()
            .fingerprint_type(kind)
            .fingerprint_value(JA4)
    };
    let token = claim_token(FingerprintType::JA4, JA4);
    token.verify_claims(&pair(FingerprintType::JA4)).unwrap();
    // Another type is a mismatch, not missing context.
    match token.verify_claims(&pair(FingerprintType::JA3)) {
        Err(Error::InvalidNetworkFingerprintClaim(m)) => {
            assert_eq!(
                m,
                "Network Fingerprint Type 'JA4' does not match required value 'JA3'"
            )
        }
        other => panic!("expected InvalidNetworkFingerprintClaim, got {other:?}"),
    }
    claim_token(FingerprintType::JA4, &JA4.to_uppercase())
        .verify_claims(&pair(FingerprintType::JA4))
        .unwrap();
    assert!(matches!(
        claim_token(FingerprintType::JA4, JA3).verify_claims(&pair(FingerprintType::JA4)),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
    no_claim()
        .verify_claims(&pair(FingerprintType::JA4))
        .unwrap();
    // verify_catnetprint without the pair still needs it, claim or not.
    for token in [token, no_claim()] {
        assert!(matches!(
            token.verify_claims(&VerificationOptions::new().verify_catnetprint(true)),
            Err(Error::UnverifiedClaim(_))
        ));
    }
}
