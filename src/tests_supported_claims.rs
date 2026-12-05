//! `VerificationOptions::supported_claims`: claims `verify_claims` doesn't act
//! on are ignored by default (CTA-5007-B 4.5), and a recipient that supports
//! one can have a malformed copy rejected as `MalformedClaim`.

use crate::cat_claims::{catalpn, catgeocoord, catifdata, catpor, geohash};
use crate::constants::cat_keys;
use crate::header::{Algorithm, CborValue};
use crate::token::TokenBuilder;
use crate::{Error, Token, VerificationOptions};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn token(claims: &[(i32, CborValue)]) -> Token {
    let mut builder = TokenBuilder::new().algorithm(Algorithm::HmacSha256);
    for (label, value) in claims {
        builder = builder.custom_cbor(*label, value.clone());
    }
    let built = builder.sign(KEY).unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

/// Both verify_claims and check_well_formed reject the token as a malformed
/// `claim`.
fn malformed(t: &Token, options: &VerificationOptions, claim: &str) {
    for result in [t.verify_claims(options), t.check_well_formed(options)] {
        match result {
            Err(Error::MalformedClaim { claim: c, .. }) if c == claim => {}
            other => panic!("expected a malformed {claim} claim, got {other:?}"),
        }
    }
}

fn accepted(t: &Token, options: &VerificationOptions) {
    t.verify_claims(options).unwrap();
    t.check_well_formed(options).unwrap();
}

fn supporting(key: i32) -> VerificationOptions {
    VerificationOptions::new().supported_claims([key])
}

#[test]
fn an_unsupported_claim_is_ignored_and_a_supported_one_checked() {
    for (key, name, bad) in [
        (cat_keys::CATR, "catr", CborValue::Integer(0)),
        (cat_keys::CATIF, "catif", CborValue::Text("x".into())),
        (cat_keys::CATTPK, "cattpk", CborValue::Integer(1)),
        (
            cat_keys::CATGEOALT,
            "catgeoalt",
            CborValue::Text("high".into()),
        ),
        (cat_keys::CATIFDATA, "catifdata", CborValue::Integer(1)),
        (cat_keys::CATPOR, "catpor", CborValue::Text("half".into())),
        (
            cat_keys::CATGEOCOORD,
            "catgeocoord",
            CborValue::Text("here".into()),
        ),
        // Read only with their context otherwise.
        (cat_keys::CATALPN, "catalpn", CborValue::Array(vec![])),
        (
            cat_keys::CATGEOISO3166,
            "catgeoiso3166",
            CborValue::Integer(840),
        ),
        (cat_keys::GEOHASH, "geohash", CborValue::Integer(1)),
        (cat_keys::CATREPLAY, "catreplay", CborValue::Integer(7)),
    ] {
        let t = token(&[(key, bad)]);
        accepted(&t, &VerificationOptions::new());
        malformed(&t, &supporting(key), name);
    }
}

#[test]
fn catgeocoord_must_be_encrypted_and_catifdata_may_stand_alone() {
    // 4.6.15: "Recipients MUST consider a request that contains a
    // "catgeocoord" claim that is not conveyed within an encrypted claim to
    // be invalid". This crate's tokens aren't encrypted.
    let coord = catgeocoord::create([catgeocoord::Location::new(40.0, -74.0, 1000)]).unwrap();
    let located = token(&[(cat_keys::CATGEOCOORD, coord)]);
    accepted(&located, &VerificationOptions::new());
    malformed(&located, &supporting(cat_keys::CATGEOCOORD), "catgeocoord");
    // The message names the verifier's opt-out, not the signer's.
    match located.verify_claims(&supporting(cat_keys::CATGEOCOORD)) {
        Err(Error::MalformedClaim { reason, .. }) => {
            assert!(
                reason.contains("VerificationOptions::allow_unencrypted_catgeocoord")
                    && !reason.contains("TokenBuilder"),
                "{reason}"
            )
        }
        other => panic!("{other:?}"),
    }
    accepted(
        &located,
        &supporting(cat_keys::CATGEOCOORD).allow_unencrypted_catgeocoord(true),
    );
    // Without catgeocoord listed, the opt-out changes nothing.
    accepted(
        &located,
        &VerificationOptions::new().allow_unencrypted_catgeocoord(true),
    );
    // A malformed one is malformed with the opt-out too.
    let bad = token(&[(cat_keys::CATGEOCOORD, CborValue::Text("here".into()))]);
    malformed(
        &bad,
        &supporting(cat_keys::CATGEOCOORD).allow_unencrypted_catgeocoord(true),
        "catgeocoord",
    );
    // catifdata outside a catif claim is in the token a recipient issues in
    // response to one.
    let data = catifdata::text("x");
    accepted(
        &token(&[(cat_keys::CATIFDATA, data)]),
        &supporting(cat_keys::CATIFDATA),
    );
}

#[test]
fn catpor_references_and_geohash_precision_are_checked() {
    // 4.6.7: a referenced claim that's missing makes the token not
    // well-formed.
    let por = catpor::create(0.5, catpor::Id::claim(-70000), None).unwrap();
    let missing = token(&[(cat_keys::CATPOR, por.clone())]);
    malformed(&missing, &supporting(cat_keys::CATPOR), "catpor");
    let present = token(&[
        (cat_keys::CATPOR, por),
        (-70000, CborValue::Bytes(vec![1, 2, 3])),
    ]);
    accepted(&present, &supporting(cat_keys::CATPOR));

    // geohash is checked as verifiers check it: a long one only with
    // allow_unencrypted_precise_geohash.
    let long = token(&[(
        cat_keys::GEOHASH,
        geohash::create_allowing_precise(["u4pruydqqvj"]).unwrap(),
    )]);
    malformed(&long, &supporting(cat_keys::GEOHASH), "geohash");
    accepted(
        &long,
        &supporting(cat_keys::GEOHASH).allow_unencrypted_precise_geohash(true),
    );

    // A well-formed catalpn is accepted without its context.
    let alpn = token(&[(cat_keys::CATALPN, catalpn::create(["h2"]).unwrap())]);
    accepted(&alpn, &supporting(cat_keys::CATALPN));
}

#[test]
fn only_claims_verify_claims_doesnt_otherwise_check_can_be_listed() {
    let bare = token(&[]);
    for key in [cat_keys::CATU, cat_keys::CATNIP, cat_keys::CATV, -70000] {
        for result in [
            bare.verify_claims(&supporting(key)),
            bare.check_well_formed(&supporting(key)),
        ] {
            assert!(
                matches!(&result, Err(Error::InvalidOptions(m)) if m.starts_with("supported_claims")),
                "{key}: {result:?}"
            );
        }
    }
    // Off by default.
    assert!(VerificationOptions::new().supported_claims.is_empty());
    assert!(VerificationOptions::default().supported_claims.is_empty());
}
