//! Opt-in verification of the claims recipients MAY support: catalpn
//! (CTA-5007-B 4.6.12), catgeoiso3166 (4.6.14) and geohash (4.6.16). Each
//! is checked only when its context is given, and otherwise ignored.

use crate::constants::cat_keys;
use crate::{
    catalpn, catgeoiso3166, geohash, header::Algorithm, token::TokenBuilder, CborValue, Error,
    Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn signed(label: i32, claim: CborValue) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(label, claim)
        .sign(KEY)
        .unwrap()
}

#[track_caller]
fn alpn_message(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidAlpnClaim(m)) => m,
        other => panic!("expected InvalidAlpnClaim, got {other:?}"),
    }
}

#[track_caller]
fn geo_message(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidGeoClaim(m)) => m,
        other => panic!("expected InvalidGeoClaim, got {other:?}"),
    }
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

#[test]
fn catalpn_is_checked_only_with_tls_context() {
    let token = signed(cat_keys::CATALPN, catalpn::create(["h2", "h3"]).unwrap());
    // No context: ignored, as recipients MAY support it.
    token.verify_claims(&VerificationOptions::new()).unwrap();
    // Byte-for-byte membership
    let opts = || VerificationOptions::new();
    token.verify_claims(&opts().tls_alpn("h2")).unwrap();
    token
        .verify_claims(&opts().tls_alpn(b"h3".to_vec()))
        .unwrap();
    assert_eq!(
        alpn_message(token.verify_claims(&opts().tls_alpn("http/1.1"))),
        "catalpn: the request's ALPN isn't one the token lists"
    );
    alpn_message(token.verify_claims(&opts().tls_alpn("H2")));
    // 4.6.12: an unknown ALPN, or no TLS at all, MUST be rejected.
    assert!(alpn_message(token.verify_claims(&opts().tls_alpn_unknown())).contains("isn't known"));
    assert!(alpn_message(token.verify_claims(&opts().not_over_tls())).contains("isn't over TLS"));
    // A token without catalpn passes whatever the context.
    let plain = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    plain.verify_claims(&opts().not_over_tls()).unwrap();
}

#[test]
fn a_malformed_catalpn_is_invalid_once_checked() {
    for bad in [
        CborValue::Array(vec![]),
        CborValue::Array(vec![text("h2")]),
        CborValue::Bytes(b"h2".to_vec()),
        CborValue::Array((0..51).map(|i| CborValue::Bytes(vec![i])).collect()),
    ] {
        let token = signed(cat_keys::CATALPN, bad.clone());
        token.verify_claims(&VerificationOptions::new()).unwrap();
        Error::malformed_reason(
            token.verify_claims(&VerificationOptions::new().tls_alpn("h2")),
            "catalpn",
        );
    }
    // 50 entries must be processed.
    let fifty = signed(
        cat_keys::CATALPN,
        catalpn::create((0..50).map(|i| format!("p{i}"))).unwrap(),
    );
    fifty
        .verify_claims(&VerificationOptions::new().tls_alpn("p49"))
        .unwrap();
}

#[test]
fn catgeoiso3166_matches_country_and_region() {
    let token = signed(
        cat_keys::CATGEOISO3166,
        CborValue::Array(catgeoiso3166::create(vec!["fr", "US-CA"]).unwrap()),
    );
    token.verify_claims(&VerificationOptions::new()).unwrap();
    let at = |country: &str, region: Option<&str>| {
        let mut options = VerificationOptions::new().client_country(country);
        if let Some(region) = region {
            options = options.client_region(region);
        }
        token.verify_claims(&options)
    };
    // A country code matches any region of it, case-insensitively.
    at("FR", None).unwrap();
    at("fr", Some("IDF")).unwrap();
    // A region code needs that region.
    at("US", Some("CA")).unwrap();
    at("us", Some("ca")).unwrap();
    assert_eq!(
        geo_message(at("US", Some("NY"))),
        "catgeoiso3166: the client's location (US-NY) isn't one the token lists"
    );
    assert_eq!(
        geo_message(at("US", None)),
        "catgeoiso3166: the client's location (US, region unknown) isn't one the token lists"
    );
    geo_message(at("DE", None));
}

#[test]
fn an_invalid_catgeoiso3166_code_makes_the_token_invalid() {
    for bad in [
        CborValue::Array(vec![text("ZZ")]),
        CborValue::Array(vec![text("US-CALIF")]),
        CborValue::Array(vec![]),
        CborValue::Array(vec![CborValue::Integer(840)]),
        text("US"),
    ] {
        let token = signed(cat_keys::CATGEOISO3166, bad.clone());
        token.verify_claims(&VerificationOptions::new()).unwrap();
        Error::malformed_reason(
            token.verify_claims(&VerificationOptions::new().client_country("US")),
            "catgeoiso3166",
        );
    }
    // Contradictory or invalid context is a caller error.
    for options in [
        VerificationOptions::new().client_region("CA"),
        VerificationOptions::new().client_country("ZZ"),
        VerificationOptions::new().client_country("US-CA"),
        VerificationOptions::new()
            .client_country("US")
            .client_region("CALIF"),
    ] {
        let plain = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .sign(KEY)
            .unwrap();
        assert!(
            matches!(plain.verify_claims(&options), Err(Error::InvalidOptions(_))),
            "{options:?}"
        );
    }
}

#[test]
fn geohash_matches_by_prefix() {
    let token = signed(
        cat_keys::GEOHASH,
        geohash::create(["9q8y", "dr5r"]).unwrap(),
    );
    token.verify_claims(&VerificationOptions::new()).unwrap();
    let at = |hash: &str| token.verify_claims(&VerificationOptions::new().client_geohash(hash));
    at("9q8yyk8yt").unwrap();
    at("9Q8Y").unwrap();
    at("dr5ru7").unwrap();
    assert_eq!(
        geo_message(at("9q8z")),
        "geohash: the client's geohash isn't within one the token lists"
    );
    // A client geohash less precise than the claim's can't show it's inside.
    geo_message(at("9q8"));
    // A single geohash as text works too.
    let single = signed(cat_keys::GEOHASH, text("u4pr"));
    single
        .verify_claims(&VerificationOptions::new().client_geohash("u4pruy"))
        .unwrap();
}

#[test]
fn a_geohash_claim_is_invalid_if_precise_empty_or_not_wgs84() {
    let check = |claim: CborValue| {
        Error::malformed_reason(
            signed(cat_keys::GEOHASH, claim)
                .verify_claims(&VerificationOptions::new().client_geohash("9q8yyk8yt")),
            "geohash",
        )
    };
    // Longer than 4 characters in an unencrypted token (4.6.16)
    assert!(check(text("9q8yy")).contains("longer than 4 characters"));
    // ...unless the recipient opts in, which isn't conformant
    signed(cat_keys::GEOHASH, text("9q8yy"))
        .verify_claims(
            &VerificationOptions::new()
                .client_geohash("9q8yyk8yt")
                .allow_unencrypted_precise_geohash(true),
        )
        .unwrap();
    // An empty array matches nothing.
    assert!(check(CborValue::Array(vec![])).contains("matches no client"));
    // Not the geohash alphabet
    for bad in ["9qa8", "", "9q8i", "9q-8"] {
        check(text(bad));
    }
    check(CborValue::Integer(1));
    // A CRS wrapper names another coordinate system, unsupported here, at
    // either level.
    let crs = |inner: CborValue| {
        CborValue::Tag(
            279,
            Box::new(CborValue::Array(vec![CborValue::Integer(4326), inner])),
        )
    };
    assert!(check(crs(text("9q8y"))).contains("CRS wrapper"));
    assert!(check(CborValue::Array(vec![crs(text("9q8y"))])).contains("CRS wrapper"));
    // An invalid client geohash is a caller error.
    assert!(matches!(
        signed(cat_keys::GEOHASH, text("9q8y"))
            .verify_claims(&VerificationOptions::new().client_geohash("9qa")),
        Err(Error::InvalidOptions(_))
    ));
}

#[test]
fn the_geohash_builder_refuses_precise_hashes_without_the_opt_in() {
    assert_eq!(
        geohash::create(["9q8y"]).unwrap(),
        CborValue::Array(vec![text("9q8y")])
    );
    for (result, expected) in [
        (
            geohash::create(["9q8yy"]),
            "geohash: geohash \"9q8yy\" is longer than 4 characters, which an unencrypted token may not carry (CTA-5007-B 4.6.16)",
        ),
        (
            geohash::create(Vec::<&str>::new()),
            "geohash: the claim lists no geohashes, so it matches no client",
        ),
        (
            geohash::create(["9qa"]),
            "geohash: \"9qa\" isn't a geohash: its characters are 0-9 and b-z without i, l and o",
        ),
    ] {
        match result {
            Err(Error::MalformedClaim { claim, reason }) => {
                assert_eq!(format!("{claim}: {reason}"), expected)
            }
            other => panic!("expected MalformedClaim, got {other:?}"),
        }
    }
    let precise = geohash::create_allowing_precise(["9q8yyk8yt"]).unwrap();
    // validate_claims refuses it unless the builder opts in.
    let builder = || {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::GEOHASH, precise.clone())
            .validate_claims()
    };
    assert!(matches!(
        builder().sign(KEY),
        Err(Error::MalformedClaim { claim, .. }) if claim == "geohash"
    ));
    builder()
        .allow_unencrypted_precise_geohash(true)
        .sign(KEY)
        .unwrap();
    // A CRS wrapper is accepted at sign time around a well-formed value.
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(
            cat_keys::GEOHASH,
            CborValue::Tag(
                279,
                Box::new(CborValue::Array(vec![
                    CborValue::Integer(4326),
                    text("9q8y"),
                ])),
            ),
        )
        .validate_claims()
        .sign(KEY)
        .unwrap();
}

#[test]
fn validate_claims_checks_catgeoiso3166() {
    assert!(matches!(
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATGEOISO3166, CborValue::Array(vec![text("ZZ")]))
            .validate_claims()
            .sign(KEY),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catgeoiso3166"
    ));
}

#[test]
fn catgeocoord_in_a_catif_template_doesn_t_suggest_the_opt_out() {
    use crate::constants::cwt_keys;
    use crate::{catgeocoord, catif};
    let geo = catgeocoord::create([catgeocoord::Location::new(1.0, 2.0, 3)]).unwrap();
    let msg = match catif::create([(
        cwt_keys::EXP,
        catif::Action::new(307).header(
            "Location",
            vec![catif::Part::token([(cat_keys::CATGEOCOORD, geo.clone())])],
        ),
    )]) {
        Err(Error::MalformedClaim { claim, reason }) if claim == "catif" => reason,
        other => panic!("{other:?}"),
    };
    assert!(msg.contains("encrypted claim"), "{msg}");
    assert!(!msg.contains("allow_unencrypted_catgeocoord"), "{msg}");
    // At the top level it does.
    match TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATGEOCOORD, geo)
        .validate_claims()
        .sign(KEY)
    {
        Err(Error::MalformedClaim { claim, reason }) if claim == "catgeocoord" => {
            assert!(reason.contains("allow_unencrypted_catgeocoord"))
        }
        other => panic!("{other:?}"),
    }
}
