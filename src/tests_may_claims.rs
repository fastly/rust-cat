//! Builders for the MAY claims: catpor (CTA-5007-B 4.6.7), catalpn (4.6.12),
//! catgeocoord (4.6.15), catgeoalt (4.6.17), cattpk (4.6.18) and catifdata
//! (4.7.3), and their sign-time checks.

use crate::catgeocoord::Location;
use crate::constants::{cat_keys, cwt_keys};
use crate::token::encode_map;
use crate::{
    catalpn, catgeoalt, catgeocoord, catif, catifdata, catpor, cattpk, header::Algorithm,
    token::TokenBuilder, CborValue, Error, MapKey, RegisteredClaims,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

/// The catpor example's identifier, h'087ee44f239f7a2e34b3d1649aad8c1d'
const POR_ID: [u8; 16] = [
    0x08, 0x7e, 0xe4, 0x4f, 0x23, 0x9f, 0x7a, 0x2e, 0x34, 0xb3, 0xd1, 0x64, 0x9a, 0xad, 0x8c, 0x1d,
];

/// `claim: reason` for the `Error::MalformedClaim` `result` fails with
#[track_caller]
fn message(result: Result<CborValue, Error>) -> String {
    match result {
        Err(Error::MalformedClaim { claim, reason }) => format!("{claim}: {reason}"),
        other => panic!("expected MalformedClaim, got {other:?}"),
    }
}

/// Signs `claims` with validate_claims, returning the error if refused
fn sign_validated(claims: Vec<(i32, CborValue)>) -> Result<(), Error> {
    let mut builder = TokenBuilder::new().algorithm(Algorithm::HmacSha256);
    for (label, value) in claims {
        builder = builder.custom_cbor(label, value);
    }
    builder.validate_claims().sign(KEY).map(drop)
}

/// The encoded claim set `{label: value}`
fn encoded(label: i32, value: CborValue) -> Vec<u8> {
    encode_map(&[(MapKey::from(label), value)].into_iter().collect()).unwrap()
}

#[test]
fn catpor_reproduces_the_4_6_7_1_examples() {
    // {309: [.00005, h'087e…', 1700000000]}
    let claim = catpor::create(
        0.00005,
        catpor::Id::Bytes(POR_ID.to_vec()),
        Some(1_700_000_000),
    )
    .unwrap();
    let mut expected = vec![0xa1, 0x19, 0x01, 0x35, 0x83];
    expected.extend([0xfb, 0x3f, 0x0a, 0x36, 0xe2, 0xeb, 0x1c, 0x43, 0x2d]); // .00005
    expected.push(0x50);
    expected.extend(POR_ID);
    expected.extend([0x1a, 0x65, 0x53, 0xf1, 0x00]); // 1700000000
    assert_eq!(encoded(cat_keys::CATPOR, claim), expected);

    // {7: h'087e…', 309: [.00005, 7, 1700000000]}: blocks on cti
    let by_cti = catpor::create(
        0.00005,
        catpor::Id::claim(cwt_keys::CTI),
        Some(1_700_000_000),
    )
    .unwrap();
    assert_eq!(
        by_cti,
        CborValue::Array(vec![
            CborValue::Float(0.00005),
            CborValue::Integer(7),
            CborValue::Integer(1_700_000_000),
        ])
    );
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_cti(POR_ID.to_vec()))
        .custom_cbor(cat_keys::CATPOR, by_cti.clone())
        .validate_claims()
        .sign(KEY)
        .unwrap();
}

#[test]
fn catpor_refuses_what_isn_t_well_formed() {
    for p in [-0.1, 1.000001, f64::NAN, f64::INFINITY] {
        let msg = message(catpor::create(p, catpor::Id::Bytes(vec![1]), None));
        assert!(
            msg.starts_with("catpor: the probability must be a number from 0 to 1"),
            "{p}: {msg}"
        );
    }
    for p in [0.0, 1.0, 0.5] {
        catpor::create(p, catpor::Id::Bytes(vec![1]), None).unwrap();
    }
    // 0 and 1 encode as integers.
    assert_eq!(
        catpor::create(1.0, catpor::Id::Bytes(vec![1]), None).unwrap(),
        CborValue::Array(vec![CborValue::Integer(1), CborValue::Bytes(vec![1])])
    );
    assert_eq!(
        message(catpor::create(
            0.5,
            catpor::Id::Claim(MapKey::Array(vec![])),
            None
        )),
        "catpor: the id must be a byte string or a claim label, got []"
    );
}

#[test]
fn validate_claims_checks_a_catpor_reference() {
    let por = |id: CborValue| CborValue::Array(vec![CborValue::Float(0.5), id]);
    // A reference to a claim that's absent, or isn't a byte string
    for (claims, label) in [
        (vec![(cat_keys::CATPOR, por(CborValue::Integer(7)))], "7"),
        (
            vec![(cat_keys::CATPOR, por(CborValue::Integer(900)))],
            "900",
        ),
        (
            vec![
                (900, CborValue::Text("not bytes".into())),
                (cat_keys::CATPOR, por(CborValue::Integer(900))),
            ],
            "900",
        ),
    ] {
        match sign_validated(claims) {
            Err(Error::MalformedClaim { claim, reason }) => assert_eq!(
                format!("{claim}: {reason}"),
                format!(
                    "catpor: the id refers to claim {label}, which the token doesn't hold as a byte string"
                )
            ),
            other => panic!("expected MalformedClaim, got {other:?}"),
        }
    }
    sign_validated(vec![
        (900, CborValue::Bytes(vec![1, 2])),
        (cat_keys::CATPOR, por(CborValue::Integer(900))),
    ])
    .unwrap();
    // Hand-built shapes
    for bad in [
        CborValue::Float(0.5),
        CborValue::Array(vec![CborValue::Float(0.5)]),
        por(CborValue::Bool(true)),
        CborValue::Array(vec![CborValue::Float(2.0), CborValue::Bytes(vec![1])]),
        CborValue::Array(vec![
            CborValue::Float(0.5),
            CborValue::Bytes(vec![1]),
            CborValue::Float(-0.0),
        ]),
    ] {
        assert!(
            matches!(sign_validated(vec![(cat_keys::CATPOR, bad.clone())]), Err(Error::MalformedClaim { claim, .. }) if claim == "catpor"),
            "{bad:?}"
        );
    }
}

#[test]
fn catalpn_lists_unique_protocol_ids() {
    let claim = catalpn::create(["h2", "http/1.1"]).unwrap();
    assert_eq!(
        claim,
        CborValue::Array(vec![
            CborValue::Bytes(b"h2".to_vec()),
            CborValue::Bytes(b"http/1.1".to_vec()),
        ])
    );
    sign_validated(vec![(cat_keys::CATALPN, claim)]).unwrap();
    for (result, expected) in [
        (
            catalpn::create(Vec::<&[u8]>::new()),
            "catalpn: the claim must list at least one ALPN",
        ),
        (
            catalpn::create(["h2", "h3", "h2"]),
            "catalpn: ALPN \"h2\" is listed twice",
        ),
        (
            catalpn::create([&b""[..]]),
            "catalpn: an ALPN protocol ID is 1 to 255 bytes, got 0",
        ),
        (
            catalpn::create([vec![b'x'; 256]]),
            "catalpn: an ALPN protocol ID is 1 to 255 bytes, got 256",
        ),
        (
            catalpn::create((0..51).map(|i| format!("p{i}"))),
            "catalpn: the claim lists 51 ALPNs; recipients need process only 50",
        ),
    ] {
        assert_eq!(message(result), expected);
    }
    catalpn::create((0..50).map(|i| format!("p{i}"))).unwrap();
    // Hand-built: text isn't a byte string.
    assert!(sign_validated(vec![(
        cat_keys::CATALPN,
        CborValue::Array(vec![CborValue::Text("h2".into())])
    )])
    .is_err());
}

#[test]
fn catgeocoord_builds_but_isn_t_signed_unencrypted() {
    let claim = catgeocoord::create([
        Location::new(39.9526, -75.1652, 5000),
        Location::new(0.0, 180.0, 0),
    ])
    .unwrap();
    assert_eq!(
        claim,
        CborValue::Array(vec![
            CborValue::Array(vec![
                CborValue::Float(39.9526),
                CborValue::Float(-75.1652),
                CborValue::Integer(5000),
            ]),
            CborValue::Array(vec![
                CborValue::Integer(0),
                CborValue::Integer(180),
                CborValue::Integer(0),
            ]),
        ])
    );
    // 4.6.15: an unencrypted catgeocoord is invalid, and these tokens aren't
    // encrypted.
    match sign_validated(vec![(cat_keys::CATGEOCOORD, claim)]) {
        Err(Error::MalformedClaim { claim, reason: m }) if claim == "catgeocoord" => {
            assert!(m.contains("encrypted claim"), "{m}")
        }
        other => panic!("expected MalformedClaim, got {other:?}"),
    }
    for (locations, expected) in [
        (
            vec![],
            "catgeocoord: the claim must list at least one location",
        ),
        (
            vec![Location::new(90.5, 0.0, 1)],
            "catgeocoord: a location needs a latitude from -90 to 90",
        ),
        (
            vec![Location::new(0.0, -180.5, 1)],
            "catgeocoord: a location needs a latitude from -90 to 90",
        ),
        (
            vec![Location::new(f64::NAN, 0.0, 1)],
            "catgeocoord: a location needs a latitude from -90 to 90",
        ),
    ] {
        let msg = message(catgeocoord::create(locations));
        assert!(msg.starts_with(expected), "{msg}");
    }
}

#[test]
fn catgeoalt_is_an_altitude_and_a_deviation() {
    let claim = catgeoalt::create(-12.5, 30.0).unwrap();
    assert_eq!(
        claim,
        CborValue::Array(vec![CborValue::Float(-12.5), CborValue::Integer(30)])
    );
    sign_validated(vec![(cat_keys::CATGEOALT, claim)]).unwrap();
    for (altitude, deviation) in [(0.0, -1.0), (f64::NAN, 1.0), (0.0, f64::INFINITY)] {
        let msg = message(catgeoalt::create(altitude, deviation));
        assert!(
            msg.starts_with("catgeoalt: expected a finite altitude and a non-negative deviation"),
            "{msg}"
        );
    }
    // A CRS wrapper (tag 279) around a well-formed range is accepted; the
    // wrapped value is checked.
    let wrapped = |spec: CborValue| {
        CborValue::Tag(
            279,
            Box::new(CborValue::Array(vec![CborValue::Integer(4326), spec])),
        )
    };
    sign_validated(vec![(
        cat_keys::CATGEOALT,
        wrapped(CborValue::Array(vec![
            CborValue::Integer(1),
            CborValue::Integer(2),
        ])),
    )])
    .unwrap();
    assert!(sign_validated(vec![(
        cat_keys::CATGEOALT,
        wrapped(CborValue::Array(vec![CborValue::Integer(1)])),
    )])
    .is_err());
    assert!(sign_validated(vec![(
        cat_keys::CATGEOALT,
        CborValue::Tag(279, Box::new(CborValue::Integer(1))),
    )])
    .is_err());
}

#[test]
fn cattpk_holds_a_der_subject_public_key_info() {
    use p256::pkcs8::EncodePublicKey;
    let spki = p256::SecretKey::from_slice(&[7; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap();
    let claim = cattpk::create(spki.as_bytes()).unwrap();
    assert_eq!(claim, CborValue::Bytes(spki.as_bytes().to_vec()));
    sign_validated(vec![(cat_keys::CATTPK, claim)]).unwrap();
    for bad in [&b""[..], b"not der", &spki.as_bytes()[..10]] {
        let msg = message(cattpk::create(bad));
        assert!(
            msg.starts_with("cattpk: not a DER SubjectPublicKeyInfo"),
            "{msg}"
        );
    }
    assert!(sign_validated(vec![(cat_keys::CATTPK, CborValue::Text("key".into()))]).is_err());
}

#[test]
fn catifdata_in_a_recipient_s_token_holds_text() {
    let one = catifdata::text("x");
    let many = catifdata::list(["https://content.example.net/some/content"]);
    assert_eq!(
        many,
        CborValue::Array(vec![CborValue::Text(
            "https://content.example.net/some/content".into()
        )])
    );
    // Signed as a response to a catif claim, the only place outside a
    // template that 4.7.3 allows it
    let response = |value: CborValue| {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATIFDATA, value)
            .validate_claims()
            .catif_response(true)
            .sign(KEY)
            .map(drop)
    };
    response(one.clone()).unwrap();
    response(many.clone()).unwrap();
    response(catifdata::list(Vec::<String>::new())).unwrap();
    // In any other token it's refused (4.7.3: issuers "MUST NOT" use it).
    for value in [one, many] {
        match sign_validated(vec![(cat_keys::CATIFDATA, value)]) {
            Err(Error::MalformedClaim { claim, reason }) => assert_eq!(
                format!("{claim}: {reason}"),
                "catifdata: CTA-5007-B 4.7.3 allows it only in the context of a catif claim; \
                 set TokenBuilder::catif_response for a token issued in response to one"
            ),
            other => panic!("expected MalformedClaim, got {other:?}"),
        }
    }
    // Without validate_claims it signs, as any hand-built claim does.
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATIFDATA, catifdata::text("x"))
        .sign(KEY)
        .unwrap();
    // Outside a catif template, replacers and claim sets aren't allowed.
    for bad in [
        CborValue::Array(vec![CborValue::Integer(1)]),
        CborValue::Integer(1),
        CborValue::Bytes(vec![1]),
    ] {
        assert!(
            matches!(response(bad.clone()), Err(Error::MalformedClaim { claim, .. }) if claim == "catifdata"),
            "{bad:?}"
        );
    }
}

#[test]
fn catifdata_in_a_catif_template_matches_4_9_1_2() {
    // catifdata: [1], replaced by the recipient with the requested URI,
    // the token removed
    let template = catifdata::template([catif::Part::Replace(catif::URI_WITHOUT_TOKEN)]).unwrap();
    assert_eq!(template, CborValue::Array(vec![CborValue::Integer(1)]));
    let claim = catif::create([(
        cwt_keys::EXP,
        catif::Action::new(307).header(
            "Location",
            vec![
                catif::Part::text("https://auth.example.net/?CAT="),
                catif::Part::token([
                    (cwt_keys::ISS, CborValue::Null),
                    (cwt_keys::IAT, CborValue::Null),
                    (cat_keys::CATIFDATA, template),
                ]),
            ],
        ),
    )]);
    claim.unwrap();
    // In a template, a value catif wouldn't allow is still refused.
    let bad = catif::create([(
        cwt_keys::EXP,
        catif::Action::new(307).header(
            "Location",
            vec![catif::Part::token([(
                cat_keys::CATIFDATA,
                CborValue::Array(vec![CborValue::Bool(true)]),
            )])],
        ),
    )]);
    assert!(message(bad).contains(
        "Malformed catifdata claim: in a catif token, items are text, integers or claim sets"
    ));
}

#[test]
fn catgeocoord_signs_only_with_the_non_conformant_opt_in() {
    let claim = catgeocoord::create([Location::new(39.9526, -75.1652, 5000)]).unwrap();
    let builder = || {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATGEOCOORD, claim.clone())
            .validate_claims()
    };
    assert!(builder().sign(KEY).is_err());
    assert!(builder()
        .allow_unencrypted_catgeocoord(false)
        .sign(KEY)
        .is_err());
    builder()
        .allow_unencrypted_catgeocoord(true)
        .sign(KEY)
        .unwrap();
    // The shape is still checked.
    assert!(TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(
            cat_keys::CATGEOCOORD,
            CborValue::Array(vec![CborValue::Array(vec![
                CborValue::Integer(91),
                CborValue::Integer(0),
                CborValue::Integer(1),
            ])]),
        )
        .validate_claims()
        .allow_unencrypted_catgeocoord(true)
        .sign(KEY)
        .is_err());
    // A catgeocoord in a catif token template is refused whatever the outer
    // builder allows: the recipient signs that token.
    let catif = catif::create([(
        cwt_keys::EXP,
        catif::Action::new(307).header(
            "Location",
            vec![catif::Part::token([(cat_keys::CATGEOCOORD, claim.clone())])],
        ),
    )]);
    assert!(message(catif).contains("encrypted claim"));
}

#[test]
fn a_catpor_expiration_is_a_numeric_date() {
    // As for exp (CTA-5007-B 4.5): negative dates are valid, negative zero
    // and non-finite floats aren't.
    let por = |exp: CborValue| {
        CborValue::Array(vec![CborValue::Float(0.5), CborValue::Bytes(vec![1]), exp])
    };
    for ok in [
        CborValue::Integer(-1),
        CborValue::Integer(0),
        CborValue::Float(-1.5),
        CborValue::Float(0.0),
        CborValue::Float(1_700_000_000.5),
    ] {
        sign_validated(vec![(cat_keys::CATPOR, por(ok.clone()))])
            .unwrap_or_else(|e| panic!("{ok:?}: {e}"));
    }
    for bad in [
        CborValue::Float(-0.0),
        CborValue::Float(f64::NAN),
        CborValue::Float(f64::INFINITY),
        CborValue::Text("soon".into()),
    ] {
        assert!(
            matches!(
                sign_validated(vec![(cat_keys::CATPOR, por(bad.clone()))]),
                Err(Error::MalformedClaim { claim, reason: m }) if claim == "catpor" && m.starts_with("the expiration must be a NumericDate")
            ),
            "{bad:?}"
        );
    }
}
