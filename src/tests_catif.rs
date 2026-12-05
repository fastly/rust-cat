//! The `catif` builder (CTA-5007-B 4.9.1): actions keyed by claim key or
//! array of claim keys, each `[status, ? headers, ? kid]`.

use crate::catif::{self, Action, HeaderValue, Part};
use crate::constants::{cat_keys, cwt_keys};
use crate::{header::Algorithm, token::TokenBuilder, CborValue, Error, MapKey};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

/// `claim: reason` for the `Error::MalformedClaim` `result` fails with
#[track_caller]
fn message(result: Result<CborValue, Error>) -> String {
    match result {
        Err(Error::MalformedClaim { claim, reason }) => format!("{claim}: {reason}"),
        other => panic!("expected MalformedClaim, got {other:?}"),
    }
}

#[test]
fn the_4_9_1_1_example_encodes_as_the_spec_shows() {
    // {4: [307, {"Location": "http://auth.example.net/"}]}
    let claim = catif::create([(
        cwt_keys::EXP,
        Action::new(307).header("Location", "http://auth.example.net/"),
    )])
    .unwrap();
    assert_eq!(
        claim,
        CborValue::map([(
            cwt_keys::EXP,
            CborValue::Array(vec![
                CborValue::Integer(307),
                CborValue::map([("Location", text("http://auth.example.net/"))]),
            ]),
        )])
    );
}

#[test]
fn the_4_9_1_2_example_with_a_token_and_a_kid() {
    let catu = CborValue::map([
        (
            1,
            CborValue::Array(vec![CborValue::Integer(0), text("auth.example.net")]),
        ),
        (2, CborValue::Array(vec![CborValue::Integer(0), text("/")])),
    ]);
    let claim = catif::create([(
        cwt_keys::EXP,
        Action::new(307)
            .header(
                "Location",
                vec![
                    Part::text("https://auth.example.net/?CAT="),
                    Part::token([
                        (cwt_keys::ISS, CborValue::Null),
                        (cwt_keys::IAT, CborValue::Null),
                        (cat_keys::CATU, catu.clone()),
                        (
                            cat_keys::CATIFDATA,
                            CborValue::Array(vec![CborValue::Integer(1)]),
                        ),
                    ]),
                ],
            )
            .kid("abc123"),
    )])
    .unwrap();
    let expected = CborValue::map([(
        cwt_keys::EXP,
        CborValue::Array(vec![
            CborValue::Integer(307),
            CborValue::map([(
                "Location",
                CborValue::Array(vec![
                    text("https://auth.example.net/?CAT="),
                    CborValue::map([
                        (cwt_keys::ISS, CborValue::Null),
                        (cwt_keys::IAT, CborValue::Null),
                        (cat_keys::CATU, catu),
                        (
                            cat_keys::CATIFDATA,
                            CborValue::Array(vec![CborValue::Integer(1)]),
                        ),
                    ]),
                ]),
            )]),
            text("abc123"),
        ]),
    )]);
    assert_eq!(claim, expected);
}

#[test]
fn keys_can_be_claim_keys_or_arrays_of_them() {
    let claim = catif::create([
        (MapKey::from(cat_keys::CATU), Action::new(403)),
        (
            MapKey::Array(vec![
                cat_keys::CATNIP.into(),
                cat_keys::CATGEOISO3166.into(),
            ]),
            Action::new(451),
        ),
        (MapKey::from("private"), Action::new(401)),
    ])
    .unwrap();
    let CborValue::Map(actions) = &claim else {
        panic!("a map")
    };
    assert_eq!(actions.len(), 3);
    // An action with only a status is a one-element array.
    assert_eq!(
        claim.get(cat_keys::CATU),
        Some(&CborValue::Array(vec![CborValue::Integer(403)]))
    );
}

#[test]
fn a_kid_without_headers_writes_an_empty_header_map() {
    // [status, ? headers, ? kid] is positional.
    let claim = catif::create([(cwt_keys::EXP, Action::new(401).kid("k1"))]).unwrap();
    assert_eq!(
        claim.get(cwt_keys::EXP),
        Some(&CborValue::Array(vec![
            CborValue::Integer(401),
            CborValue::map(Vec::<(i32, CborValue)>::new()),
            text("k1"),
        ]))
    );
}

#[test]
fn the_builder_refuses_what_recipients_needn_t_process() {
    let exp = |action: Action| catif::create([(cwt_keys::EXP, action)]);
    for (result, expected) in [
        (
            exp(Action::new(99)),
            "catif: the action for 4: the status must be an HTTP status code from 100 to 599, got Integer(99)",
        ),
        (
            exp(Action::new(600)),
            "catif: the action for 4: the status must be an HTTP status code from 100 to 599, got Integer(600)",
        ),
        (
            exp(Action::new(307).header("Bad Name", "x")),
            "catif: the action for 4: \"Bad Name\" isn't a valid header name",
        ),
        (
            exp(Action::new(307).header("Location", "a").header("location", "b")),
            "catif: the action for 4: header location is given twice (names are case-insensitive)",
        ),
        (
            exp(Action::new(307).header("Location", "https://a/\r\nSet-Cookie: x=1")),
            "catif: the action for 4: header Location has a control character, which a header field value can't hold",
        ),
        (
            exp(Action::new(307).header("Location", vec![Part::text("a\n")])),
            "catif: the action for 4: header Location has a control character, which a header field value can't hold",
        ),
        (
            exp(Action::new(307).header("Location", Vec::<Part>::new())),
            "catif: the action for 4: header Location has an empty array of parts",
        ),
        (
            exp(Action::new(307).header(
                "Location",
                vec![Part::token([(cat_keys::CATU, CborValue::Null)])],
            )),
            "catif: the action for 4: the token in header Location has a null 312; only iss and iat are filled in by the recipient",
        ),
        (
            catif::create([(MapKey::Array(vec![]), Action::new(403))]),
            "catif: a key is an empty array of claim keys",
        ),
        (
            catif::create([(cwt_keys::EXP, Action::new(401)), (cwt_keys::EXP, Action::new(403))]),
            "catif: key 4 is given twice",
        ),
    ] {
        assert_eq!(message(result), expected);
    }
    // Tabs are allowed in field values.
    exp(Action::new(307).header("X", "a\tb")).unwrap();
}

#[test]
fn header_parts_are_limited_to_49_in_all() {
    // "fewer than 50 elements in all Arrays within the header map, added
    // together"
    let parts = |n: usize| vec![Part::Replace(catif::URI); n];
    catif::create([(
        cwt_keys::EXP,
        Action::new(307)
            .header("A", parts(25))
            .header("B", parts(24)),
    )])
    .unwrap();
    let msg = message(catif::create([(
        cwt_keys::EXP,
        Action::new(307)
            .header("A", parts(25))
            .header("B", parts(25)),
    )]));
    assert!(
        msg.ends_with(
            "the headers have 50 array elements in all; recipients must process only fewer than 50"
        ),
        "{msg}"
    );
    // Text values don't count; only array elements do.
    let mut action = Action::new(307).header("A", parts(49));
    for i in 0..10 {
        action = action.header(format!("X-{i}"), "text");
    }
    catif::create([(cwt_keys::EXP, action)]).unwrap();
}

#[test]
fn header_values_convert_from_text_and_parts() {
    assert_eq!(HeaderValue::from("a"), HeaderValue::Text("a".into()));
    assert_eq!(
        HeaderValue::from(vec![Part::Replace(catif::REJECTED_LABELS)]),
        HeaderValue::Parts(vec![Part::Replace(2)])
    );
    assert_eq!(
        (catif::URI, catif::URI_WITHOUT_TOKEN, catif::REJECTED_LABELS),
        (0, 1, 2)
    );
}

#[test]
fn validate_claims_checks_a_hand_built_catif() {
    // Built by hand, a malformed catif signs unless validate_claims is set.
    let bad = CborValue::map([(
        cwt_keys::EXP,
        CborValue::Array(vec![
            CborValue::Integer(307),
            CborValue::map([("Location", CborValue::Integer(1))]),
        ]),
    )]);
    let builder = || {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATIF, bad.clone())
    };
    builder().sign(KEY).unwrap();
    assert!(matches!(
        builder().validate_claims().sign(KEY),
        Err(Error::MalformedClaim { claim, reason: m })
            if claim == "catif" && m.starts_with("the action for 4: header Location must be text")
    ));
    for bad in [
        text("x"),
        CborValue::map([(cwt_keys::EXP, CborValue::Integer(307))]),
        CborValue::map([(cwt_keys::EXP, CborValue::Array(vec![]))]),
        CborValue::map([(
            cwt_keys::EXP,
            CborValue::Array(vec![
                CborValue::Integer(307),
                CborValue::map(Vec::<(i32, CborValue)>::new()),
                CborValue::Integer(1),
            ]),
        )]),
        CborValue::map([(
            cwt_keys::EXP,
            CborValue::Array(vec![
                CborValue::Integer(307),
                CborValue::map([(1, text("x"))]),
            ]),
        )]),
        CborValue::map([(
            cwt_keys::EXP,
            CborValue::Array(vec![
                CborValue::Integer(307),
                CborValue::map([("X", CborValue::Array(vec![CborValue::Bool(true)]))]),
            ]),
        )]),
    ] {
        assert!(
            matches!(
                TokenBuilder::new()
                    .algorithm(Algorithm::HmacSha256)
                    .custom_cbor(cat_keys::CATIF, bad.clone())
                    .validate_claims()
                    .sign(KEY),
                Err(Error::MalformedClaim { claim, .. }) if claim == "catif"
            ),
            "{bad:?}"
        );
    }
    // A built claim signs with validate_claims.
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(
            cat_keys::CATIF,
            catif::create([(cwt_keys::EXP, Action::new(401))]).unwrap(),
        )
        .validate_claims()
        .sign(KEY)
        .unwrap();
}

#[test]
fn arrays_inside_embedded_tokens_count_toward_the_limit() {
    // "fewer than 50 elements in all Arrays within the header map": a token
    // part with an aud array of 48 adds 48 to the part array's 1.
    let aud = |n: usize| CborValue::Array(vec![text("a"); n]);
    let action = |n: usize| {
        Action::new(307).header("Location", vec![Part::token([(cwt_keys::AUD, aud(n))])])
    };
    catif::create([(cwt_keys::EXP, action(48))]).unwrap();
    let msg = message(catif::create([(cwt_keys::EXP, action(49))]));
    assert!(
        msg.contains("the headers have 50 array elements in all"),
        "{msg}"
    );
    // Nested arrays count too: 1 part + 2 outer + 48 inner
    let nested = Action::new(307).header(
        "X",
        vec![Part::token([(
            100,
            CborValue::Array(vec![aud(24), aud(24)]),
        )])],
    );
    let msg = message(catif::create([(cwt_keys::EXP, nested)]));
    assert!(msg.contains("51 array elements"), "{msg}");
}

#[test]
fn a_key_array_holds_only_claim_keys() {
    let nested = MapKey::Array(vec![MapKey::Array(vec![cwt_keys::EXP.into()])]);
    assert_eq!(
        message(catif::create([(nested, Action::new(401))])),
        "catif: key [[4]] nests an array; a key array holds only claim keys"
    );
}

#[test]
fn simple_22_counts_as_a_null() {
    // Simple(22) encodes as CBOR null, so it's refused where null is.
    let with = |label: i32| {
        catif::create([(
            cwt_keys::EXP,
            Action::new(307).header(
                "Location",
                vec![Part::token([(label, CborValue::Simple(22))])],
            ),
        )])
    };
    let msg = message(with(cat_keys::CATU));
    assert!(msg.contains("has a null 312"), "{msg}");
    with(cwt_keys::ISS).unwrap();
}

#[test]
fn a_kid_can_t_hold_control_characters() {
    assert_eq!(
        message(catif::create([(
            cwt_keys::EXP,
            Action::new(401).kid("k\r\n1")
        )])),
        "catif: the action for 4: the kid has a control character"
    );
}

#[test]
fn an_embedded_token_s_claims_are_checked_as_claims() {
    let token = |claims: Vec<(i32, CborValue)>| {
        catif::create([(
            cwt_keys::EXP,
            Action::new(307).header("Location", vec![Part::token(claims)]),
        )])
    };
    // The iss / iat placeholders are fine; a malformed CAT claim isn't.
    token(vec![
        (cwt_keys::ISS, CborValue::Null),
        (cwt_keys::IAT, CborValue::Null),
        (cat_keys::CATREPLAY, CborValue::Integer(1)),
    ])
    .unwrap();
    for (claims, expected) in [
        (
            vec![(cat_keys::CATREPLAY, CborValue::Integer(7))],
            "catreplay 7 isn't defined",
        ),
        (
            vec![(cat_keys::CATM, CborValue::Array(vec![]))],
            "CATM claim lists no methods",
        ),
        (vec![(cwt_keys::EXP, text("soon"))], "exp"),
        (vec![(cwt_keys::ISS, CborValue::Integer(1))], "iss"),
    ] {
        let msg = message(token(claims.clone()));
        assert!(
            msg.starts_with(
                "catif: the action for 4: the token in header Location has an invalid claim: "
            ),
            "{msg}"
        );
        assert!(msg.contains(expected), "{claims:?}: {msg}");
    }
}

#[test]
fn validate_checks_a_decoded_claim_as_create_does() {
    let claim = catif::create([(
        cwt_keys::EXP,
        Action::new(307).header(
            "Location",
            vec![
                Part::text("https://a.example/?r="),
                Part::Replace(catif::URI),
            ],
        ),
    )])
    .unwrap();
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATIF, claim.clone())
        .sign(KEY)
        .unwrap();
    let decoded = token.get_custom_claim(cat_keys::CATIF).unwrap();
    assert_eq!(decoded, &claim);
    catif::validate(decoded).unwrap();
    // An empty header map with no kid is well-formed, though the builder
    // writes [status] instead.
    catif::validate(&CborValue::map([(
        cwt_keys::EXP,
        CborValue::Array(vec![
            CborValue::Integer(401),
            CborValue::map(Vec::<(i32, CborValue)>::new()),
        ]),
    )]))
    .unwrap();
    let bad = CborValue::map([(
        cwt_keys::EXP,
        CborValue::Array(vec![CborValue::Integer(99)]),
    )]);
    match catif::validate(&bad) {
        Err(Error::MalformedClaim { claim, reason }) if claim == "catif" => assert!(
            reason.starts_with("the action for 4: the status must be"),
            "{reason}"
        ),
        other => panic!("expected a malformed catif, got {other:?}"),
    }
}
