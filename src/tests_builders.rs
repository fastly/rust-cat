//! The claim builders refuse values that CTA-5007-B defines as invalid, or
//! that this crate's verifier rejects, so issuers find out when building.

use std::collections::BTreeMap;

use crate::cat_claims::{catgeoiso3166, catnip};
use crate::constants::{renewal_params, renewal_types};
use crate::{catdpop, catm, catr, catreplay, CborValue, Error};

#[test]
fn catm_needs_at_least_one_method_and_no_more_than_the_limit() {
    assert!(matches!(
        catm::create(vec![]),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catm"
    ));
    let many: Vec<String> = (0..=crate::token::MAX_CATM_METHODS)
        .map(|i| format!("M{i}"))
        .collect();
    assert!(matches!(
        catm::create(many.iter().map(String::as_str).collect()),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catm"
    ));
    assert_eq!(
        catm::create(vec!["GET"]).unwrap(),
        vec![CborValue::Text("GET".into())]
    );
}

#[test]
fn catreplay_accepts_only_the_defined_values() {
    for v in [0, 1, 2] {
        assert_eq!(catreplay::create(v).unwrap(), CborValue::Integer(v.into()));
    }
    for v in [-1, 3, 99] {
        assert!(
            matches!(catreplay::create(v), Err(Error::MalformedClaim { claim, .. }) if claim == "catreplay"),
            "{v}"
        );
    }
}

#[test]
fn catdpop_is_checked_like_the_verifier_checks_it() {
    let settings =
        |entries: &[(i32, CborValue)]| entries.iter().cloned().collect::<BTreeMap<_, _>>();
    catdpop::create(settings(&[
        (catdpop::WINDOW, CborValue::Integer(30)),
        (catdpop::JTI, CborValue::Integer(1)),
        (-5, CborValue::Text("private".into())),
    ]))
    .unwrap();
    for (entries, what) in [
        (
            vec![(catdpop::CRIT, CborValue::Array(vec![CborValue::Integer(7)]))],
            "crit 7",
        ),
        (
            vec![(catdpop::CRIT, CborValue::Array(vec![CborValue::Integer(0)]))],
            "crit 0",
        ),
        (
            vec![(catdpop::CRIT, CborValue::Integer(7))],
            "crit not an array",
        ),
        (
            vec![(catdpop::WINDOW, CborValue::Integer(-1))],
            "negative window",
        ),
        (
            vec![(catdpop::JTI, CborValue::Text("1".into()))],
            "text jti",
        ),
    ] {
        assert!(
            matches!(
                catdpop::create(settings(&entries)),
                Err(Error::MalformedClaim { claim, .. }) if claim == "catdpop"
            ),
            "{what}"
        );
    }
}

fn renewal(entries: &[(i32, CborValue)]) -> BTreeMap<i32, CborValue> {
    entries.iter().cloned().collect()
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.into())
}

fn texts(items: &[&str]) -> CborValue {
    CborValue::Array(items.iter().map(|s| text(s)).collect())
}

#[test]
fn catr_builders_produce_valid_claims() {
    for params in [
        catr::automatic_renewal(300, Some(60)),
        catr::cookie_renewal(
            300,
            Some(60),
            Some("CTA-Common-Access-Token"),
            Some(vec!["Path=/", "HttpOnly", "Secure", "SameSite=Strict"]),
        ),
        catr::header_renewal(
            300,
            None,
            Some("CTA-Common-Access-Token"),
            Some(vec![
                "a=1",
                "b",
                "c=?1",
                "d=\"x y\"",
                "e=tok/en",
                "f=:aGk=:",
                "g=::",
            ]),
        ),
        catr::redirect_renewal(300, Some(30), Some(307)),
        catr::redirect_renewal(300, None, None),
        catr::automatic_renewal_with(300, None, None, None, None),
        catr::automatic_renewal_with(300, Some(60), Some("session"), None, None),
        catr::automatic_renewal_with(300, None, None, Some("CTA-Common-Access-Token"), None),
        catr::automatic_renewal_with(300, None, None, None, Some(302)),
        catr::automatic_renewal_with(300, None, Some("session"), Some("X-Token"), Some(307)),
    ] {
        catr::create(params.clone()).unwrap_or_else(|e| panic!("{params:?}: {e}"));
    }
}

#[test]
fn automatic_renewal_takes_names_and_a_status_code() {
    // CTA-5007-B 4.9.2.1: name (3/4) and status code (7) parameters apply
    // to the way the token arrived; all three may be given together.
    let params =
        catr::automatic_renewal_with(3600, Some(300), Some("session"), Some("X-Token"), Some(307));
    assert_eq!(
        params,
        BTreeMap::from([
            (renewal_params::TYPE, CborValue::Integer(0)),
            (renewal_params::EXPADD, CborValue::Integer(3600)),
            (renewal_params::DEADLINE, CborValue::Integer(300)),
            (renewal_params::COOKIE_NAME, text("session")),
            (renewal_params::HEADER_NAME, text("X-Token")),
            (renewal_params::STATUS_CODE, CborValue::Integer(307)),
        ])
    );
    // Without options it's automatic_renewal.
    assert_eq!(
        catr::automatic_renewal_with(3600, Some(300), None, None, None),
        catr::automatic_renewal(3600, Some(300))
    );
    // create checks them as for the other types.
    for (params, why) in [
        (
            catr::automatic_renewal_with(300, None, Some("bad name"), None, None),
            "isn't a valid cookie or header name",
        ),
        (
            catr::automatic_renewal_with(300, None, None, Some("X:Y"), None),
            "isn't a valid cookie or header name",
        ),
        (
            catr::automatic_renewal_with(300, None, None, None, Some(200)),
            "status code",
        ),
    ] {
        match catr::create(params) {
            Err(Error::MalformedClaim { claim, reason }) if claim == "catr" => {
                assert!(reason.contains(why), "{reason}")
            }
            other => panic!("expected a malformed catr, got {other:?}"),
        }
    }
}

#[test]
fn catr_rejects_what_a_recipient_must_not_renew() {
    let ty = |t: i32| (renewal_params::TYPE, CborValue::Integer(t.into()));
    let add = (renewal_params::EXPADD, CborValue::Integer(300));
    let cases: Vec<(BTreeMap<i32, CborValue>, &str)> = vec![
        (renewal(std::slice::from_ref(&add)), "renewal type"),
        (
            renewal(&[ty(renewal_types::COOKIE)]),
            "expiration extension",
        ),
        (
            renewal(&[
                ty(renewal_types::COOKIE),
                (renewal_params::EXPADD, CborValue::Integer(-1)),
            ]),
            "non-negative",
        ),
        (
            renewal(&[
                ty(renewal_types::COOKIE),
                add.clone(),
                (renewal_params::DEADLINE, CborValue::Integer(-5)),
            ]),
            "non-negative",
        ),
        // Parameters inappropriate for the type
        (
            renewal(&[
                ty(renewal_types::AUTOMATIC),
                add.clone(),
                (renewal_params::COOKIE_PARAMS, texts(&["Secure"])),
            ]),
            "isn't appropriate",
        ),
        (
            renewal(&[
                ty(renewal_types::AUTOMATIC),
                add.clone(),
                (renewal_params::HEADER_PARAMS, texts(&["a"])),
            ]),
            "isn't appropriate",
        ),
        (
            renewal(&[
                ty(renewal_types::COOKIE),
                add.clone(),
                (renewal_params::HEADER_NAME, text("X")),
            ]),
            "isn't appropriate",
        ),
        (
            renewal(&[
                ty(renewal_types::HEADER),
                add.clone(),
                (renewal_params::STATUS_CODE, CborValue::Integer(307)),
            ]),
            "isn't appropriate",
        ),
        (
            renewal(&[
                ty(renewal_types::REDIRECT),
                add.clone(),
                (renewal_params::COOKIE_NAME, text("c")),
            ]),
            "isn't appropriate",
        ),
        // Names and parameters the recipient can't use safely
        (
            catr::cookie_renewal(300, None, Some("bad name"), None),
            "valid cookie or header name",
        ),
        (
            catr::cookie_renewal(300, None, Some("a;b"), None),
            "valid cookie or header name",
        ),
        (
            catr::cookie_renewal(300, None, None, Some(vec!["Path=/; evil=1"])),
            "RFC 6265",
        ),
        (
            catr::cookie_renewal(300, None, None, Some(vec!["Path=/\n"])),
            "RFC 6265",
        ),
        (
            catr::header_renewal(300, None, Some("X Header"), None),
            "valid cookie or header name",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["Upper=1"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=\"unterminated"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=1;b=2"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=?2"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=:A:"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=:ab=c:"])),
            "RFC 8941",
        ),
        (
            catr::header_renewal(300, None, None, Some(vec!["a=:abc=d==:"])),
            "RFC 8941",
        ),
        // Redirect status codes
        (
            catr::redirect_renewal(300, None, Some(200)),
            "between 300 and 399",
        ),
        (
            catr::redirect_renewal(300, None, Some(400)),
            "between 300 and 399",
        ),
    ];
    for (params, why) in cases {
        match catr::create(params.clone()) {
            Err(Error::MalformedClaim { claim, reason }) if claim == "catr" => {
                assert!(reason.contains(why), "{params:?}: {reason}")
            }
            other => panic!("{params:?}: expected a malformed catr ({why}), got {other:?}"),
        }
    }
}

#[test]
fn catr_leaves_unknown_types_and_private_labels_alone() {
    // CTA-5007-B 4.9.2 reserves negative labels for private use, and an
    // unknown renewal type is ignored by recipients.
    catr::create(renewal(&[
        (renewal_params::TYPE, CborValue::Integer(9)),
        (renewal_params::EXPADD, CborValue::Float(1.5)),
        (renewal_params::COOKIE_PARAMS, texts(&["Secure"])),
        (-3, CborValue::Null),
    ]))
    .unwrap();
}

#[test]
fn list_claims_need_at_least_one_entry() {
    // CTA-5007-B 4.6.9 and 4.6.14: [ + ... ]
    assert!(
        matches!(catnip::create(vec![]), Err(Error::MalformedClaim { claim, reason: m }) if claim == "catnip" && m.contains("no networks"))
    );
    assert!(matches!(
        catnip::from_identifiers(&[]),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
    ));
    assert!(matches!(
        catnip::create_allowing_precise(vec![]),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
    ));
    assert!(matches!(
        catgeoiso3166::create(vec![]),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catgeoiso3166"
    ));
    assert_eq!(catgeoiso3166::create(vec!["US"]).unwrap().len(), 1);
}

#[test]
fn catgeoiso3166_codes_are_checked() {
    for code in [
        "US", "CA", "US-CA", "us-ca", "fr", "FR", "NA", "GB-ENG", "FR-75", "AQ", "XK", "xk",
        "XK-01",
    ] {
        catgeoiso3166::create(vec![code]).unwrap_or_else(|e| panic!("{code}: {e}"));
    }
    for code in [
        "XX", "UK", "EU", "XA", "ZZ", "QM", "AA", "USA", "U", "", "US-", "US-ABCD", "US-CA-1",
        "-CA", "U5", "US-C@",
    ] {
        assert!(
            matches!(
                catgeoiso3166::create(vec![code]),
                Err(Error::MalformedClaim { claim, .. }) if claim == "catgeoiso3166"
            ),
            "{code:?}"
        );
    }
    // One bad code rejects the claim.
    assert!(catgeoiso3166::create(vec!["US", "XX"]).is_err());
    assert_eq!(catgeoiso3166::ISO_3166_1_ALPHA_2.len(), 250);
    assert!(catgeoiso3166::ISO_3166_1_ALPHA_2.is_sorted());
}

#[test]
fn catgeoiso3166_reproduces_the_cta_a8_claim() {
    // CTA-5007-B A.8 restricts a token to ["fr"]: codes keep their case.
    let claim = catgeoiso3166::create(vec!["fr"]).unwrap();
    assert_eq!(claim, vec![CborValue::Text("fr".into())]);
    let bytes = crate::token::TokenBuilder::new()
        .algorithm(crate::header::Algorithm::HmacSha256)
        .custom_array(crate::cat_keys::CATGEOISO3166, claim)
        .sign(b"key")
        .unwrap()
        .to_bytes()
        .unwrap();
    // 316: ["fr"]
    let expected = [0x19, 0x01, 0x3c, 0x81, 0x62, b'f', b'r'];
    assert!(bytes.windows(expected.len()).any(|w| w == expected));
}

// --- TokenBuilder::validate_claims: the same checks at sign time, for
// claims written with custom_cbor

const SIGNING_KEY: &[u8] = b"builders-test-hmac-key-of-32-bytes!!";

fn builder() -> crate::TokenBuilder {
    crate::TokenBuilder::new().algorithm(crate::Algorithm::HmacSha256)
}

/// A claim verifiers reject: what it is, its label and value, and whether an
/// error is the one `validate_claims` gives for it
type InvalidClaim = (&'static str, i32, CborValue, fn(&Error) -> bool);

fn invalid_claims() -> Vec<InvalidClaim> {
    use crate::constants::cat_keys;
    vec![
        (
            "catreplay 7",
            cat_keys::CATREPLAY,
            CborValue::Integer(7),
            |e| matches!(e, Error::MalformedClaim { claim, reason: m } if claim == "catreplay" && m.contains("catreplay 7")),
        ),
        (
            "catreplay as text",
            cat_keys::CATREPLAY,
            text("1"),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catreplay"),
        ),
        (
            "catm empty",
            cat_keys::CATM,
            CborValue::Array(vec![]),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catm"),
        ),
        (
            "catm not an array",
            cat_keys::CATM,
            text("GET"),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catm"),
        ),
        (
            "catm member not text",
            cat_keys::CATM,
            CborValue::Array(vec![text("GET"), CborValue::Integer(1)]),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catm"),
        ),
        (
            "catm over the limit",
            cat_keys::CATM,
            CborValue::Array(
                (0..=crate::token::MAX_CATM_METHODS)
                    .map(|i| text(&format!("M{i}")))
                    .collect(),
            ),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catm"),
        ),
        (
            "catr without an expiration extension",
            cat_keys::CATR,
            CborValue::map(renewal(&[(
                renewal_params::TYPE,
                CborValue::Integer(renewal_types::AUTOMATIC as i64),
            )])),
            |e| e.malformed_claim() == Some("catr"),
        ),
        (
            "catr not a map",
            cat_keys::CATR,
            CborValue::Integer(0),
            |e| e.malformed_claim() == Some("catr"),
        ),
        (
            "catdpop crit 7",
            cat_keys::CATDPOP,
            CborValue::map(BTreeMap::from([(
                catdpop::CRIT,
                CborValue::Array(vec![CborValue::Integer(7)]),
            )])),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catdpop"),
        ),
        (
            "catnip full address",
            cat_keys::CATNIP,
            CborValue::Array(catnip::create_allowing_precise(vec!["192.0.2.1"]).unwrap()),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catnip"),
        ),
        (
            "catnip /32 prefix",
            cat_keys::CATNIP,
            CborValue::Array(catnip::create_allowing_precise(vec!["192.0.2.0/32"]).unwrap()),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catnip"),
        ),
        (
            "catnip empty",
            cat_keys::CATNIP,
            CborValue::Array(vec![]),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catnip"),
        ),
        ("catv 2", cat_keys::CATV, CborValue::Integer(2), |e| {
            matches!(e, Error::UnsupportedVersion(2))
        }),
        (
            "catv as text",
            cat_keys::CATV,
            text("1"),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catv"),
        ),
        (
            "catu not a map",
            cat_keys::CATU,
            text("/a"),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catu"),
        ),
        (
            "catu regex outside POSIX ERE",
            cat_keys::CATU,
            crate::cat_claims::catu::create(BTreeMap::from([(
                crate::constants::uri_components::PATH,
                crate::cat_claims::catu::regex_match(r"\d+", vec![]),
            )])),
            |e| matches!(e, Error::MalformedClaim { claim, reason: m } if claim == "catu" && m.contains("regex syntax")),
        ),
        (
            "catu short hash",
            cat_keys::CATU,
            crate::cat_claims::catu::create(BTreeMap::from([(
                crate::constants::uri_components::PATH,
                crate::cat_claims::catu::sha256_match(vec![0; 31]),
            )])),
            |e| matches!(e, Error::MalformedClaim { claim, reason: m } if claim == "catu" && m.contains("must be 32 bytes")),
        ),
        (
            "catnetprint value not text",
            cat_keys::CATNETPRINT,
            CborValue::map(BTreeMap::from([
                (
                    crate::constants::netprint_params::FINGERPRINT_TYPE,
                    CborValue::Integer(crate::FingerprintType::JA3 as i64),
                ),
                (
                    crate::constants::netprint_params::FINGERPRINT_VALUE,
                    CborValue::Integer(7),
                ),
            ])),
            |e| matches!(e, Error::MalformedClaim { claim, .. } if claim == "catnetprint"),
        ),
        (
            "cnf not a map",
            crate::constants::cwt_keys::CNF,
            CborValue::Integer(1),
            |e| matches!(e, Error::MalformedClaim { claim, reason: m } if claim == "cnf" && m.contains("confirmation methods")),
        ),
        (
            "moqt not an array",
            crate::constants::moqt_keys::MOQT,
            text("x"),
            |e| e.malformed_claim() == Some("moqt"),
        ),
    ]
}

#[test]
fn validate_claims_checks_moqt_reval_in_a_moq_token() {
    use crate::constants::moqt_keys;
    let moqt = crate::moqt::MoqtClaim::new(vec![crate::moqt::MoqtScope::new([
        crate::moqt::MoqtAction::Setup,
    ])])
    .to_cbor();
    // The scope is valid on its own, so the interval is what's refused.
    builder()
        .custom_cbor(moqt_keys::MOQT, moqt.clone())
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();
    let bad_reval = || {
        builder()
            .custom_cbor(moqt_keys::MOQT, moqt.clone())
            .custom_cbor(moqt_keys::MOQT_REVAL, text("soon"))
    };
    bad_reval().sign(SIGNING_KEY).unwrap();
    assert!(matches!(
        bad_reval().validate_claims().sign(SIGNING_KEY),
        Err(Error::MalformedClaim { claim, .. }) if claim == "moqt-reval"
    ));
    // Without a moqt claim the token isn't for MoQ, and the label isn't read.
    builder()
        .custom_cbor(moqt_keys::MOQT_REVAL, text("soon"))
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();

    // Under a label named with moqt_reval_label, it's read there instead.
    let custom = || {
        builder()
            .custom_cbor(moqt_keys::MOQT, moqt.clone())
            .moqt_reval_label(-70001)
            .validate_claims()
    };
    assert!(matches!(
        custom().custom_cbor(-70001, text("soon")).sign(SIGNING_KEY),
        Err(Error::MalformedClaim { claim, .. }) if claim == "moqt-reval"
    ));
    custom()
        .custom_cbor(-70001, CborValue::Integer(60))
        .custom_cbor(moqt_keys::MOQT_REVAL, text("not read"))
        .sign(SIGNING_KEY)
        .unwrap();

    // A moqt claim under the default moqt-reval label, with moqt-reval moved
    // elsewhere, is read as moqt, not as an interval.
    builder()
        .moqt_at(
            moqt_keys::MOQT_REVAL,
            crate::moqt::MoqtClaim::from_cbor(&moqt).unwrap(),
        )
        .moqt_reval_label(-70001)
        .custom_cbor(-70001, CborValue::Integer(60))
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();
}

#[test]
fn validate_claims_refuses_what_verifiers_reject() {
    for (what, label, value, expected) in invalid_claims() {
        // Without validate_claims, custom_cbor stays an escape hatch.
        builder()
            .custom_cbor(label, value.clone())
            .sign(SIGNING_KEY)
            .unwrap_or_else(|e| panic!("{what}: signed without validation, got {e}"));
        match builder()
            .custom_cbor(label, value)
            .validate_claims()
            .sign(SIGNING_KEY)
        {
            Err(e) => assert!(expected(&e), "{what}: unexpected error {e:?}"),
            Ok(_) => panic!("{what}: signed despite validate_claims"),
        }
    }
}

#[test]
fn validate_claims_accepts_valid_claims() {
    use crate::constants::cat_keys;
    let token = builder()
        .custom_cbor(cat_keys::CATREPLAY, catreplay::prohibited())
        .custom_array(cat_keys::CATM, catm::create(vec!["GET", "HEAD"]).unwrap())
        .custom_cbor(
            cat_keys::CATR,
            catr::create(catr::automatic_renewal(300, None)).unwrap(),
        )
        .custom_cbor(
            cat_keys::CATDPOP,
            catdpop::create(BTreeMap::from([(catdpop::WINDOW, CborValue::Integer(30))])).unwrap(),
        )
        .custom_array(
            cat_keys::CATNIP,
            catnip::create(vec!["192.0.2.0/24", "64512"]).unwrap(),
        )
        .custom_cbor(cat_keys::CATV, CborValue::Integer(1))
        .custom_cbor(
            cat_keys::CATU,
            crate::cat_claims::catu::create(BTreeMap::from([(
                crate::constants::uri_components::PATH,
                crate::cat_claims::catu::prefix_match("/a/"),
            )])),
        )
        .custom_cbor(
            cat_keys::CATNETPRINT,
            crate::cat_claims::catnetprint::create(crate::FingerprintType::JA3, "abc"),
        )
        // Claims validate_claims doesn't cover are signed as given.
        .custom_cbor(-70000, CborValue::Text("private".into()))
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();
    assert_eq!(
        token.claims.custom.get(&cat_keys::CATREPLAY.into()),
        Some(&CborValue::Integer(1))
    );
    for v in [0, 1, 2] {
        builder()
            .custom_int(cat_keys::CATREPLAY, v)
            .validate_claims()
            .sign(SIGNING_KEY)
            .unwrap();
    }
}

#[test]
fn validate_claims_applies_the_moqt_single_connection_rule() {
    use crate::constants::{cat_keys, moqt_keys};
    use crate::{MoqtAction, MoqtClaim, MoqtScope};
    let claim = || MoqtClaim::new(vec![MoqtScope::new([MoqtAction::Setup])]);
    let rejected = |result: Result<crate::Token, Error>, what: &str| match result {
        Err(Error::MalformedClaim { claim, reason: m }) if claim == "catreplay" => assert_eq!(
            m, "catreplay 1 (single connection) requires both cti and exp claims",
            "{what}"
        ),
        other => panic!("{what}: expected a malformed catreplay, got {other:?}"),
    };
    let single = || builder().custom_cbor(cat_keys::CATREPLAY, catreplay::prohibited());

    // Under the default label, written with moqt() or custom_cbor
    rejected(
        single().moqt(claim()).validate_claims().sign(SIGNING_KEY),
        "moqt()",
    );
    rejected(
        single()
            .custom_cbor(moqt_keys::MOQT, claim().to_cbor())
            .validate_claims()
            .sign(SIGNING_KEY),
        "custom_cbor at the default label",
    );
    // Under another label given to moqt_at
    rejected(
        single()
            .moqt_at(-70000, claim())
            .validate_claims()
            .sign(SIGNING_KEY),
        "moqt_at",
    );
    // With only one of cti and exp
    rejected(
        single()
            .moqt(claim())
            .expires_in_secs(60)
            .validate_claims()
            .sign(SIGNING_KEY),
        "exp only",
    );
    // Without validate_claims it's signed, for negative tests.
    single().moqt(claim()).sign(SIGNING_KEY).unwrap();

    // With both cti and exp, or outside MoQ, catreplay 1 is fine.
    single()
        .moqt_at(-70000, claim())
        .registered_claims(
            crate::RegisteredClaims::new()
                .with_cti(vec![1])
                .with_lifetime_secs(60),
        )
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();
    single().validate_claims().sign(SIGNING_KEY).unwrap();
    // catreplay 0 and 2 don't need cti or exp under MoQ.
    for v in [0, 2] {
        builder()
            .custom_int(cat_keys::CATREPLAY, v)
            .moqt(claim())
            .validate_claims()
            .sign(SIGNING_KEY)
            .unwrap();
    }
}

#[test]
fn validate_claims_applies_moqt_rules_under_a_label_given_to_moqt_label() {
    use crate::constants::cat_keys;
    use crate::{MoqtAction, MoqtClaim, MoqtScope};
    let claim = MoqtClaim::new(vec![MoqtScope::new([MoqtAction::Setup])]).to_cbor();
    let single = || {
        builder()
            .custom_cbor(cat_keys::CATREPLAY, catreplay::prohibited())
            .custom_cbor(-70000, claim.clone())
    };
    // Written with custom_cbor under another label, it's unknown to
    // validate_claims until the label is named.
    single().validate_claims().sign(SIGNING_KEY).unwrap();
    assert!(matches!(
        single().moqt_label(-70000).validate_claims().sign(SIGNING_KEY),
        Err(Error::MalformedClaim { claim, reason: m }) if claim == "catreplay" && m.contains("requires both cti and exp")
    ));
    single()
        .moqt_label(-70000)
        .registered_claims(
            crate::RegisteredClaims::new()
                .with_cti(vec![1])
                .with_lifetime_secs(60),
        )
        .validate_claims()
        .sign(SIGNING_KEY)
        .unwrap();
}

#[test]
fn precise_catnip_signs_only_when_allowed() {
    use crate::cat_claims::catnip::NetworkIdentifier;
    use crate::constants::cat_keys;
    use crate::VerificationOptions;
    let precise =
        |entry: &str| CborValue::Array(catnip::create_allowing_precise(vec![entry]).unwrap());
    let sign = |claim: CborValue, allow: Option<bool>| {
        let mut b = builder()
            .custom_cbor(cat_keys::CATNIP, claim)
            .validate_claims();
        if let Some(allow) = allow {
            b = b.allow_unencrypted_precise_catnip(allow);
        }
        b.sign(SIGNING_KEY)
    };
    for entry in ["192.0.2.1", "192.0.2.0/25", "2001:db8::1", "2001:db8::/57"] {
        for allow in [None, Some(false)] {
            assert!(
                matches!(
                    sign(precise(entry), allow),
                    Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
                ),
                "{entry} {allow:?}"
            );
        }
        let token = sign(precise(entry), Some(true)).unwrap_or_else(|e| panic!("{entry}: {e}"));
        // Verifiers accept it only with the matching option.
        let options = VerificationOptions::new()
            .verify_exp(false)
            .client_ip("192.0.2.1".parse().unwrap());
        let ip_matches = entry.starts_with("192");
        assert!(matches!(
            token.verify_claims(&options),
            Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
        ));
        assert_eq!(
            token
                .verify_claims(&options.allow_unencrypted_precise_catnip(true))
                .is_ok(),
            ip_matches,
            "{entry}"
        );
    }
    // ASN ranges and ASN 0 are refused either way.
    for id in [
        NetworkIdentifier::AsnRange(64512, 64768),
        NetworkIdentifier::Asn(0),
    ] {
        for allow in [None, Some(true)] {
            assert!(
                matches!(
                    sign(CborValue::Array(vec![id.to_cbor().unwrap()]), allow),
                    Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
                ),
                "{id:?} {allow:?}"
            );
        }
    }
}
