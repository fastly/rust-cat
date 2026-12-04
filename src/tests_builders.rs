//! The claim builders refuse values that CTA-5007-B defines as invalid, or
//! that this crate's verifier rejects, so issuers find out when building.

use std::collections::BTreeMap;

use crate::constants::{renewal_params, renewal_types};
use crate::{catdpop, catm, catr, catreplay, CborValue, Error};

#[test]
fn catm_needs_at_least_one_method_and_no_more_than_the_limit() {
    assert!(matches!(
        catm::create(vec![]),
        Err(Error::InvalidMethodClaim(_))
    ));
    let many: Vec<String> = (0..=crate::token::MAX_CATM_METHODS)
        .map(|i| format!("M{i}"))
        .collect();
    assert!(matches!(
        catm::create(many.iter().map(String::as_str).collect()),
        Err(Error::InvalidMethodClaim(_))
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
            matches!(catreplay::create(v), Err(Error::InvalidClaimValue(_))),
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
                Err(Error::InvalidClaimValue(_))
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
    ] {
        catr::create(params.clone()).unwrap_or_else(|e| panic!("{params:?}: {e}"));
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
            Err(Error::InvalidRenewalClaim(m)) => assert!(m.contains(why), "{params:?}: {m}"),
            other => panic!("{params:?}: expected InvalidRenewalClaim ({why}), got {other:?}"),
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
