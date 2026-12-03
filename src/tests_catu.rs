//! CATU match semantics from CTA-5007-B 4.6.10: unsupported match types and
//! components, malformed match values, and regular-expression group matching
//! all reject the claim rather than being skipped.

use crate::{
    cat_keys, catu, header::Algorithm, match_types, token::TokenBuilder, uri_components, CborValue,
    Error, VerificationOptions,
};
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

/// Verifies `uri` against a token whose CATU claim is `claim`.
fn verify(claim: CborValue, uri: &str) -> Result<(), Error> {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATU, claim)
        .sign(KEY)
        .expect("sign")
        .verify_claims(&VerificationOptions::new().verify_catu(true).uri(uri))
}

/// A CATU claim with one match on one component.
fn one_match(component: i32, match_type: i32, value: CborValue) -> CborValue {
    let mut matches = BTreeMap::new();
    matches.insert(match_type, value);
    let mut components = BTreeMap::new();
    components.insert(component, CborValue::Map(matches));
    CborValue::Map(components)
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

/// A path regex match: the pattern, then one entry per group (None = null).
fn path_regex(pattern: &str, groups: &[Option<&str>]) -> CborValue {
    let mut components = BTreeMap::new();
    components.insert(
        uri_components::PATH,
        catu::regex_match(
            pattern,
            groups.iter().map(|g| g.map(str::to_string)).collect(),
        ),
    );
    catu::create(components)
}

fn assert_uri_claim_error(result: Result<(), Error>, needle: &str) {
    match result {
        Err(Error::InvalidUriClaim(msg)) => {
            assert!(msg.contains(needle), "expected {needle:?} in {msg:?}")
        }
        other => panic!("expected InvalidUriClaim containing {needle:?}, got {other:?}"),
    }
}

const URI: &str = "https://example.com/users/alice/42";

#[test]
fn regex_group_values_are_rejected_as_unsupported() {
    // Group values would have to be compared against POSIX (leftmost-longest)
    // captures, which aren't implemented, so any text value fails closed, even
    // one that would match under either semantics.
    let pattern = "^/users/([a-z]+)/([0-9]+)$";
    for groups in [
        &[Some("alice"), Some("42")][..],
        &[Some("alice")],
        &[None, Some("42")],
        &[Some("bob")],
    ] {
        assert_uri_claim_error(
            verify(path_regex(pattern, groups), URI),
            "Unsupported CATU regex group constraint",
        );
    }
    // Review example: leftmost-first captures "a" for /ab where POSIX
    // captures "ab"; neither value is accepted.
    for value in ["a", "ab"] {
        assert_uri_claim_error(
            verify(
                path_regex("^/(a|ab)", &[Some(value)]),
                "https://example.com/ab",
            ),
            "Unsupported CATU regex group constraint",
        );
    }
}

#[test]
fn regex_null_group_values_only_require_the_pattern() {
    let pattern = "^/users/([a-z]+)/([0-9]+)$";
    assert!(verify(path_regex(pattern, &[]), URI).is_ok());
    assert!(verify(path_regex(pattern, &[None]), URI).is_ok());
    assert!(verify(path_regex(pattern, &[None, None]), URI).is_ok());
    assert_uri_claim_error(
        verify(
            path_regex(pattern, &[None, None]),
            "https://example.com/users/alice/x",
        ),
        "does not match required regex pattern",
    );
    // A group that didn't participate is fine with a null value.
    assert!(verify(path_regex("^/users/(?:(admin)|[a-z]+)/", &[None]), URI).is_ok());
    // Unanchored.
    assert!(verify(path_regex("/([0-9]+)", &[None]), URI).is_ok());
}

#[test]
fn regex_with_more_values_than_groups_is_rejected() {
    // Even trailing nulls: null matches any value, not the absence of a group.
    assert_uri_claim_error(
        verify(path_regex("^/users/([a-z]+)/", &[None, None]), URI),
        "has 1 groups",
    );
    assert_uri_claim_error(verify(path_regex("^/users/", &[None]), URI), "has 0 groups");
}

#[test]
fn malformed_regex_values_are_rejected() {
    let regex = |value| {
        verify(
            one_match(uri_components::PATH, match_types::REGEX, value),
            URI,
        )
    };
    assert_uri_claim_error(regex(CborValue::Array(vec![])), "Malformed");
    assert_uri_claim_error(
        regex(CborValue::Array(vec![CborValue::Integer(1)])),
        "Malformed",
    );
    assert_uri_claim_error(regex(text("^/users/")), "Malformed");
    assert_uri_claim_error(
        regex(CborValue::Array(vec![
            text("^/users/([a-z]+)"),
            CborValue::Integer(1),
        ])),
        "Malformed CATU regex group value",
    );
}

#[test]
fn unsupported_match_types_are_rejected() {
    // 5 is unassigned; values at or below -25 are private use.
    for match_type in [5, 9, -3, -25, -30] {
        assert_uri_claim_error(
            verify(
                one_match(uri_components::PATH, match_type, text("/users")),
                URI,
            ),
            &format!("Unsupported CATU match type {match_type}"),
        );
    }
}

#[test]
fn match_values_of_the_wrong_type_are_rejected() {
    let path = |match_type, value| verify(one_match(uri_components::PATH, match_type, value), URI);
    for match_type in [
        match_types::EXACT,
        match_types::PREFIX,
        match_types::SUFFIX,
        match_types::CONTAINS,
    ] {
        assert_uri_claim_error(
            path(match_type, CborValue::Bytes(b"/users".to_vec())),
            "Malformed",
        );
        assert_uri_claim_error(path(match_type, CborValue::Integer(0)), "Malformed");
    }
    for match_type in [match_types::SHA256, match_types::SHA512_256] {
        assert_uri_claim_error(path(match_type, text("00")), "Malformed");
    }
}

#[test]
fn unsupported_uri_components_are_rejected() {
    for component in [9, 100, -1] {
        assert_uri_claim_error(
            verify(one_match(component, match_types::EXACT, text("x")), URI),
            &format!("Unsupported CATU URI component {component}"),
        );
    }
}

#[test]
fn supported_matches_still_work() {
    let mut components = BTreeMap::new();
    components.insert(uri_components::SCHEME, catu::exact_match("https"));
    components.insert(uri_components::HOST, catu::suffix_match(".com"));
    components.insert(uri_components::PATH, catu::prefix_match("/users/"));
    components.insert(uri_components::QUERY, catu::exact_match(""));
    let claim = catu::create(components);
    assert!(verify(claim.clone(), URI).is_ok());
    assert!(verify(claim, "https://example.org/users/alice/42").is_err());
}
