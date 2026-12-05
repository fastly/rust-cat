//! The typed CATU claim: `CatuClaim` encodes as the raw `catu` builders do,
//! parses with the verifier's shape rules and messages, and drives
//! verification. The Annex A claims are in `tests_cta_vectors`.

use crate::{
    cat_keys, catu, header::Algorithm, match_types, token::TokenBuilder, uri_components, CatuClaim,
    CborValue, Error, Token, UriComponent, UriMatch, VerificationOptions,
};
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

fn map(entries: Vec<(i32, CborValue)>) -> CborValue {
    CborValue::map(entries)
}

/// A token whose CATU claim is the raw `claim`
fn raw_token(claim: CborValue) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATU, claim)
        .sign(KEY)
        .expect("sign")
}

fn verify(token: &Token, uri: &str) -> Result<(), Error> {
    token.verify_claims(&VerificationOptions::new().uri(uri))
}

#[track_caller]
fn uri_claim_message(result: Result<impl std::fmt::Debug, Error>) -> String {
    match result {
        Err(Error::InvalidUriClaim(msg)) => msg,
        other => panic!("expected InvalidUriClaim, got {other:?}"),
    }
}

/// The reason of the `Error::MalformedClaim` for catu that `result` fails
/// with
#[track_caller]
fn malformed_message(result: Result<impl std::fmt::Debug, Error>) -> String {
    Error::malformed_reason(result, "catu")
}

/// One of each match type, and the raw builder that encodes the same match
fn every_match() -> Vec<(UriMatch, BTreeMap<i32, CborValue>)> {
    vec![
        (UriMatch::Exact("a".into()), catu::exact_match("a")),
        (UriMatch::Prefix("b".into()), catu::prefix_match("b")),
        (UriMatch::Suffix("c".into()), catu::suffix_match("c")),
        (UriMatch::Contains("d".into()), catu::contains_match("d")),
        (
            UriMatch::Regex {
                pattern: "^(e)(f)?".into(),
                groups: vec![None, Some("f".into())],
            },
            catu::regex_match("^(e)(f)?", vec![None, Some("f".into())]),
        ),
        (
            UriMatch::Sha256(vec![1; 32]),
            catu::sha256_match(vec![1; 32]),
        ),
        (
            UriMatch::Sha512_256(vec![2; 32]),
            catu::sha512_256_match(vec![2; 32]),
        ),
    ]
}

#[test]
fn components_have_codes_names_and_an_order() {
    let names = [
        "scheme",
        "host",
        "port",
        "path",
        "query",
        "parent_path",
        "filename",
        "stem",
        "extension",
    ];
    let codes = [
        uri_components::SCHEME,
        uri_components::HOST,
        uri_components::PORT,
        uri_components::PATH,
        uri_components::QUERY,
        uri_components::PARENT_PATH,
        uri_components::FILENAME,
        uri_components::STEM,
        uri_components::EXTENSION,
    ];
    assert_eq!(UriComponent::ALL.len(), names.len());
    for (i, &component) in UriComponent::ALL.iter().enumerate() {
        assert_eq!(component.code(), codes[i]);
        assert_eq!(component.as_str(), names[i]);
        assert_eq!(component.to_string(), names[i]);
        assert_eq!(UriComponent::from_code(codes[i]), Some(component));
        assert_eq!(names[i].parse::<UriComponent>().unwrap(), component);
    }
    let mut sorted = UriComponent::ALL.to_vec();
    sorted.sort_by_key(|c| std::cmp::Reverse(c.code()));
    sorted.sort();
    assert_eq!(sorted, UriComponent::ALL);
    assert!(UriComponent::Extension > UriComponent::Scheme);

    for code in [-1, 9, 100] {
        assert_eq!(UriComponent::from_code(code), None);
    }
    for name in ["Host", "parentPath", "parent-path", "", " host"] {
        assert!(matches!(
            name.parse::<UriComponent>(),
            Err(Error::MalformedClaim { claim, .. }) if claim == "catu"
        ));
    }
}

#[test]
fn match_types_have_codes_and_names() {
    let expected = [
        (match_types::EXACT, "exact"),
        (match_types::PREFIX, "prefix"),
        (match_types::SUFFIX, "suffix"),
        (match_types::CONTAINS, "contains"),
        (match_types::REGEX, "regex"),
        (match_types::SHA256, "sha256"),
        (match_types::SHA512_256, "sha512_256"),
    ];
    for ((m, raw), (code, name)) in every_match().into_iter().zip(expected) {
        assert_eq!(m.match_type(), code);
        assert_eq!(m.type_name(), name);
        assert_eq!(raw.keys().copied().collect::<Vec<_>>(), vec![code]);
    }
}

#[test]
fn every_match_on_every_component_encodes_as_the_raw_builders_do() {
    for &component in UriComponent::ALL {
        for (m, raw) in every_match() {
            let claim = CatuClaim::new().with(component, m.clone()).unwrap();
            let expected = catu::create(BTreeMap::from([(component.code(), raw)]));
            assert_eq!(claim.to_cbor(), expected, "{component} {}", m.type_name());
            assert_eq!(CatuClaim::from_cbor(&expected).unwrap(), claim);
            assert_eq!(claim.matches(component), [m]);
            assert_eq!(
                claim.components().collect::<Vec<_>>(),
                vec![(component, claim.matches(component))]
            );
        }
    }
}

#[test]
fn a_claim_with_every_match_round_trips_through_a_token() {
    let mut claim = CatuClaim::new();
    for &component in UriComponent::ALL {
        for (m, _) in every_match() {
            claim = claim.with(component, m).unwrap();
        }
    }
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .catu(claim.clone())
        .sign(KEY)
        .unwrap();
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded.catu_claim().unwrap(), Some(claim.clone()));
    assert_eq!(
        decoded.get_custom_claim(cat_keys::CATU),
        Some(&claim.to_cbor())
    );
    for &component in UriComponent::ALL {
        let codes: Vec<i32> = claim
            .matches(component)
            .iter()
            .map(UriMatch::match_type)
            .collect();
        // In code order, as encoded: the hash matches' negative codes first.
        assert_eq!(codes, [-2, -1, 0, 1, 2, 3, 4]);
    }
}

#[test]
fn a_second_match_of_the_same_type_is_refused() {
    let claim = CatuClaim::new()
        .with(UriComponent::Path, UriMatch::Prefix("/tenant-a/".into()))
        .unwrap()
        .with(UriComponent::Path, UriMatch::Suffix(".ts".into()))
        .unwrap();
    // Replacing the first prefix would widen the claim to every path.
    assert!(matches!(
        claim.clone().with(UriComponent::Path, UriMatch::Prefix("/".into())),
        Err(Error::MalformedClaim { claim, reason: m })
            if claim == "catu" && m == "CATU component path already has a prefix match; it can hold one of each type"
    ));
    assert_eq!(
        claim.matches(UriComponent::Path),
        [
            UriMatch::Prefix("/tenant-a/".into()),
            UriMatch::Suffix(".ts".into())
        ]
    );
    // The same type on another component is fine.
    claim
        .with(UriComponent::Host, UriMatch::Prefix("cdn.".into()))
        .unwrap();
}

#[test]
fn every_match_on_every_component_must_hold() {
    let claim = CatuClaim::new()
        .with(UriComponent::Scheme, UriMatch::Exact("https".into()))
        .and_then(|c| c.with(UriComponent::Host, UriMatch::Suffix(".example.com".into())))
        .and_then(|c| c.with(UriComponent::Path, UriMatch::Prefix("/videos/".into())))
        .and_then(|c| c.with(UriComponent::Path, UriMatch::Contains("/hd/".into())))
        .and_then(|c| {
            c.with(
                UriComponent::Filename,
                UriMatch::Regex {
                    pattern: "^seg-[0-9]+\\.ts$".into(),
                    groups: vec![],
                },
            )
        })
        .unwrap();
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .catu(claim)
        .sign(KEY)
        .unwrap();
    assert!(verify(&token, "https://cdn.example.com/videos/hd/seg-1.ts").is_ok());
    for (uri, needle) in [
        ("http://cdn.example.com/videos/hd/seg-1.ts", "scheme"),
        ("https://cdn.example.org/videos/hd/seg-1.ts", "host"),
        ("https://cdn.example.com/audio/hd/seg-1.ts", "path"),
        ("https://cdn.example.com/videos/sd/seg-1.ts", "path"),
        ("https://cdn.example.com/videos/hd/seg-x.ts", "filename"),
    ] {
        let msg = uri_claim_message(verify(&token, uri));
        assert!(
            msg.starts_with(&format!("URI component {needle} ")),
            "{msg}"
        );
    }
}

#[test]
fn empty_claims_and_components_round_trip() {
    let empty = map(vec![]);
    let claim = CatuClaim::from_cbor(&empty).unwrap();
    assert_eq!(claim, CatuClaim::new());
    assert_eq!(claim.to_cbor(), empty);
    assert_eq!(claim.components().count(), 0);

    // A component with no matches restricts nothing, but is kept so the
    // claim re-encodes as it was.
    let bare = map(vec![(uri_components::PATH, map(vec![]))]);
    let claim = CatuClaim::from_cbor(&bare).unwrap();
    assert_eq!(claim.to_cbor(), bare);
    assert_eq!(
        claim.components().collect::<Vec<_>>(),
        vec![(UriComponent::Path, &[][..])]
    );
    assert!(verify(&raw_token(bare), "https://a.example/x").is_ok());
}

/// Claims whose shape the verifier rejects, and part of its message
fn malformed_claims() -> Vec<(CborValue, String)> {
    let path =
        |match_type, value| map(vec![(uri_components::PATH, map(vec![(match_type, value)]))]);
    let mut cases = vec![
        (text("https"), "CATU claim is not a map".to_string()),
        (
            CborValue::Array(vec![]),
            "CATU claim is not a map".to_string(),
        ),
        (
            map(vec![(uri_components::HOST, CborValue::Array(vec![]))]),
            "Match conditions for host is not a map".to_string(),
        ),
        (
            map(vec![(
                uri_components::PARENT_PATH,
                CborValue::Array(vec![CborValue::Integer(0), text("/")]),
            )]),
            "Match conditions for parent_path is not a map".to_string(),
        ),
        (
            path(match_types::REGEX, CborValue::Array(vec![])),
            "Malformed CATU match type 4 for path".to_string(),
        ),
        (
            path(
                match_types::REGEX,
                CborValue::Array(vec![CborValue::Integer(1)]),
            ),
            "Malformed CATU match type 4 for path".to_string(),
        ),
        (
            path(match_types::REGEX, text("^/")),
            "Malformed CATU match type 4 for path".to_string(),
        ),
        (
            path(
                match_types::REGEX,
                CborValue::Array(vec![text("^/(a)"), CborValue::Integer(1)]),
            ),
            "Malformed CATU regex group value for path".to_string(),
        ),
    ];
    for component in [9, 100, -1] {
        cases.push((
            map(vec![(
                component,
                map(vec![(match_types::EXACT, text("x"))]),
            )]),
            format!("Unsupported CATU URI component {component}"),
        ));
    }
    for match_type in [5, 9, -3, -25, -30] {
        cases.push((
            path(match_type, text("/")),
            format!("Unsupported CATU match type {match_type} for path"),
        ));
    }
    for match_type in [
        match_types::EXACT,
        match_types::PREFIX,
        match_types::SUFFIX,
        match_types::CONTAINS,
    ] {
        for value in [CborValue::Bytes(b"/".to_vec()), CborValue::Integer(0)] {
            cases.push((
                path(match_type, value),
                format!("Malformed CATU match type {match_type} for path"),
            ));
        }
    }
    for match_type in [match_types::SHA256, match_types::SHA512_256] {
        cases.push((
            path(match_type, text("00")),
            format!("Malformed CATU match type {match_type} for path"),
        ));
    }
    cases
}

#[test]
fn from_cbor_rejects_what_the_verifier_rejects_with_the_same_message() {
    for (claim, needle) in malformed_claims() {
        let parsed = malformed_message(CatuClaim::from_cbor(&claim));
        assert!(parsed.contains(&needle), "{needle:?} in {parsed:?}");
        let token = raw_token(claim);
        assert_eq!(malformed_message(token.catu_claim()), parsed);
        assert_eq!(
            malformed_message(verify(&token, "https://a.example/x")),
            parsed
        );
    }
}

#[test]
fn a_malformed_component_is_reported_even_after_one_that_fails_to_match() {
    // The claim is parsed before any match is evaluated, so its shape is
    // reported whatever the URI. (Before CatuClaim, verification stopped at
    // the first failing component, so this reported the scheme mismatch.)
    let token = raw_token(map(vec![
        (
            uri_components::SCHEME,
            map(vec![(match_types::EXACT, text("https"))]),
        ),
        (9, map(vec![(match_types::EXACT, text("x"))])),
    ]));
    assert_eq!(
        malformed_message(verify(&token, "http://a.example/")),
        "Unsupported CATU URI component 9"
    );
}

#[test]
fn regular_expressions_are_checked_when_verifying() {
    // Each parses, so it can be inspected, but verification rejects it.
    let uri = "https://a.example/users/alice";
    for (pattern, groups, needle) in [
        (
            "^/users/([a-z]+)$",
            vec![Some("alice".to_string())],
            "Unsupported CATU regex group constraint on group 1 for path",
        ),
        (
            r"^/users/\w+$",
            vec![],
            "Unsupported CATU regex syntax in '^/users/\\w+$'",
        ),
        (
            "^/users/([a-z]+)$",
            vec![None, None],
            "has 1 groups but the CATU claim lists 2 group values",
        ),
        (
            "^/users/(",
            vec![],
            "Invalid regex pattern, or over this crate's resource limits: ^/users/(",
        ),
    ] {
        let m = UriMatch::Regex {
            pattern: pattern.into(),
            groups: groups.clone(),
        };
        let claim = CatuClaim::new()
            .with(UriComponent::Path, m.clone())
            .unwrap();
        let parsed = CatuClaim::from_cbor(&claim.to_cbor()).unwrap();
        assert_eq!(parsed.matches(UriComponent::Path), [m]);
        let token = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .catu(parsed)
            .sign(KEY)
            .unwrap();
        let msg = malformed_message(verify(&token, uri));
        assert!(msg.contains(needle), "{pattern}: {msg}");
    }
}

#[test]
fn catu_claim_is_none_without_the_claim() {
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_string(100, "x")
        .sign(KEY)
        .unwrap();
    assert_eq!(token.catu_claim().unwrap(), None);
}

#[test]
fn the_typed_builder_matches_the_raw_one() {
    let typed = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .catu(
            CatuClaim::new()
                .with(UriComponent::Scheme, UriMatch::Exact("https".into()))
                .and_then(|c| c.with(UriComponent::Host, UriMatch::Suffix(".example.com".into())))
                .and_then(|c| c.with(UriComponent::Path, UriMatch::Prefix("/api".into())))
                .unwrap(),
        )
        .sign(KEY)
        .unwrap();
    let raw = raw_token(catu::create(BTreeMap::from([
        (uri_components::SCHEME, catu::exact_match("https")),
        (uri_components::HOST, catu::suffix_match(".example.com")),
        (uri_components::PATH, catu::prefix_match("/api")),
    ])));
    assert_eq!(typed.to_bytes().unwrap(), raw.to_bytes().unwrap());

    assert!(verify(&typed, "https://api.example.com/api/users").is_ok());
    for uri in [
        "http://api.example.com/api/users",
        "https://api.other.com/api/users",
        "https://api.example.com/users",
    ] {
        assert!(
            matches!(verify(&typed, uri), Err(Error::InvalidUriClaim(_))),
            "{uri}"
        );
    }
    // Without a URI the claim can't be judged.
    assert!(matches!(
        typed.verify_claims(&VerificationOptions::new()),
        Err(Error::UnverifiedClaim(_))
    ));
}

#[test]
fn an_unrestricted_component_re_encodes_as_an_empty_map() {
    // {3: {}, 1: {0: "a"}}
    let claim = CatuClaim::new()
        .with_unrestricted(UriComponent::Path)
        .with(UriComponent::Host, UriMatch::Exact("a".into()))
        .unwrap();
    let cbor = claim.to_cbor();
    assert_eq!(
        cbor,
        map(vec![(1, map(vec![(0, text("a"))])), (3, map(vec![]))])
    );
    assert_eq!(CatuClaim::from_cbor(&cbor).unwrap(), claim);
    assert!(claim.matches(UriComponent::Path).is_empty());
    // Matches added to it still apply.
    let both = claim
        .with(UriComponent::Path, UriMatch::Prefix("/a".into()))
        .unwrap();
    assert_eq!(both.matches(UriComponent::Path).len(), 1);
}
