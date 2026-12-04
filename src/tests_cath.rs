//! The `cath` (request header) claim, CTA-5007-B 4.6.13: every member must be
//! satisfied by a header of that name, compared case-insensitively, whose
//! combined field value matches as `catu` values do.

use crate::catu_claim::UriComponent;
use crate::constants::{cat_keys, match_types};
use crate::{
    header::Algorithm, token::TokenBuilder, CborValue, Error, MapKey, Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

/// Match conditions: `{match type: value}`
fn matches(entries: Vec<(i32, CborValue)>) -> CborValue {
    CborValue::map(entries)
}

/// A token whose cath claim is the raw `claim`
fn token(claim: CborValue) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATH, claim)
        .sign(KEY)
        .expect("sign")
}

/// A token whose cath claim has the given members
fn cath(members: Vec<(&str, CborValue)>) -> Token {
    token(CborValue::map(members))
}

fn verify(token: &Token, headers: &[(&str, &str)]) -> Result<(), Error> {
    token.verify_claims(&VerificationOptions::new().request_headers(headers.iter().copied()))
}

fn header_claim_message(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidHeaderClaim(msg)) => msg,
        other => panic!("expected InvalidHeaderClaim, got {other:?}"),
    }
}

/// CTA-5007-B 4.6.13.1's example claim
fn spec_example() -> Token {
    cath(vec![
        (
            "User-Agent",
            matches(vec![(match_types::CONTAINS, text("Mozilla"))]),
        ),
        (
            "My-Example-Header",
            matches(vec![(match_types::EXACT, text("CustomValue"))]),
        ),
    ])
}

#[test]
fn the_spec_example_needs_both_headers_to_match() {
    let token = spec_example();
    let ok = [
        ("user-agent", "Mozilla/5.0 (X11)"),
        ("MY-EXAMPLE-HEADER", "CustomValue"),
        ("Accept", "*/*"),
    ];
    verify(&token, &ok).unwrap();

    let msg = header_claim_message(verify(&token, &ok[..1]));
    assert_eq!(
        msg,
        "header My-Example-Header is missing, so the CATH claim isn't satisfied"
    );
    let msg = header_claim_message(verify(
        &token,
        &[
            ("User-Agent", "curl/8"),
            ("My-Example-Header", "CustomValue"),
        ],
    ));
    assert_eq!(
        msg,
        "header User-Agent does not contain required text 'Mozilla'"
    );
    // Exact matching is case-sensitive, as for catu
    header_claim_message(verify(
        &token,
        &[
            ("User-Agent", "Mozilla"),
            ("My-Example-Header", "customvalue"),
        ],
    ));
}

#[test]
fn a_missing_or_empty_header_never_matches() {
    // 4.6.13: "never matches if that header is missing, even if the header
    // is present but empty", so not even an exact match on "".
    let token = cath(vec![(
        "X-Empty",
        matches(vec![(match_types::EXACT, text(""))]),
    )]);
    for headers in [
        &[][..],
        &[("X-Other", "")],
        &[("X-Empty", "")],
        &[("X-Empty", "  \t ")],
        &[("x-empty", ""), ("X-EMPTY", "")],
    ] {
        header_claim_message(verify(&token, headers));
    }
    assert!(header_claim_message(verify(&token, &[("X-Empty", "")])).contains("is empty"));
    // A contains-"" or prefix-"" member still needs a non-empty value.
    let token = cath(vec![(
        "X-A",
        matches(vec![(match_types::PREFIX, text(""))]),
    )]);
    header_claim_message(verify(&token, &[("X-A", "")]));
    verify(&token, &[("X-A", "v")]).unwrap();
}

#[test]
fn field_lines_are_combined_before_matching() {
    // RFC 9110 5.3: in order, joined with ", ", each value trimmed
    let token = cath(vec![(
        "Accept",
        matches(vec![(match_types::EXACT, text("a, b"))]),
    )]);
    verify(&token, &[("Accept", "a"), ("accept", " b\t")]).unwrap();
    header_claim_message(verify(&token, &[("Accept", "b"), ("Accept", "a")]));
    header_claim_message(verify(&token, &[("Accept", "a")]));
    // Matched all at once: a regex sees the combined value
    let token = cath(vec![(
        "Accept",
        matches(vec![(
            match_types::REGEX,
            CborValue::Array(vec![text("^a, b$")]),
        )]),
    )]);
    verify(&token, &[("Accept", "a"), ("Accept", "b")]).unwrap();
    // An empty line among others still counts toward the combined value
    let token = cath(vec![(
        "X",
        matches(vec![(match_types::EXACT, text(", b"))]),
    )]);
    verify(&token, &[("X", ""), ("X", "b")]).unwrap();
}

#[test]
fn cookie_lines_are_joined_with_a_semicolon() {
    // RFC 9113 8.2.3 / RFC 9114 4.2.1: split cookie crumbs rejoin with "; "
    let token = cath(vec![(
        "Cookie",
        matches(vec![(match_types::EXACT, text("a=1; b=2"))]),
    )]);
    verify(&token, &[("cookie", "a=1"), ("Cookie", "b=2")]).unwrap();
    verify(&token, &[("Cookie", "a=1; b=2")]).unwrap();
    header_claim_message(verify(
        &token,
        &[("Cookie", "a=1"), ("X", "y"), ("Cookie", "c=3")],
    ));
}

#[test]
fn messages_name_the_header_but_not_its_value() {
    // Header values can be credentials, so mismatch messages leave them out.
    let secret = "Bearer s3cr3t-value";
    for conditions in [
        matches(vec![(match_types::EXACT, text("Bearer other"))]),
        matches(vec![(match_types::SUFFIX, text("x"))]),
        matches(vec![(
            match_types::REGEX,
            CborValue::Array(vec![text("^Basic ")]),
        )]),
        matches(vec![(match_types::SHA256, CborValue::Bytes(vec![0; 32]))]),
        matches(vec![(
            match_types::SHA512_256,
            CborValue::Bytes(vec![0; 32]),
        )]),
    ] {
        let token = cath(vec![("Authorization", conditions)]);
        let msg = header_claim_message(verify(&token, &[("Authorization", secret)]));
        assert!(msg.starts_with("header Authorization "), "{msg}");
        assert!(!msg.contains("s3cr3t"), "{msg}");
    }
}

#[test]
fn hash_and_regex_matches_apply_to_header_values() {
    use hmac_sha256::Hash;
    let value = "tenant-42";
    let token = cath(vec![(
        "X-Tenant",
        matches(vec![
            (
                match_types::SHA256,
                CborValue::Bytes(Hash::hash(value.as_bytes()).to_vec()),
            ),
            (
                match_types::REGEX,
                CborValue::Array(vec![text("^tenant-[0-9]+$"), CborValue::Null]),
            ),
        ]),
    )]);
    header_claim_message(verify(&token, &[("X-Tenant", "tenant-43")]));
    // The regex has no group, so the null group value is one too many.
    let msg = header_claim_message(verify(&token, &[("X-Tenant", value)]));
    assert_eq!(
        msg,
        "Regex pattern '^tenant-[0-9]+$' has 0 groups but the CATH claim lists 1 group values"
    );
    let token = cath(vec![(
        "X-Tenant",
        matches(vec![(
            match_types::REGEX,
            CborValue::Array(vec![text(r"^tenant-\d+$")]),
        )]),
    )]);
    let msg = header_claim_message(verify(&token, &[("X-Tenant", value)]));
    assert!(msg.starts_with("Unsupported CATH regex syntax"), "{msg}");
}

#[test]
fn malformed_claims_are_rejected_before_any_match() {
    let ok = matches(vec![(match_types::EXACT, text("v"))]);
    let headers = [("A", "v"), ("B", "v")];
    for (claim, expected) in [
        (text("A"), "CATH claim is not a map"),
        (
            CborValue::map([(1, ok.clone())]),
            "CATH claim keys are header names (text), got 1",
        ),
        (
            CborValue::map([(MapKey::Array(vec!["A".into()]), ok.clone())]),
            "CATH claim keys are header names (text), got [\"A\"]",
        ),
        (
            CborValue::map([("A", ok.clone()), ("a", ok.clone())]),
            "CATH claim lists header a more than once (names are case-insensitive)",
        ),
        (
            CborValue::map([("A", text("v"))]),
            "Match conditions for header A is not a map",
        ),
        (
            CborValue::map([("A", matches(vec![(9, text("v"))]))]),
            "Unsupported CATH match type 9 for header A",
        ),
        (
            CborValue::map([(
                "A",
                matches(vec![(match_types::EXACT, CborValue::Integer(1))]),
            )]),
            "Malformed CATH match type 0 for header A",
        ),
        (
            CborValue::map([(
                "A",
                matches(vec![(
                    match_types::REGEX,
                    CborValue::Array(vec![text("^v"), CborValue::Integer(1)]),
                )]),
            )]),
            "Malformed CATH regex group value for header A: expected text or null, got Integer(1)",
        ),
        // A mismatch on an earlier member doesn't hide a malformed later one.
        (
            CborValue::map([
                ("A", matches(vec![(match_types::EXACT, text("other"))])),
                ("B", text("v")),
            ]),
            "Match conditions for header B is not a map",
        ),
    ] {
        assert_eq!(
            header_claim_message(verify(&token(claim.clone()), &headers)),
            expected,
            "{claim:?}"
        );
    }
}

#[test]
fn an_empty_claim_restricts_nothing_but_still_needs_the_headers() {
    let token = token(CborValue::map(Vec::<(i32, CborValue)>::new()));
    verify(&token, &[]).unwrap();
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new()),
        Err(Error::UnverifiedClaim(_))
    ));
}

#[test]
fn cath_fails_closed_without_the_request_headers() {
    let token = spec_example();
    match token.verify_claims(&VerificationOptions::new()) {
        Err(Error::UnverifiedClaim(msg)) => assert_eq!(
            msg,
            "cath: the token restricts the request headers, but no request_headers was given; \
             pass it, or list the claim in not_relevant if it can't apply to this recipient"
        ),
        other => panic!("expected UnverifiedClaim, got {other:?}"),
    }
    // Declared not relevant, it's accepted unchecked.
    token
        .verify_claims(&VerificationOptions::new().not_relevant([cat_keys::CATH]))
        .unwrap();
    // But not with the headers it would be checked against.
    assert!(matches!(
        token.verify_claims(
            &VerificationOptions::new()
                .not_relevant([cat_keys::CATH])
                .request_header("User-Agent", "Mozilla")
        ),
        Err(Error::InvalidOptions(_))
    ));
    // request_headers with nothing in it still says the request has none.
    let msg = header_claim_message(token.verify_claims(
        &VerificationOptions::new().request_headers(Vec::<(String, String)>::new()),
    ));
    assert!(msg.ends_with("is missing, so the CATH claim isn't satisfied"));
    // A token without cath is unaffected by the option either way.
    let plain = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    plain.verify_claims(&VerificationOptions::new()).unwrap();
    verify(&plain, &[]).unwrap();
}

#[test]
fn cath_applies_under_moqt() {
    use crate::{MoqtAction, MoqtClaim, MoqtRequest, MoqtScope};
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .moqt(MoqtClaim::new(vec![MoqtScope::new([MoqtAction::Setup])]))
        .custom_cbor(
            cat_keys::CATH,
            CborValue::map([(
                "Origin",
                matches(vec![(match_types::EXACT, text("https://app.example"))]),
            )]),
        )
        .sign(KEY)
        .unwrap();
    let moqt = || {
        VerificationOptions::new()
            .verify_moqt(true)
            .moqt_request(MoqtRequest::session(MoqtAction::Setup))
    };
    // Unlike catm, cath isn't exempt: a WebTransport session starts with an
    // HTTP request that has headers.
    assert!(matches!(
        token.verify_claims(&moqt()),
        Err(Error::UnverifiedClaim(m)) if m.starts_with("cath:")
    ));
    token
        .verify_claims(&moqt().request_header("Origin", "https://app.example"))
        .unwrap();
    header_claim_message(
        token.verify_claims(&moqt().request_header("Origin", "https://evil.example")),
    );
    // Over native QUIC there are no headers, so the relay declares it.
    token
        .verify_claims(&moqt().not_relevant([cat_keys::CATH]))
        .unwrap();
}

#[test]
fn catu_messages_are_unchanged_by_the_shared_engine() {
    // The match engine now serves cath too; catu keeps its wording, URI
    // value included.
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(
            cat_keys::CATU,
            CborValue::map([(
                UriComponent::Path.code(),
                matches(vec![(match_types::PREFIX, text("/a/"))]),
            )]),
        )
        .sign(KEY)
        .unwrap();
    match token.verify_claims(&VerificationOptions::new().uri("https://x.example/b")) {
        Err(Error::InvalidUriClaim(msg)) => assert_eq!(
            msg,
            "URI component path '/b' does not start with required prefix '/a/'"
        ),
        other => panic!("expected InvalidUriClaim, got {other:?}"),
    }
}
