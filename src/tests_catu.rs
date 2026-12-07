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
    components.insert(component.into(), CborValue::map(matches));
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

/// `result` fails with an `Error::MalformedClaim` for catu whose reason
/// holds `needle`
#[track_caller]
fn assert_malformed(result: Result<(), Error>, needle: &str) {
    let reason = Error::malformed_reason(result, "catu");
    assert!(reason.contains(needle), "expected {needle:?} in {reason:?}");
}

#[track_caller]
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
        assert_malformed(
            verify(path_regex(pattern, groups), URI),
            "Unsupported CATU regex group constraint",
        );
    }
    // Review example: leftmost-first captures "a" for /ab where POSIX
    // captures "ab"; neither value is accepted.
    for value in ["a", "ab"] {
        assert_malformed(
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
    assert!(verify(path_regex("^/users/((admin)|[a-z]+)/", &[None, None]), URI).is_ok());
    // Unanchored.
    assert!(verify(path_regex("/([0-9]+)", &[None]), URI).is_ok());
}

#[test]
fn regex_with_more_values_than_groups_is_rejected() {
    // Even trailing nulls: null matches any value, not the absence of a group.
    assert_malformed(
        verify(path_regex("^/users/([a-z]+)/", &[None, None]), URI),
        "has 1 groups",
    );
    assert_malformed(verify(path_regex("^/users/", &[None]), URI), "has 0 groups");
}

#[test]
fn malformed_regex_values_are_rejected() {
    let regex = |value| {
        verify(
            one_match(uri_components::PATH, match_types::REGEX, value),
            URI,
        )
    };
    assert_malformed(regex(CborValue::Array(vec![])), "Malformed");
    assert_malformed(
        regex(CborValue::Array(vec![CborValue::Integer(1)])),
        "Malformed",
    );
    assert_malformed(regex(text("^/users/")), "Malformed");
    assert_malformed(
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
        assert_malformed(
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
        assert_malformed(
            path(match_type, CborValue::Bytes(b"/users".to_vec())),
            "Malformed",
        );
        assert_malformed(path(match_type, CborValue::Integer(0)), "Malformed");
    }
    for match_type in [match_types::SHA256, match_types::SHA512_256] {
        assert_malformed(path(match_type, text("00")), "Malformed");
    }
}

#[test]
fn unsupported_uri_components_are_rejected() {
    for component in [9, 100, -1] {
        assert_malformed(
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

// --- URI normalization and the path-derived components (CTA-5007-B 4.6.10).

fn hex(s: &str) -> Vec<u8> {
    use ct_codecs::{Decoder, Hex};
    Hex::decode_to_vec(s, None).expect("hex")
}

/// Asserts that a single `component` match accepts or rejects `uri`.
fn check(component: i32, match_type: i32, value: CborValue, uri: &str, accepts: bool) {
    let result = verify(one_match(component, match_type, value.clone()), uri);
    assert_eq!(
        result.is_ok(),
        accepts,
        "component {component}, match {match_type} {value:?} on {uri}: {result:?}"
    );
}

#[test]
fn spec_examples() {
    use match_types::{EXACT, PREFIX, SUFFIX};
    use uri_components::*;
    let cases: &[(i32, i32, &str, &str, bool)] = &[
        // Exact Match: the scheme is lowercased by normalization.
        (SCHEME, EXACT, "https", "HTTPS://example.com/", true),
        // Multiple Match: the path is case-sensitive.
        (
            PATH,
            PREFIX,
            "/content",
            "https://example.com/content/path/file.m3u8",
            true,
        ),
        (
            PATH,
            PREFIX,
            "/content",
            "https://example.com/CONTENT/path/file.m3u8",
            false,
        ),
        (
            EXTENSION,
            EXACT,
            ".m3u8",
            "https://example.com/content/path/file.m3u8",
            true,
        ),
        // Extension Match
        (
            FILENAME,
            SUFFIX,
            ".tar.gz",
            "https://example.com/file.txt.tar.gz",
            true,
        ),
        (
            EXTENSION,
            EXACT,
            ".tar.gz",
            "https://example.com/file.tar.gz",
            false,
        ),
        (EXTENSION, EXACT, "", "https://example.com/file", true),
        (EXTENSION, EXACT, ".", "https://example.com/file.", true),
        (EXTENSION, EXACT, ".", "https://example.com/file", false),
        // Parent Path Match
        (
            PARENT_PATH,
            SUFFIX,
            "content",
            "https://example.com/files/secret-content/secret.txt",
            true,
        ),
        (
            PARENT_PATH,
            SUFFIX,
            "/content",
            "https://example.com/files/secret-content/secret.txt",
            false,
        ),
        (
            PARENT_PATH,
            SUFFIX,
            "/content",
            "https://example.com/files/content/file.txt",
            true,
        ),
        (
            PARENT_PATH,
            SUFFIX,
            "/content",
            "https://example.com/content/file.txt",
            true,
        ),
        // Normalized Host Match
        (
            HOST,
            SUFFIX,
            ".example.net",
            "https://NULL.eXaMpLe.nEt/content.ts",
            true,
        ),
        (
            HOST,
            SUFFIX,
            ".example.net",
            "https://sub.domain.great.example.net/content.ts",
            true,
        ),
        // Port Match, and default ports
        (
            PORT,
            EXACT,
            "8080",
            "http://example.com:8080/content.ts",
            true,
        ),
        (
            PORT,
            EXACT,
            "8080",
            "https://example.net:8080/content.ts",
            true,
        ),
        (PORT, EXACT, "", "http://example.com/", true),
        (PORT, EXACT, "", "http://example.com:/", true),
        (PORT, EXACT, "", "http://example.com:80/", true),
        (PORT, EXACT, "", "https://example.com:443/", true),
        (PORT, EXACT, "443", "https://example.com:443/", false),
        // Filename Match, including an unreserved character percent-encoded
        (
            FILENAME,
            EXACT,
            "content.tar.gz",
            "https://example.com/content.tar.gz",
            true,
        ),
        (
            FILENAME,
            EXACT,
            "content.tar.gz",
            "https://example.com/path/to/content.tar.gz?foo=query&bar=yes",
            true,
        ),
        (
            FILENAME,
            EXACT,
            "content.tar.gz",
            "https://example.com/%63ontent.tar.gz",
            true,
        ),
        (
            FILENAME,
            EXACT,
            "content.tar.gz",
            "https://example.com/a/content",
            false,
        ),
        (
            FILENAME,
            EXACT,
            "content.tar.gz",
            "https://example.com/content/subcontent",
            false,
        ),
        // Stem Match, for the URIs where the spec's example and definition agree
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/a/content",
            true,
        ),
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/content.xml",
            true,
        ),
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/a/CONTENT",
            false,
        ),
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/a-content",
            false,
        ),
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/content-tar-gz",
            false,
        ),
        (
            STEM,
            EXACT,
            "content",
            "https://example.com/content/subcontent",
            false,
        ),
    ];
    for &(component, match_type, value, uri, accepts) in cases {
        check(component, match_type, text(value), uri, accepts);
    }
}

#[test]
fn stem_follows_the_definition_where_the_spec_example_disagrees() {
    // The spec's Stem Match example says "content" matches content.tar.gz,
    // but its definition (up to the last full stop) gives "content.tar".
    let uri = "https://example.com/%63ontent.tar.gz";
    check(
        uri_components::STEM,
        match_types::EXACT,
        text("content.tar"),
        uri,
        true,
    );
    check(
        uri_components::STEM,
        match_types::EXACT,
        text("content"),
        uri,
        false,
    );
}

#[test]
fn spec_hash_vectors() {
    let uri = "https://example.com/highly/nested/file/structure/that/extends/on/and/takes/quite/a/bit/of/space/and/might/consume/more/space/in/the/token/than/is/otherwise/preferable/file.txt";
    let parent = uri_components::PARENT_PATH;
    let sha256 = hex("14608dd0f26a05afce0b80443c6d3643bc84771469748314808d64381b99898c");
    let sha512_256 = hex("1444a2e87a280083fdb4b8a3e32a8ea391551c1d071fba1281d7b2a4bc74ef75");
    check(
        parent,
        match_types::SHA256,
        CborValue::Bytes(sha256),
        uri,
        true,
    );
    check(
        parent,
        match_types::SHA512_256,
        CborValue::Bytes(sha512_256),
        uri,
        true,
    );
}

#[test]
fn sha512_256_is_not_truncated_sha512() {
    // FIPS 180-4 example: SHA-512/256("abc").
    let abc = hex("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    check(
        uri_components::FILENAME,
        match_types::SHA512_256,
        CborValue::Bytes(abc),
        "https://example.com/abc",
        true,
    );
    // The first 32 bytes of SHA-512("abc"), which was compared before.
    let truncated = hex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a");
    check(
        uri_components::FILENAME,
        match_types::SHA512_256,
        CborValue::Bytes(truncated),
        "https://example.com/abc",
        false,
    );
}

#[test]
fn path_parts_follow_the_spec_definitions() {
    use uri_components::*;
    // (uri, parent path, filename, stem, extension)
    let cases = [
        (
            "https://example.com/a/b/file.tar.gz",
            "/a/b",
            "file.tar.gz",
            "file.tar",
            ".gz",
        ),
        ("https://example.com/file", "", "file", "file", ""),
        // A trailing separator leaves an empty final segment.
        ("https://example.com/a/b/", "/a/b", "", "", ""),
        ("https://example.com/", "", "", "", ""),
        // A full stop in a directory isn't the extension.
        ("https://example.com/v1.2/file", "/v1.2", "file", "file", ""),
        ("https://example.com/v1.2/", "/v1.2", "", "", ""),
        // A leading full stop starts the extension; the stem is empty.
        ("https://example.com/.bashrc", "", ".bashrc", "", ".bashrc"),
        ("https://example.com/dir/.a.b", "/dir", ".a.b", ".a", ".b"),
        ("https://example.com/file.", "", "file.", "file", "."),
        // A backslash isn't a separator (it's percent-encoded in the path).
        (
            "https://example.com/a%5Cb.txt",
            "",
            "a%5Cb.txt",
            "a%5Cb",
            ".txt",
        ),
    ];
    for (uri, parent, filename, stem, extension) in cases {
        for (component, want) in [
            (PARENT_PATH, parent),
            (FILENAME, filename),
            (STEM, stem),
            (EXTENSION, extension),
        ] {
            check(component, match_types::EXACT, text(want), uri, true);
        }
    }
}

#[test]
fn a_filename_match_does_not_cover_a_directory_of_that_name() {
    check(
        uri_components::FILENAME,
        match_types::EXACT,
        text("b"),
        "https://example.com/a/b",
        true,
    );
    check(
        uri_components::FILENAME,
        match_types::EXACT,
        text("b"),
        "https://example.com/a/b/",
        false,
    );
}

#[test]
fn percent_encoding_is_normalized() {
    use uri_components::{PATH, QUERY};
    // Unreserved characters are decoded, in the path and the query.
    check(
        PATH,
        match_types::EXACT,
        text("/a-b_c.d~e"),
        "https://example.com/%61%2D%62%5f%63%2E%64%7e%65",
        true,
    );
    check(
        QUERY,
        match_types::EXACT,
        text("v=public~1"),
        "https://example.com/?v=public%7E1",
        true,
    );
    // Other escapes stay encoded, with uppercase hex digits.
    check(
        PATH,
        match_types::EXACT,
        text("/a%2Fb%E3%81%82"),
        "https://example.com/a%2fb%e3%81%82",
        true,
    );
    check(
        PATH,
        match_types::EXACT,
        text("/a/b"),
        "https://example.com/a%2Fb",
        false,
    );
    // Hosts of non-special schemes are decoded before lowercasing, so an
    // escaped uppercase letter normalizes like an unescaped one, while the
    // hex digits of escapes that stay encoded are uppercase.
    use uri_components::HOST;
    check(
        HOST,
        match_types::EXACT,
        text("example.com"),
        "custom://%45XAMPLE.com/file",
        true,
    );
    check(
        HOST,
        match_types::EXACT,
        text("example.com"),
        "custom://EXAMPLE.com/file",
        true,
    );
    check(
        HOST,
        match_types::EXACT,
        text("b%C3%BCcher.example"),
        "custom://B%c3%bcCHER.example/",
        true,
    );
    // Malformed escapes are left alone.
    check(
        PATH,
        match_types::EXACT,
        text("/%G1%4"),
        "https://example.com/%G1%4",
        true,
    );
}

#[test]
fn regex_syntax_outside_posix_ere_is_rejected() {
    let uri = "https://example.com/v5/a.m3u8";
    for (pattern, why) in [
        // POSIX reads a backslash in brackets literally: [\d] is "\" or "d".
        (r"^/v[\d]/", "backslash in a bracket"),
        (r"^/v\d/", "the escape \\d"),
        (r"\w+\.m3u8$", "the escape \\w"),
        (r"\bm3u8", "the escape \\b"),
        (r"\p{L}", "the escape \\p"),
        (r"\x41", "the escape \\x"),
        (r"\Am3u8", "the escape \\A"),
        (r"(a)\1", "the escape \\1"),
        ("(?i)/V5/", "(? groups"),
        ("^/(?:v5)/", "(? groups"),
        ("^/(?P<v>v5)/", "(? groups"),
        ("^/v{,2}5", "{,n}"),
        // The Rust engine reads `{1, 2}` as an interval, and `{1,2 }?` as a
        // shortest-match one; POSIX leaves both undefined.
        ("^/v5{1, 2}/", "doesn't begin an interval"),
        ("^/ba{1,2 }?c$", "doesn't begin an interval"),
        ("^/v5{x}", "doesn't begin an interval"),
        ("^/v5{", "doesn't begin an interval"),
        ("^/v[[5]]/", "a [ in a bracket"),
        ("^/v[0-9&&5]/", "set operation"),
        ("^/v[0-9--4]/", "set operation"),
        ("^/v[[:word:]]/", "[:word:] isn't a POSIX character class"),
        ("^/v[[.5.]]/", "collating elements"),
        ("^/v[5", "unterminated bracket"),
        ("m3u8\\", "trailing backslash"),
    ] {
        assert_malformed(
            verify(path_regex(pattern, &[]), uri),
            "Unsupported CATU regex syntax",
        );
        match verify(path_regex(pattern, &[]), uri) {
            Err(Error::MalformedClaim { claim, reason: m }) if claim == "catu" => {
                assert!(m.contains(why), "{pattern}: {m}")
            }
            other => panic!("{pattern}: {other:?}"),
        }
    }
}

#[test]
fn posix_ere_syntax_is_accepted() {
    let uri = "https://example.com/v5/a.m3u8";
    for pattern in [
        "^/v[0-9]/",
        "^/v[[:digit:]]+/[[:alpha:]]\\.m3u8$",
        "\\.m3u8$",
        "^\\/v5",
        "^/v5/a\\.m3u8$",
        "^/(v5|v6)/",
        "^/v[^a-z]/",
        "^/v5{1}/a{1,}\\.m3u8",
        "[]a]\\.m3u8",
        "[^]x]\\.m3u8$",
        "^/v[a-z0-9-]",
    ] {
        verify(path_regex(pattern, &[]), uri).unwrap_or_else(|e| panic!("{pattern}: {e}"));
    }
}

#[test]
fn undefined_repetition_is_rejected() {
    // IEEE Std 1003.1-2017 9.4.6 (cited by CTA-5007-B 4.6.10) leaves
    // adjacent repetition operators, and ones with nothing to repeat,
    // undefined. The Rust engine reads `a+?` as one or more `a`, where
    // another engine could read `(a+)?`, so they're rejected rather than
    // given the Rust engine's meaning.
    let uri = "https://example.com/v5/a.m3u8";
    for pattern in [
        "^/v.*?/a",
        "^/v5+?/",
        "^/v5??/a",
        "^/v5{1,2}?/",
        "^/v5**/",
        "^/v5+*/",
        "^/v5*+/",
        "^/v5{1}*/",
        "^/v5{1}{1}/",
        "^/v(5)*?/",
    ] {
        match verify(path_regex(pattern, &[]), uri) {
            Err(Error::MalformedClaim { claim, reason }) if claim == "catu" => assert!(
                reason.contains("adjacent repetition operators"),
                "{pattern}: {reason}"
            ),
            other => panic!("{pattern}: {other:?}"),
        }
    }
    for pattern in ["*/v5", "^*/v5", "^/(*v5)/", "^/(v5|*v6)/", "+v5", "{1}v5"] {
        match verify(path_regex(pattern, &[]), uri) {
            Err(Error::MalformedClaim { claim, reason }) if claim == "catu" => {
                assert!(reason.contains("nothing to repeat"), "{pattern}: {reason}")
            }
            other => panic!("{pattern}: {other:?}"),
        }
    }
    // Repeating a group, an escape or a bracket expression is defined.
    for pattern in [
        "^/(v5)*/",
        "^/(v5*)+/a",
        "^/v[0-9]+/",
        "^/v5\\.?",
        "^/v5{1}/a{1,}",
    ] {
        verify(path_regex(pattern, &[]), uri).unwrap_or_else(|e| panic!("{pattern}: {e}"));
    }
}

#[test]
fn regex_resource_limits_are_enforced() {
    use crate::token::{MAX_CATU_REGEX_LEN, MAX_CATU_REGEX_NEST};
    let uri = "https://example.com/v5/a.m3u8";
    // Longer than the length limit
    let long = format!("^/{}", "a".repeat(MAX_CATU_REGEX_LEN));
    assert_malformed(verify(path_regex(&long, &[]), uri), "longer than");
    // Over the compiled-size limit
    assert_malformed(
        verify(path_regex("[a-z]{10000}", &[]), uri),
        "resource limits",
    );
    // Nested deeper than the nesting limit
    let deep = format!(
        "{}a{}",
        "(".repeat(MAX_CATU_REGEX_NEST as usize + 1),
        ")".repeat(MAX_CATU_REGEX_NEST as usize + 1)
    );
    assert_malformed(verify(path_regex(&deep, &[]), uri), "resource limits");
    // Ordinary patterns are well within them.
    for pattern in [
        "^/v[0-9]/[[:alnum:]_-]+\\.m3u8$",
        "^/(v5|v6)/[a-z0-9_-]+\\.(ts|m4s|mp4|m3u8)$",
        "[a-z]{100}|^/v5/",
    ] {
        verify(path_regex(pattern, &[]), uri).unwrap_or_else(|e| panic!("{pattern}: {e}"));
    }
}
