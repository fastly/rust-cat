//! `Token::check_well_formed` and `Error::MalformedClaim`: a malformed claim
//! fails both `check_well_formed` and `verify_claims` with `MalformedClaim`,
//! whatever the request; once `check_well_formed` passes, a `verify_claims`
//! error comes from the request, not a claim's shape.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::cat_claims::{cath, catnetprint, catu};
use crate::constants::{cat_keys, match_types, netprint_params, uri_components};
use crate::header::{Algorithm, CborValue, MapKey};
use crate::moqt::{MoqtAction, MoqtRequest};
use crate::token::TokenBuilder;
use crate::{Error, FingerprintType, Token, VerificationOptions};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn token(claims: &[(i32, CborValue)]) -> Token {
    let mut builder = TokenBuilder::new().algorithm(Algorithm::HmacSha256);
    for (label, value) in claims {
        builder = builder.custom_cbor(*label, value.clone());
    }
    let built = builder.sign(KEY).unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

/// The token's `claim` is malformed under `options`: `check_well_formed` and
/// `verify_claims` both fail with the same `Error::MalformedClaim` naming
/// it. Returns the reason.
fn malformed(t: &Token, options: &VerificationOptions, claim: &str) -> String {
    let checked = t.check_well_formed(options).unwrap_err();
    let verified = t.verify_claims(options).unwrap_err();
    assert_eq!(checked.to_string(), verified.to_string());
    match verified {
        Error::MalformedClaim {
            claim: name,
            reason,
        } if name == claim => reason,
        other => panic!("expected a malformed {claim} claim, got {other:?}"),
    }
}

fn catnip_addr(bytes: [u8; 4]) -> CborValue {
    CborValue::Array(vec![CborValue::Tag(
        52,
        Box::new(CborValue::Bytes(bytes.to_vec())),
    )])
}

fn catu_path(matches: Vec<(i32, CborValue)>) -> CborValue {
    let mut components = BTreeMap::new();
    components.insert(uri_components::PATH, matches.into_iter().collect());
    catu::create(components)
}

#[test]
fn catnip_malformed_versus_client_outside() {
    let options = VerificationOptions::new().client_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    // A full address is malformed in an unencrypted token (4.6.9).
    let full = token(&[(cat_keys::CATNIP, catnip_addr([192, 0, 2, 1]))]);
    let reason = malformed(&full, &options, "catnip");
    assert!(reason.contains("full address 192.0.2.1"), "{reason}");
    // ... unless the recipient allows precise entries.
    let precise = options.clone().allow_unencrypted_precise_catnip(true);
    full.check_well_formed(&precise).unwrap();

    let elsewhere = token(&[(
        cat_keys::CATNIP,
        CborValue::Array(crate::cat_claims::catnip::create(vec!["192.0.2.0/24"]).unwrap()),
    )]);
    elsewhere.check_well_formed(&options).unwrap();
    assert!(matches!(
        elsewhere.verify_claims(&options),
        Err(Error::InvalidNetworkClaim(_))
    ));
}

#[test]
fn catu_regexes_and_hashes_are_checked_before_any_match() {
    let options = VerificationOptions::new().uri("https://example.com/b");
    // The exact match fails first, yet the claim is reported as malformed:
    // its regex is outside POSIX ERE.
    let bad_regex = token(&[(
        cat_keys::CATU,
        catu_path(vec![
            (match_types::EXACT, CborValue::Text("/a".into())),
            (
                match_types::REGEX,
                CborValue::Array(vec![CborValue::Text(r"\d+".into())]),
            ),
        ]),
    )]);
    let reason = malformed(&bad_regex, &options, "catu");
    assert!(reason.contains("regex syntax"), "{reason}");

    let short_hash = token(&[(
        cat_keys::CATU,
        catu_path(vec![(match_types::SHA256, CborValue::Bytes(vec![0; 31]))]),
    )]);
    let reason = malformed(&short_hash, &options, "catu");
    assert!(reason.contains("must be 32 bytes, got 31"), "{reason}");

    let mismatch = token(&[(
        cat_keys::CATU,
        catu_path(vec![(match_types::EXACT, CborValue::Text("/a".into()))]),
    )]);
    mismatch.check_well_formed(&options).unwrap();
    assert!(matches!(
        mismatch.verify_claims(&options),
        Err(Error::InvalidUriClaim(_))
    ));
}

#[test]
fn a_cath_key_that_isnt_a_header_name_is_malformed() {
    // RFC 9110 field names are tokens, so no request has a "Bad Name"
    // header. Encoded by hand: cath::create refuses it.
    let claim = CborValue::Map(BTreeMap::from([(
        MapKey::from("Bad Name"),
        CborValue::Map(BTreeMap::from([(
            MapKey::from(match_types::EXACT),
            CborValue::Text("x".into()),
        )])),
    )]));
    let bad = token(&[(cat_keys::CATH, claim)]);
    let expected =
        "a CATH claim key (8 bytes) isn't a valid header name: byte 4 isn't allowed in one";
    // With headers, and without them (the claim fails closed, but is
    // reported as malformed rather than unverified)
    for options in [
        VerificationOptions::new().request_header("Bad Name", "x"),
        VerificationOptions::new().request_header("X-Other", "x"),
        VerificationOptions::new(),
    ] {
        assert_eq!(malformed(&bad, &options, "cath"), expected);
    }
    assert_eq!(Error::malformed_reason(bad.cath_claim(), "cath"), expected);

    // An empty cath is well-formed (CTA-5007-B 4.6.13: { * text => match }):
    // it restricts nothing, though cath::create won't build one.
    let empty = token(&[(cat_keys::CATH, CborValue::Map(BTreeMap::new()))]);
    empty
        .check_well_formed(&VerificationOptions::new())
        .unwrap();
    assert!(empty.cath_claim().unwrap().unwrap().is_empty());
}

#[test]
fn cath_hash_lengths_are_checked_before_any_header_is_matched() {
    // Encoded by hand: cath::create refuses a short hash. X-A comes first and
    // fails its exact match; X-B is missing from the request.
    let member = |label: i32, value: CborValue| {
        CborValue::Map(BTreeMap::from([(MapKey::from(label), value)]))
    };
    let claim = CborValue::Map(BTreeMap::from([
        (
            MapKey::from("X-A"),
            member(match_types::EXACT, CborValue::Text("yes".into())),
        ),
        (
            MapKey::from("X-B"),
            member(match_types::SHA256, CborValue::Bytes(vec![0; 31])),
        ),
    ]));
    let short_hash = token(&[(cat_keys::CATH, claim)]);
    let options = VerificationOptions::new().request_header("X-A", "no");
    let reason = malformed(&short_hash, &options, "cath");
    assert!(reason.contains("must be 32 bytes, got 31"), "{reason}");

    // Well-formed, but X-A doesn't match: the request's fault
    let claim = cath::create([("X-A", catu::exact_match("yes"))]).unwrap();
    let mismatch = token(&[(cat_keys::CATH, claim)]);
    mismatch.check_well_formed(&options).unwrap();
    assert!(matches!(
        mismatch.verify_claims(&options),
        Err(Error::InvalidHeaderClaim(_))
    ));
}

#[test]
fn catnetprint_shape_is_checked_before_the_fingerprint() {
    let options = VerificationOptions::new()
        .fingerprint_type(FingerprintType::JA4)
        .fingerprint_value("t13d1516h2_8daaf6152771_02713d6af862");
    // The wrong type would fail the comparison first; the text value is
    // reported as malformed instead.
    let mut map = BTreeMap::new();
    map.insert(
        MapKey::from(netprint_params::FINGERPRINT_TYPE),
        CborValue::Integer(FingerprintType::JA3 as i64),
    );
    map.insert(
        MapKey::from(netprint_params::FINGERPRINT_VALUE),
        CborValue::Integer(7),
    );
    let bad = token(&[(cat_keys::CATNETPRINT, CborValue::Map(map))]);
    let reason = malformed(&bad, &options, "catnetprint");
    assert!(
        reason.contains("Missing or invalid Fingerprint Value"),
        "{reason}"
    );

    let other = token(&[(
        cat_keys::CATNETPRINT,
        catnetprint::create(FingerprintType::JA3, "abc"),
    )]);
    other.check_well_formed(&options).unwrap();
    assert!(matches!(
        other.verify_claims(&options),
        Err(Error::InvalidNetworkFingerprintClaim(_))
    ));
}

#[test]
fn only_the_claims_verify_claims_reads_are_checked() {
    let full = token(&[(cat_keys::CATNIP, catnip_addr([192, 0, 2, 1]))]);
    // Declared not relevant: verify_claims skips it, and so does the check.
    let skip = VerificationOptions::new().not_relevant([cat_keys::CATNIP]);
    full.check_well_formed(&skip).unwrap();
    full.verify_claims(&skip).unwrap();
    // Without context it isn't skipped: verify_claims fails closed, but
    // reports the claim as malformed rather than unverified, as the check
    // does.
    malformed(&full, &VerificationOptions::new(), "catnip");
    // A well-formed claim without its context is unverified.
    let networks = crate::cat_claims::catnip::create(vec!["192.0.2.0/24"]).unwrap();
    let fine = token(&[(cat_keys::CATNIP, CborValue::Array(networks))]);
    fine.check_well_formed(&VerificationOptions::new()).unwrap();
    assert!(matches!(
        fine.verify_claims(&VerificationOptions::new()),
        Err(Error::UnverifiedClaim(_))
    ));

    // A MAY claim is read only with its context.
    let long_geohash = token(&[(
        cat_keys::GEOHASH,
        CborValue::Array(vec![CborValue::Text("u4pruydqqvj".into())]),
    )]);
    long_geohash
        .check_well_formed(&VerificationOptions::new())
        .unwrap();
    let located = VerificationOptions::new().client_geohash("u4pruydqqvj");
    malformed(&long_geohash, &located, "geohash");

    // moqt is read only with verify_moqt.
    let bad_moqt = token(&[(
        crate::MoqtClaimLabels::default().moqt,
        CborValue::Text("x".into()),
    )]);
    bad_moqt
        .check_well_formed(&VerificationOptions::new())
        .unwrap();
    let moq = VerificationOptions::new()
        .verify_moqt(true)
        .moqt_request(MoqtRequest::session(MoqtAction::Setup));
    malformed(&bad_moqt, &moq, "moqt");
    // ... before the MoQ request is asked for
    let no_request = VerificationOptions::new().verify_moqt(true);
    malformed(&bad_moqt, &no_request, "moqt");
}

#[test]
fn catv_cnf_and_options() {
    let text_catv = token(&[(cat_keys::CATV, CborValue::Text("1".into()))]);
    malformed(&text_catv, &VerificationOptions::new(), "catv");
    // Another version is unsupported, not malformed.
    let catv2 = token(&[(cat_keys::CATV, CborValue::Integer(2))]);
    assert!(matches!(
        catv2.check_well_formed(&VerificationOptions::new()),
        Err(Error::UnsupportedVersion(2))
    ));
    text_catv
        .check_well_formed(&VerificationOptions::new().skip_catv_check(true))
        .unwrap();

    let bad_cnf = token(&[(crate::constants::cwt_keys::CNF, CborValue::Integer(1))]);
    malformed(&bad_cnf, &VerificationOptions::new(), "cnf");

    // Contradictory options are reported whatever the token.
    let bare = token(&[]);
    assert!(matches!(
        bare.check_well_formed(
            &VerificationOptions::new()
                .verify_exp(false)
                .require_exp(true)
        ),
        Err(Error::InvalidOptions(_))
    ));
    bare.check_well_formed(&VerificationOptions::new()).unwrap();
}

#[test]
fn missing_context_is_unverified_unless_the_claim_is_malformed() {
    let unverified =
        |t: &Token, options: &VerificationOptions, needle: &str| match t.verify_claims(options) {
            Err(Error::UnverifiedClaim(m)) => assert!(m.contains(needle), "{needle}: {m}"),
            other => panic!("{needle}: expected UnverifiedClaim, got {other:?}"),
        };
    let fine = token(&[
        (
            cat_keys::CATU,
            catu_path(vec![(match_types::PREFIX, CborValue::Text("/a".into()))]),
        ),
        (
            cat_keys::CATM,
            CborValue::Array(vec![CborValue::Text("GET".into())]),
        ),
        (
            cat_keys::CATNIP,
            CborValue::Array(crate::cat_claims::catnip::create(vec!["64496"]).unwrap()),
        ),
        (
            cat_keys::CATNETPRINT,
            catnetprint::create(FingerprintType::JA3, "abc"),
        ),
    ]);
    let others = |key: i32| {
        [
            cat_keys::CATU,
            cat_keys::CATM,
            cat_keys::CATNIP,
            cat_keys::CATNETPRINT,
        ]
        .into_iter()
        .filter(move |k| *k != key)
    };
    // Each check enabled without the request detail it needs
    for (options, needle) in [
        (
            VerificationOptions::new()
                .verify_catu(true)
                .not_relevant(others(cat_keys::CATU)),
            "No URI provided",
        ),
        (
            VerificationOptions::new()
                .verify_catm(true)
                .not_relevant(others(cat_keys::CATM)),
            "No HTTP method provided",
        ),
        (
            VerificationOptions::new()
                .verify_catnip(true)
                .not_relevant(others(cat_keys::CATNIP)),
            "No client IP or ASN provided",
        ),
        (
            VerificationOptions::new()
                .verify_catnetprint(true)
                .not_relevant(others(cat_keys::CATNETPRINT)),
            "No Fingerprint Type provided",
        ),
        (
            VerificationOptions::new()
                .verify_catnetprint(true)
                .fingerprint_type(FingerprintType::JA3)
                .not_relevant(others(cat_keys::CATNETPRINT)),
            "No Fingerprint Value provided",
        ),
        (
            VerificationOptions::new()
                .verify_moqt(true)
                .not_relevant(others(0)),
            "No MoQ request provided",
        ),
    ] {
        fine.check_well_formed(&options).unwrap();
        unverified(&fine, &options, needle);
    }

    // The same checks with a malformed claim report the claim, not the
    // missing context.
    let bad_catm = token(&[(cat_keys::CATM, CborValue::Array(vec![]))]);
    malformed(
        &bad_catm,
        &VerificationOptions::new().verify_catm(true),
        "catm",
    );
    let bad_catu = token(&[(cat_keys::CATU, CborValue::Integer(1))]);
    malformed(
        &bad_catu,
        &VerificationOptions::new().verify_catu(true),
        "catu",
    );
    let bad_catnip = token(&[(cat_keys::CATNIP, CborValue::Array(vec![]))]);
    malformed(
        &bad_catnip,
        &VerificationOptions::new().verify_catnip(true),
        "catnip",
    );
    let bad_netprint = token(&[(cat_keys::CATNETPRINT, CborValue::Integer(1))]);
    malformed(
        &bad_netprint,
        &VerificationOptions::new().verify_catnetprint(true),
        "catnetprint",
    );
    let bad_cath = token(&[(cat_keys::CATH, CborValue::Integer(1))]);
    malformed(&bad_cath, &VerificationOptions::new(), "cath");

    // An unparseable request URI is neither: the request is bad.
    let options = VerificationOptions::new().uri("not a uri");
    fine.check_well_formed(&options).unwrap();
    assert!(matches!(
        fine.verify_claims(&options),
        Err(Error::InvalidClaimValue(m)) if m.contains("Invalid URI format")
    ));
}

/// A cath claim with one header and one match, built by hand
fn raw_cath(key: MapKey, match_type: i32, value: CborValue) -> CborValue {
    CborValue::Map(BTreeMap::from([(
        key,
        CborValue::Map(BTreeMap::from([(MapKey::from(match_type), value)])),
    )]))
}

#[test]
fn a_malformed_claim_is_reported_whatever_the_other_claims() {
    let bad_cath = raw_cath(
        MapKey::from("Bad Name"),
        match_types::EXACT,
        CborValue::Text("x".into()),
    );
    let some_catu = catu_path(vec![(match_types::EXACT, CborValue::Text("/a".into()))]);
    // catu fails closed for want of a uri, and comes first.
    let both = token(&[
        (cat_keys::CATU, some_catu.clone()),
        (cat_keys::CATH, bad_cath.clone()),
    ]);
    malformed(&both, &VerificationOptions::new(), "cath");
    // catu is checked and doesn't match.
    malformed(
        &both,
        &VerificationOptions::new()
            .uri("https://example.com/b")
            .request_header("X", "y"),
        "cath",
    );
    // A malformed MAY claim behind an unverified restrictive one
    let alpn = token(&[
        (cat_keys::CATU, some_catu.clone()),
        (cat_keys::CATALPN, CborValue::Text("x".into())),
    ]);
    malformed(
        &alpn,
        &VerificationOptions::new().tls_alpn(b"h2"),
        "catalpn",
    );
    // A malformed moqt claim behind an unverified catu
    let moq = token(&[
        (cat_keys::CATU, some_catu),
        (
            crate::MoqtClaimLabels::default().moqt,
            CborValue::Text("bad".into()),
        ),
    ]);
    malformed(
        &moq,
        &VerificationOptions::new()
            .verify_moqt(true)
            .moqt_request(MoqtRequest::session(MoqtAction::Setup)),
        "moqt",
    );
    // A malformed catdpop behind a cnf with no verified proof
    let dpop = token(&[
        (
            crate::constants::cwt_keys::CNF,
            CborValue::Map(BTreeMap::from([(
                MapKey::from(crate::constants::cnf_methods::JKT),
                CborValue::Bytes(vec![0; 32]),
            )])),
        ),
        (cat_keys::CATDPOP, CborValue::Text("bad".into())),
    ]);
    malformed(&dpop, &VerificationOptions::new(), "catdpop");
}

#[test]
fn cath_errors_quote_no_part_of_a_pattern_or_a_key() {
    let secret = "t0ken-s3cret";
    for claim in [
        // A POSIX class name, and an escape
        raw_cath(
            MapKey::from("Authorization"),
            match_types::REGEX,
            CborValue::Array(vec![CborValue::Text(format!("^Bearer [[:{secret}:]]"))]),
        ),
        raw_cath(
            MapKey::from("Authorization"),
            match_types::REGEX,
            CborValue::Array(vec![CborValue::Text(format!("^Bearer \\{secret}"))]),
        ),
        // A key that isn't text, and one that isn't a header name
        raw_cath(
            MapKey::Array(vec![MapKey::from(format!("Bearer {secret}"))]),
            match_types::EXACT,
            CborValue::Text("x".into()),
        ),
        raw_cath(
            MapKey::from(format!("Authorization: Bearer {secret}")),
            match_types::EXACT,
            CborValue::Text("x".into()),
        ),
    ] {
        let t = token(&[(cat_keys::CATH, claim)]);
        let options = VerificationOptions::new().request_header("Authorization", "x");
        let reason = malformed(&t, &options, "cath");
        let read = Error::malformed_reason(t.cath_claim(), "cath");
        for message in [&reason, &read] {
            assert!(
                !message.contains("t0ken") && !message.contains("s3cret"),
                "{message}"
            );
            // Not even the escaped character: the old message quoted "\t".
            assert!(!message.contains('\\'), "{message}");
        }
    }
    // The regex cases give exactly this, with no part of the pattern.
    let escaped = raw_cath(
        MapKey::from("Authorization"),
        match_types::REGEX,
        CborValue::Array(vec![CborValue::Text("^Bearer \\t0ken".into())]),
    );
    assert_eq!(
        malformed(
            &token(&[(cat_keys::CATH, escaped)]),
            &VerificationOptions::new(),
            "cath"
        ),
        "Unsupported CATH regex syntax for header Authorization: the pattern uses syntax \
         outside POSIX ERE"
    );
}

/// How many regexes `f` compiles on this thread
fn regex_compiles(f: impl FnOnce()) -> usize {
    let before = crate::token::REGEX_COMPILES.with(std::cell::Cell::get);
    f();
    crate::token::REGEX_COMPILES.with(std::cell::Cell::get) - before
}

#[test]
fn verify_claims_compiles_each_regex_once() {
    let regex = |pattern: &str| CborValue::Array(vec![CborValue::Text(pattern.into())]);
    let t = token(&[
        (
            cat_keys::CATU,
            catu_path(vec![(match_types::REGEX, regex("^/a/[0-9]+$"))]),
        ),
        (
            cat_keys::CATH,
            raw_cath(MapKey::from("User-Agent"), match_types::REGEX, regex("Moz")),
        ),
    ]);
    let options = VerificationOptions::new()
        .uri("https://example.com/a/1")
        .request_header("User-Agent", "Mozilla/5.0");

    // One catu regex and one cath regex: shape-checked and matched with the
    // same compiled regexes.
    assert_eq!(regex_compiles(|| t.verify_claims(&options).unwrap()), 2);
    assert_eq!(regex_compiles(|| t.check_well_formed(&options).unwrap()), 2);

    // A mismatch is still found with them.
    let other = options.clone().uri("https://example.com/b");
    let compiles = regex_compiles(|| {
        assert!(matches!(
            t.verify_claims(&other),
            Err(Error::InvalidUriClaim(_))
        ));
    });
    assert_eq!(compiles, 2);
}
