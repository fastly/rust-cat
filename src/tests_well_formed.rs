//! `Token::check_well_formed`: an error there means the token is malformed
//! whatever the request, and `verify_claims` rejects it too; once it passes,
//! a `verify_claims` error comes from the request, not a claim's shape.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::cat_claims::{catnetprint, catu};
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

/// The token is malformed under `options`: `check_well_formed` fails, and so
/// does `verify_claims`.
fn malformed(t: &Token, options: &VerificationOptions) -> Error {
    let err = t.check_well_formed(options).unwrap_err();
    assert!(
        t.verify_claims(options).is_err(),
        "verify_claims accepted it"
    );
    err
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
    assert!(matches!(
        malformed(&full, &options),
        Error::InvalidNetworkClaim(_)
    ));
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
    let err = malformed(&bad_regex, &options);
    assert!(
        matches!(&err, Error::InvalidUriClaim(m) if m.contains("regex syntax")),
        "{err}"
    );
    let Err(Error::InvalidUriClaim(m)) = bad_regex.verify_claims(&options) else {
        panic!("verify_claims accepted it");
    };
    assert!(m.contains("regex syntax"), "{m}");

    let short_hash = token(&[(
        cat_keys::CATU,
        catu_path(vec![(match_types::SHA256, CborValue::Bytes(vec![0; 31]))]),
    )]);
    let err = malformed(&short_hash, &options);
    assert!(
        matches!(&err, Error::InvalidUriClaim(m) if m.contains("must be 32 bytes, got 31")),
        "{err}"
    );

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
    let err = malformed(&short_hash, &options);
    assert!(
        matches!(&err, Error::InvalidHeaderClaim(m) if m.contains("must be 32 bytes, got 31")),
        "{err}"
    );
    assert!(matches!(
        short_hash.verify_claims(&options),
        Err(Error::InvalidHeaderClaim(m)) if m.contains("must be 32 bytes, got 31")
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
    let err = malformed(&bad, &options);
    assert!(
        matches!(&err, Error::InvalidNetworkFingerprintClaim(m) if m.contains("Value")),
        "{err}"
    );
    assert!(matches!(
        bad.verify_claims(&options),
        Err(Error::InvalidNetworkFingerprintClaim(m)) if m.contains("Missing or invalid")
    ));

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
    // Without context it isn't skipped: verify_claims fails closed, and the
    // check still reports the malformed claim.
    let err = malformed(&full, &VerificationOptions::new());
    assert!(matches!(err, Error::InvalidNetworkClaim(_)), "{err}");

    // A MAY claim is read only with its context.
    let long_geohash = token(&[(
        cat_keys::GEOHASH,
        CborValue::Array(vec![CborValue::Text("u4pruydqqvj".into())]),
    )]);
    long_geohash
        .check_well_formed(&VerificationOptions::new())
        .unwrap();
    let located = VerificationOptions::new().client_geohash("u4pruydqqvj");
    assert!(matches!(
        malformed(&long_geohash, &located),
        Error::InvalidGeoClaim(_)
    ));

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
    assert!(matches!(
        malformed(&bad_moqt, &moq),
        Error::InvalidMoqtClaim(_)
    ));
}

#[test]
fn catv_cnf_and_options() {
    let text_catv = token(&[(cat_keys::CATV, CborValue::Text("1".into()))]);
    assert!(matches!(
        malformed(&text_catv, &VerificationOptions::new()),
        Error::InvalidClaimValue(_)
    ));
    text_catv
        .check_well_formed(&VerificationOptions::new().skip_catv_check(true))
        .unwrap();

    let bad_cnf = token(&[(crate::constants::cwt_keys::CNF, CborValue::Integer(1))]);
    malformed(&bad_cnf, &VerificationOptions::new());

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
