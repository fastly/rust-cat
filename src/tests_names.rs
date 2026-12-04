//! Names for claim keys, COSE header labels and catreplay values, and their
//! reverse lookups.

use std::collections::HashSet;

use crate::cat_claims::catnip;
use crate::constants::{cat_keys, cose_labels, cwt_keys, moqt_keys, replay_values};
use crate::{
    catm, catnetprint, catu, claim_label, claim_name, header::Algorithm, token::TokenBuilder,
    uri_components, CborValue, Error, FingerprintType, MoqtAction, Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

const CWT: &[(i32, &str)] = &[
    (cwt_keys::ISS, "iss"),
    (cwt_keys::SUB, "sub"),
    (cwt_keys::AUD, "aud"),
    (cwt_keys::EXP, "exp"),
    (cwt_keys::NBF, "nbf"),
    (cwt_keys::IAT, "iat"),
    (cwt_keys::CTI, "cti"),
    (cwt_keys::CNF, "cnf"),
];

const CAT: &[(i32, &str)] = &[
    (cat_keys::GEOHASH, "geohash"),
    (cat_keys::CATREPLAY, "catreplay"),
    (cat_keys::CATPOR, "catpor"),
    (cat_keys::CATV, "catv"),
    (cat_keys::CATNIP, "catnip"),
    (cat_keys::CATU, "catu"),
    (cat_keys::CATM, "catm"),
    (cat_keys::CATALPN, "catalpn"),
    (cat_keys::CATH, "cath"),
    (cat_keys::CATGEOISO3166, "catgeoiso3166"),
    (cat_keys::CATGEOCOORD, "catgeocoord"),
    (cat_keys::CATGEOALT, "catgeoalt"),
    (cat_keys::CATTPK, "cattpk"),
    (cat_keys::CATIFDATA, "catifdata"),
    (cat_keys::CATDPOP, "catdpop"),
    (cat_keys::CATIF, "catif"),
    (cat_keys::CATR, "catr"),
    (cat_keys::CATNETPRINT, "catnetprint"),
];

const MOQT: &[(i32, &str)] = &[
    (moqt_keys::MOQT, "moqt"),
    (moqt_keys::MOQT_REVAL, "moqt-reval"),
];

const COSE: &[(i32, &str)] = &[
    (cose_labels::ALG, "alg"),
    (cose_labels::CRIT, "crit"),
    (cose_labels::KID, "kid"),
];

const REPLAY: &[(i32, &str)] = &[
    (replay_values::PERMITTED, "permitted"),
    (replay_values::PROHIBITED, "prohibited"),
    (replay_values::REUSE_DETECTION, "reuse_detection"),
];

/// A module's expected pairs, its lookups, and the size of its table (to
/// check that the expected pairs cover the whole table).
struct Module {
    path: &'static str,
    pairs: &'static [(i32, &'static str)],
    name: fn(i32) -> Option<&'static str>,
    from_name: fn(&str) -> Option<i32>,
    table_len: usize,
}

fn modules() -> [Module; 5] {
    macro_rules! module {
        ($module:ident, $pairs:expr) => {
            Module {
                path: stringify!($module),
                pairs: $pairs,
                name: $module::name,
                from_name: $module::from_name,
                table_len: $module::NAMES.len(),
            }
        };
    }
    [
        module!(cwt_keys, CWT),
        module!(cat_keys, CAT),
        module!(moqt_keys, MOQT),
        module!(cose_labels, COSE),
        module!(replay_values, REPLAY),
    ]
}

#[test]
fn every_constant_round_trips_both_ways() {
    for m in modules() {
        let module = m.path;
        assert_eq!(
            m.pairs.len(),
            m.table_len,
            "{module}: a constant isn't pinned"
        );
        for &(code, expected) in m.pairs {
            assert_eq!((m.name)(code), Some(expected), "{module}::name({code})");
            assert_eq!((m.from_name)(expected), Some(code), "{module}::from_name");
        }
    }
}

#[test]
fn unknown_codes_and_names_are_none() {
    for m in modules() {
        let (module, name, from_name) = (m.path, m.name, m.from_name);
        let codes: HashSet<i32> = m.pairs.iter().map(|&(code, _)| code).collect();
        for code in [
            -65539,
            -66001,
            -1,
            0,
            3,
            9,
            100,
            281,
            307,
            324,
            i32::MIN,
            i32::MAX,
        ] {
            if !codes.contains(&code) {
                assert_eq!(name(code), None, "{module}::name({code})");
            }
        }
        for &(_, expected) in m.pairs {
            // Exact and case-sensitive.
            for near in [
                expected.to_uppercase(),
                format!(" {expected}"),
                format!("{expected} "),
                format!("{expected}\0"),
            ] {
                assert_eq!(from_name(&near), None, "{module}::from_name({near:?})");
            }
        }
        assert_eq!(from_name(""), None, "{module}");
    }
    assert_eq!(moqt_keys::from_name("moqt_reval"), None);
    assert_eq!(replay_values::from_name("reuse-detection"), None);
    assert_eq!(cat_keys::from_name("Catu"), None);
    // Registry names from other modules don't leak in.
    assert_eq!(cat_keys::from_name("iss"), None);
    assert_eq!(cwt_keys::from_name("catu"), None);
    assert_eq!(cose_labels::from_name("iss"), None);
}

#[test]
fn claim_name_and_claim_label_span_cwt_cat_and_moqt() {
    let mut codes = HashSet::new();
    let mut names = HashSet::new();
    for &(code, name) in CWT.iter().chain(CAT).chain(MOQT) {
        assert!(codes.insert(code), "claim key {code} is listed twice");
        assert!(names.insert(name), "claim name {name} is listed twice");
        assert_eq!(claim_name(code), Some(name));
        assert_eq!(claim_label(name), Some(code));
    }
    // Header labels and replay values aren't claim keys.
    assert_eq!(claim_label("alg"), None);
    assert_eq!(claim_label("kid"), None);
    assert_eq!(claim_label("permitted"), None);
    assert_eq!(claim_name(100), None);
    assert_eq!(claim_name(-65539), None);
    assert_eq!(claim_label("CATU"), None);
    assert_eq!(claim_label("moqt_reval"), None);
}

#[test]
fn names_are_usable_in_const_contexts() {
    const CATU: Option<&str> = claim_name(cat_keys::CATU);
    const KID: Option<&str> = cose_labels::name(cose_labels::KID);
    assert_eq!(CATU, Some("catu"));
    assert_eq!(KID, Some("kid"));
}

#[test]
fn moqt_action_from_name_round_trips_display() {
    let mut seen = 0;
    for code in 0..=10 {
        let Some(action) = MoqtAction::from_code(code) else {
            continue;
        };
        seen += 1;
        let name = action.to_string();
        assert_eq!(MoqtAction::from_name(&name), Some(action), "{name}");
        assert_eq!(MoqtAction::from_name(&name.to_lowercase()), None, "{name}");
    }
    assert_eq!(seen, 9, "an action was added; extend from_name");
    assert_eq!(
        MoqtAction::from_name("SUBSCRIBE_NAMESPACE"),
        Some(MoqtAction::SubscribeNamespace)
    );
    // Draft -01's setup messages, merged into SETUP since.
    assert_eq!(MoqtAction::from_name("CLIENT_SETUP"), None);
    assert_eq!(MoqtAction::from_name("SERVER_SETUP"), None);
    assert_eq!(MoqtAction::from_name(""), None);
}

fn decoded(builder: TokenBuilder) -> Token {
    let built = builder.algorithm(Algorithm::HmacSha256).sign(KEY).unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

/// The restrictive-claim errors name each claim as `cat_keys::name` does.
#[test]
fn restrictive_claim_messages_use_the_registry_names() {
    let mut components = std::collections::BTreeMap::new();
    components.insert(uri_components::HOST, catu::exact_match("cdn.example.com"));
    let tokens = [
        (
            cat_keys::CATU,
            TokenBuilder::new().custom_cbor(cat_keys::CATU, catu::create(components)),
            VerificationOptions::new().uri("https://cdn.example.com/"),
        ),
        (
            cat_keys::CATM,
            TokenBuilder::new().custom_array(cat_keys::CATM, catm::create(vec!["GET"]).unwrap()),
            VerificationOptions::new().http_method("GET"),
        ),
        (
            cat_keys::CATNIP,
            TokenBuilder::new().custom_array(
                cat_keys::CATNIP,
                catnip::create(vec!["203.0.113.0/24"]).unwrap(),
            ),
            VerificationOptions::new().client_ip("203.0.113.7".parse().unwrap()),
        ),
        (
            cat_keys::CATNETPRINT,
            TokenBuilder::new().custom_cbor(
                cat_keys::CATNETPRINT,
                catnetprint::create(FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6"),
            ),
            VerificationOptions::new()
                .fingerprint_type(FingerprintType::JA4)
                .fingerprint_value("t13d1516h2_8daaf6152771_b186095e22b6"),
        ),
    ];
    for (key, builder, with_context) in tokens {
        let name = cat_keys::name(key).unwrap();
        let token = decoded(builder);
        match token.verify_claims(&VerificationOptions::new()) {
            Err(Error::UnverifiedClaim(m)) => {
                assert!(m.starts_with(&format!("{name}: ")), "{name}: {m}")
            }
            other => panic!("{name}: {other:?}"),
        }
        match token.verify_claims(&with_context.not_relevant([key])) {
            Err(Error::InvalidOptions(m)) => {
                assert!(
                    m.starts_with(&format!("not_relevant lists {name}, ")),
                    "{m}"
                )
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// Malformed registered claims are named as `cwt_keys::name` does.
#[test]
fn registered_claim_messages_use_the_registry_names() {
    let cases = [
        (cwt_keys::ISS, "must be a text string"),
        (cwt_keys::SUB, "must be a text string"),
        (
            cwt_keys::AUD,
            "must be a text string or array of text strings",
        ),
        (cwt_keys::EXP, "must be a NumericDate"),
        (cwt_keys::NBF, "must be a NumericDate"),
        (cwt_keys::IAT, "must be a NumericDate"),
        (cwt_keys::CTI, "must be a byte string"),
    ];
    for (key, reason) in cases {
        let mut map = crate::claims::ClaimsMap::new();
        map.insert(key.into(), CborValue::Null);
        let payload = crate::token::encode_map(&map).unwrap();
        // Protected header { 1 (alg): 5 (HS256) }
        let bytes = crate::tests::build_mac0_token_bytes(&[0xa1, 0x01, 0x05], &payload, KEY);
        let name = cwt_keys::name(key).unwrap();
        match Token::from_bytes(&bytes) {
            Err(Error::InvalidRegisteredClaim(m)) => assert_eq!(m, format!("{name} {reason}")),
            other => panic!("{name}: {other:?}"),
        }
    }
}
