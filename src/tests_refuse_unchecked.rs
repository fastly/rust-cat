//! `VerificationOptions::refuse_unchecked_claims`: the claims recipients MAY
//! support (CTA-5007-B 4.3.1.5), and catpor (4.6.7), which this crate never
//! applies, are refused when present and unchecked, unless declared
//! not relevant or supported. Claims that restrict nothing stay ignored.

use crate::constants::{cat_keys, cwt_keys, moqt_keys};
use crate::moqt::{MoqtAction, MoqtClaim, MoqtClaimLabels, MoqtRequest, MoqtScope};
use crate::token::{claim_handling, ClaimHandling, SUPPORTABLE_CLAIMS};
use crate::{
    catalpn, catgeoalt, catgeocoord, catgeoiso3166, catm, catpor, catreplay, cattpk, geohash,
    header::Algorithm, token::TokenBuilder, CborValue, Error, MoqtRevalidation, Token,
    VerificationOptions,
};
use p256::pkcs8::EncodePublicKey;
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn decoded(builder: TokenBuilder) -> Token {
    let built = builder
        .algorithm(Algorithm::HmacSha256)
        .allow_unencrypted_catgeocoord(true)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn with(key: i32, claim: CborValue) -> Token {
    decoded(TokenBuilder::new().custom_cbor(key, claim))
}

/// The options every case starts from. Accepting an unencrypted
/// catgeocoord has no effect until catgeocoord is checked.
fn base() -> VerificationOptions {
    VerificationOptions::new().allow_unencrypted_catgeocoord(true)
}

fn strict() -> VerificationOptions {
    base().refuse_unchecked_claims(true)
}

fn spki() -> Vec<u8> {
    p256::SecretKey::from_slice(&[1; 32])
        .unwrap()
        .public_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn scope() -> MoqtClaim {
    MoqtClaim::new(vec![MoqtScope::new([MoqtAction::Subscribe])])
}

fn moq(options: VerificationOptions) -> VerificationOptions {
    options.verify_moqt(true).moqt_request(MoqtRequest::track(
        MoqtAction::Subscribe,
        ["example.com"],
        "video",
    ))
}

struct Case {
    name: &'static str,
    key: i32,
    /// A token carrying the claim alone
    token: Token,
    /// The option the refusal names
    option: &'static str,
    /// A token with the claim, and options under which it's checked and
    /// matches; catpor has none
    checked: Option<(Token, VerificationOptions)>,
}

fn cases() -> Vec<Case> {
    let alpn = with(cat_keys::CATALPN, catalpn::create(["h2"]).unwrap());
    let tpk = with(cat_keys::CATTPK, cattpk::create(&spki()).unwrap());
    let iso = with(
        cat_keys::CATGEOISO3166,
        CborValue::Array(catgeoiso3166::create(vec!["US"]).unwrap()),
    );
    let hash = with(cat_keys::GEOHASH, geohash::create(["9q8y"]).unwrap());
    let coord = with(
        cat_keys::CATGEOCOORD,
        catgeocoord::create([catgeocoord::Location::new(37.7749, -122.4194, 50_000)]).unwrap(),
    );
    let alt = with(
        cat_keys::CATGEOALT,
        catgeoalt::create(200.0, 200.0).unwrap(),
    );
    let replay = with(cat_keys::CATREPLAY, catreplay::prohibited());
    let moqt = decoded(TokenBuilder::new().moqt(scope()));
    let reval = decoded(TokenBuilder::new().moqt_reval(60));
    let both = decoded(TokenBuilder::new().moqt(scope()).moqt_reval(60));
    let por = with(
        cat_keys::CATPOR,
        catpor::create(0.5, catpor::Id::Bytes(vec![1; 16]), None).unwrap(),
    );
    vec![
        Case {
            name: "catalpn",
            key: cat_keys::CATALPN,
            token: alpn.clone(),
            option: "tls_alpn",
            checked: Some((alpn, strict().tls_alpn("h2"))),
        },
        Case {
            name: "cattpk",
            key: cat_keys::CATTPK,
            token: tpk.clone(),
            option: "client_certificate_keys",
            checked: Some((tpk, strict().client_certificate_keys([spki()]))),
        },
        Case {
            name: "catgeoiso3166",
            key: cat_keys::CATGEOISO3166,
            token: iso.clone(),
            option: "client_country",
            checked: Some((iso, strict().client_country("US"))),
        },
        Case {
            name: "geohash",
            key: cat_keys::GEOHASH,
            token: hash.clone(),
            option: "client_geohash or client_location",
            checked: Some((hash, strict().client_geohash("9q8yyk"))),
        },
        Case {
            name: "catgeocoord",
            key: cat_keys::CATGEOCOORD,
            token: coord.clone(),
            option: "client_location",
            checked: Some((coord, strict().client_location(37.8044, -122.2712))),
        },
        Case {
            name: "catgeoalt",
            key: cat_keys::CATGEOALT,
            token: alt.clone(),
            option: "client_altitude",
            checked: Some((alt, strict().client_altitude(100.0))),
        },
        Case {
            name: "catreplay",
            key: cat_keys::CATREPLAY,
            token: replay.clone(),
            option: "verify_catreplay",
            checked: Some((
                replay,
                strict().verify_catreplay(true).token_seen_before(false),
            )),
        },
        Case {
            name: "moqt",
            key: moqt_keys::MOQT,
            token: moqt.clone(),
            option: "verify_moqt",
            checked: Some((moqt, moq(strict()))),
        },
        Case {
            name: "moqt-reval",
            key: moqt_keys::MOQT_REVAL,
            token: reval,
            option: "verify_moqt",
            // verify_moqt needs a moqt claim to permit the request
            checked: Some((
                both,
                moq(strict()).moqt_revalidation(MoqtRevalidation::MinInterval(30)),
            )),
        },
        Case {
            name: "catpor",
            key: cat_keys::CATPOR,
            token: por,
            option: "never applies it",
            checked: None,
        },
    ]
}

#[track_caller]
fn unverified(result: Result<(), Error>) -> String {
    match result {
        Err(Error::UnverifiedClaim(m)) => m,
        other => panic!("expected UnverifiedClaim, got {other:?}"),
    }
}

#[test]
fn an_unchecked_claim_is_refused_only_in_strict_mode() {
    for case in cases() {
        let name = case.name;
        // Ignored by default, as 4.3.1.5 allows
        case.token
            .verify_claims(&base())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        case.token
            .verify_claims(&base().refuse_unchecked_claims(false))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let message = unverified(case.token.verify_claims(&strict()));
        assert!(message.starts_with(&format!("{name}: ")), "{message}");
        for part in [case.option, "refuse_unchecked_claims", "not_relevant"] {
            assert!(message.contains(part), "{name}: {message}");
        }
        // Context, not shape, is what's missing
        case.token
            .check_well_formed(&strict())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn a_checked_claim_is_accepted_in_strict_mode() {
    for case in cases() {
        let Some((token, options)) = case.checked else {
            continue;
        };
        token
            .verify_claims(&options)
            .unwrap_or_else(|e| panic!("{}: {e}", case.name));
    }
}

#[test]
fn not_relevant_exempts_a_claim_in_strict_mode() {
    for case in cases() {
        let name = case.name;
        case.token
            .verify_claims(&strict().not_relevant([case.key]))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // Without strict mode the claim is ignored anyway, so listing it is
        // a mistake, as before
        assert!(
            matches!(
                case.token.verify_claims(&base().not_relevant([case.key])),
                Err(Error::InvalidOptions(m)) if m.contains("refuse_unchecked_claims")
            ),
            "{name}"
        );
        // Not relevant, yet checked, is a contradiction
        if let Some((token, options)) = case.checked {
            assert!(
                matches!(
                    token.verify_claims(&options.not_relevant([case.key])),
                    Err(Error::InvalidOptions(m))
                        if m.starts_with(&format!("not_relevant lists {name}, but "))
                ),
                "{name}"
            );
        }
    }
}

#[test]
fn a_supported_claim_counts_as_handled_by_the_recipient() {
    for case in cases() {
        let name = case.name;
        let supported = strict().supported_claims([case.key]);
        if SUPPORTABLE_CLAIMS.contains(&case.key) {
            case.token
                .verify_claims(&supported)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            let message = unverified(case.token.verify_claims(&strict()));
            assert!(message.contains("supported_claims"), "{name}: {message}");
        } else {
            // moqt and moqt-reval are checked only by verify_moqt
            assert!(
                matches!(
                    case.token.verify_claims(&supported),
                    Err(Error::InvalidOptions(_))
                ),
                "{name}"
            );
            let message = unverified(case.token.verify_claims(&strict()));
            assert!(!message.contains("supported_claims"), "{name}: {message}");
        }
    }
}

#[test]
fn the_refusal_names_the_claim_and_its_option() {
    let token = with(cat_keys::CATALPN, catalpn::create(["h2"]).unwrap());
    assert_eq!(
        unverified(token.verify_claims(&strict())),
        "catalpn: the token restricts the TLS ALPN, but no tls_alpn, tls_alpn_unknown or \
         not_over_tls was given (refuse_unchecked_claims); pass it, list the claim in \
         supported_claims if this recipient handles it itself, or in not_relevant if it can't \
         apply to this recipient"
    );
    let token = decoded(TokenBuilder::new().moqt(scope()));
    assert_eq!(
        unverified(token.verify_claims(&strict())),
        "moqt: the token restricts MoQ actions, but verify_moqt isn't set \
         (refuse_unchecked_claims); set it, or list the claim in not_relevant if it can't apply \
         to this recipient"
    );
}

#[test]
fn catpor_is_refused_unless_not_relevant_or_supported() {
    let token = with(
        cat_keys::CATPOR,
        catpor::create(0.0, catpor::Id::Bytes(vec![1; 16]), None).unwrap(),
    );
    token.verify_claims(&base()).unwrap();
    assert_eq!(
        unverified(token.verify_claims(&strict())),
        "catpor: the token asks to be rejected at random, but this crate never applies it \
         (refuse_unchecked_claims); list the claim in supported_claims if this recipient \
         handles it itself, or in not_relevant if it can't apply to this recipient"
    );
    // No context checks catpor, so no context exempts it
    let everything = strict()
        .tls_alpn("h2")
        .client_country("US")
        .client_location(0.0, 0.0)
        .client_altitude(0.0)
        .verify_catreplay(true);
    unverified(token.verify_claims(&everything));
    token
        .verify_claims(&strict().not_relevant([cat_keys::CATPOR]))
        .unwrap();
    token
        .verify_claims(&strict().supported_claims([cat_keys::CATPOR]))
        .unwrap();
    // Supported, its format is checked: a probability above 1 is invalid
    let bad = with(
        cat_keys::CATPOR,
        CborValue::Array(vec![CborValue::Float(2.0), CborValue::Bytes(vec![1; 16])]),
    );
    assert!(matches!(
        bad.verify_claims(&strict().supported_claims([cat_keys::CATPOR])),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catpor"
    ));
}

#[test]
fn catreplay_is_refused_only_when_it_restricts_reuse() {
    let replay = |value: i64| with(cat_keys::CATREPLAY, CborValue::Integer(value));
    // 0 permits replay, and 4.6.6 has a recipient not reject a token for
    // its reuse, so it restricts nothing
    replay(0).verify_claims(&strict()).unwrap();
    replay(0).check_well_formed(&strict()).unwrap();
    // 1 prohibits replay, and 2 asks for reuse to be detected
    for value in [1, 2] {
        let message = unverified(replay(value).verify_claims(&strict()));
        assert!(message.starts_with("catreplay: "), "{value}: {message}");
        replay(value)
            .verify_claims(&strict().verify_catreplay(true))
            .unwrap();
    }
    // Another value isn't defined, so it's malformed, as it is once checked
    for value in [3, -1] {
        replay(value).verify_claims(&base()).unwrap();
        for result in [
            replay(value).verify_claims(&strict()),
            replay(value).check_well_formed(&strict()),
            replay(value).verify_claims(&base().verify_catreplay(true)),
        ] {
            Error::malformed_reason(result, "catreplay");
        }
    }
}

/// A malformed value for each covered claim
fn malformed() -> Vec<(&'static str, i32, CborValue)> {
    vec![
        ("catalpn", cat_keys::CATALPN, CborValue::Array(vec![])),
        ("cattpk", cat_keys::CATTPK, CborValue::Text("key".into())),
        (
            "catgeoiso3166",
            cat_keys::CATGEOISO3166,
            CborValue::Integer(1),
        ),
        // Too precise for an unencrypted token (4.6.16)
        (
            "geohash",
            cat_keys::GEOHASH,
            CborValue::Text("9q8yy".into()),
        ),
        ("catgeocoord", cat_keys::CATGEOCOORD, CborValue::Integer(1)),
        (
            "catgeoalt",
            cat_keys::CATGEOALT,
            CborValue::Text("high".into()),
        ),
        ("catreplay", cat_keys::CATREPLAY, CborValue::Integer(3)),
        ("moqt", moqt_keys::MOQT, CborValue::Integer(1)),
        (
            "moqt-reval",
            moqt_keys::MOQT_REVAL,
            CborValue::Text("soon".into()),
        ),
        // A probability above 1 (4.6.7)
        (
            "catpor",
            cat_keys::CATPOR,
            CborValue::Array(vec![CborValue::Float(2.0), CborValue::Bytes(vec![1; 16])]),
        ),
    ]
}

#[test]
fn a_malformed_unchecked_claim_is_malformed_in_strict_mode() {
    for (name, key, value) in malformed() {
        let token = with(key, value);
        // Ignored by default, shape and all
        token
            .verify_claims(&base())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        token
            .check_well_formed(&base())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // In strict mode its shape is checked before it's refused, by
        // check_well_formed too
        Error::malformed_reason(token.verify_claims(&strict()), name);
        Error::malformed_reason(token.check_well_formed(&strict()), name);
        // Not relevant, it isn't read at all
        token
            .verify_claims(&strict().not_relevant([key]))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        token
            .check_well_formed(&strict().not_relevant([key]))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn an_unencrypted_catgeocoord_is_malformed_in_strict_mode_as_when_supported() {
    let token = with(
        cat_keys::CATGEOCOORD,
        catgeocoord::create([catgeocoord::Location::new(37.7749, -122.4194, 50_000)]).unwrap(),
    );
    let strict = VerificationOptions::new().refuse_unchecked_claims(true);
    token.verify_claims(&VerificationOptions::new()).unwrap();
    for options in [
        strict.clone(),
        VerificationOptions::new().supported_claims([cat_keys::CATGEOCOORD]),
    ] {
        let reason = Error::malformed_reason(token.verify_claims(&options), "catgeocoord");
        assert!(reason.contains("allow_unencrypted_catgeocoord"), "{reason}");
        Error::malformed_reason(token.check_well_formed(&options), "catgeocoord");
    }
    // With the opt-out, it's refused for want of a location
    unverified(token.verify_claims(&strict.allow_unencrypted_catgeocoord(true)));
}

#[test]
fn geohash_checked_from_client_location_alone_counts_as_checked() {
    let token = with(cat_keys::GEOHASH, geohash::create(["9q8y"]).unwrap());
    // Central San Francisco is in 9q8y
    token
        .verify_claims(&strict().client_location(37.7749, -122.4194))
        .unwrap();
    // And it's really checked: New York isn't
    assert!(matches!(
        token.verify_claims(&strict().client_location(40.7128, -74.0060)),
        Err(Error::InvalidGeoClaim(_))
    ));
    // The location is geohash's context, so it can't also be not relevant
    assert!(matches!(
        token.verify_claims(
            &strict()
                .client_location(37.7749, -122.4194)
                .not_relevant([cat_keys::GEOHASH])
        ),
        Err(Error::InvalidOptions(m)) if m.contains("geohash")
    ));
}

#[test]
fn claims_that_restrict_nothing_stay_ignored_in_strict_mode() {
    let mut catif = BTreeMap::new();
    catif.insert(crate::MapKey::from(cwt_keys::EXP), CborValue::Integer(0));
    let token = decoded(
        TokenBuilder::new()
            // Informational: renewal, and data for a catif response
            .custom_cbor(cat_keys::CATR, CborValue::Map(BTreeMap::new()))
            .custom_cbor(cat_keys::CATIFDATA, CborValue::Text("data".into()))
            // Changes only how a rejection is answered
            .custom_cbor(cat_keys::CATIF, CborValue::Map(catif))
            // Keys this crate doesn't know: private and unassigned
            .custom_cbor(-70_000, CborValue::Integer(1))
            .custom_cbor(1_000, CborValue::Text("unknown".into())),
    );
    token.verify_claims(&strict()).unwrap();
    token.check_well_formed(&strict()).unwrap();
}

#[test]
fn catm_under_moq_stays_exempt_in_strict_mode() {
    let token = decoded(
        TokenBuilder::new()
            .custom_array(cat_keys::CATM, catm::create(vec!["GET"]).unwrap())
            .moqt(scope()),
    );
    token.verify_claims(&moq(strict())).unwrap();
}

#[test]
fn moqt_is_read_under_its_labels() {
    let labels = MoqtClaimLabels {
        moqt: -70_001,
        reval: -70_002,
    };
    let token = decoded(TokenBuilder::new().moqt_at(-70_001, scope()));
    // Under the default labels the claim is unknown, and ignored
    token.verify_claims(&strict()).unwrap();
    let message = unverified(token.verify_claims(&strict().moqt_claim_labels(labels)));
    assert!(message.starts_with("moqt: "), "{message}");
    // It's still named by its key
    token
        .verify_claims(
            &strict()
                .moqt_claim_labels(labels)
                .not_relevant([moqt_keys::MOQT]),
        )
        .unwrap();
}

#[test]
fn strict_mode_keeps_every_default_rejection() {
    // A restrictive claim still fails closed first
    let token = decoded(
        TokenBuilder::new()
            .custom_array(cat_keys::CATM, catm::create(vec!["GET"]).unwrap())
            .custom_cbor(cat_keys::CATALPN, catalpn::create(["h2"]).unwrap()),
    );
    assert!(unverified(token.verify_claims(&strict())).starts_with("catm: "));
    // And a checked claim that doesn't match is still rejected for it
    assert!(matches!(
        token.verify_claims(&strict().http_method("GET").tls_alpn("h3")),
        Err(Error::InvalidAlpnClaim(_))
    ));
}

/// Every claim key the crate names is classified, and the classification
/// agrees with the lists `verify_claims` acts on. The build also fails for
/// an unclassified key; this says which.
#[test]
fn every_named_claim_key_is_classified() {
    let named = cwt_keys::NAMES
        .iter()
        .chain(cat_keys::NAMES)
        .chain(crate::constants::moqt_keys::NAMES);
    let options = VerificationOptions::new();
    let restrictive: Vec<i32> = options.restrictive_claims().iter().map(|c| c.key).collect();
    let optional: Vec<i32> = options.optional_claims().iter().map(|c| c.key).collect();
    for &(key, name) in named {
        let handling =
            claim_handling(key).unwrap_or_else(|| panic!("{name} ({key}) isn't classified"));
        assert_eq!(
            restrictive.contains(&key),
            handling == ClaimHandling::Restrictive,
            "{name}: {handling:?}"
        );
        assert_eq!(
            optional.contains(&key),
            handling == ClaimHandling::Optional,
            "{name}: {handling:?}"
        );
        // A claim the recipient can declare it handles is one verify_claims
        // otherwise ignores, at least without its context
        if SUPPORTABLE_CLAIMS.contains(&key) {
            assert!(
                matches!(handling, ClaimHandling::Optional | ClaimHandling::Ignored),
                "{name}: {handling:?}"
            );
        }
    }
    for key in restrictive
        .iter()
        .chain(&optional)
        .chain(&SUPPORTABLE_CLAIMS)
    {
        assert!(crate::claim_name(*key).is_some(), "claim {key} has no name");
    }
    assert_eq!(claim_handling(1_000), None);
    assert_eq!(claim_handling(-70_000), None);
}

#[test]
fn a_claim_both_supported_and_not_relevant_is_contradictory() {
    // Unencrypted, so supported it would be malformed: the contradiction is
    // reported instead, whatever the token holds
    let token = with(
        cat_keys::CATGEOCOORD,
        catgeocoord::create([catgeocoord::Location::new(37.7749, -122.4194, 50_000)]).unwrap(),
    );
    let both = VerificationOptions::new()
        .refuse_unchecked_claims(true)
        .supported_claims([cat_keys::CATGEOCOORD])
        .not_relevant([cat_keys::CATGEOCOORD]);
    for result in [
        token.verify_claims(&both),
        token.check_well_formed(&both),
        decoded(TokenBuilder::new()).verify_claims(&both),
    ] {
        assert!(
            matches!(
                &result,
                Err(Error::InvalidOptions(m))
                    if m == "not_relevant lists catgeocoord, but supported_claims does too; list \
                             a claim this recipient handles only in supported_claims"
            ),
            "{result:?}"
        );
    }
    // Either list alone is fine
    token
        .verify_claims(&strict().supported_claims([cat_keys::CATGEOCOORD]))
        .unwrap();
    token
        .verify_claims(&strict().not_relevant([cat_keys::CATGEOCOORD]))
        .unwrap();
    // Without strict mode not_relevant can't list it, as before
    assert!(matches!(
        token.verify_claims(&both.refuse_unchecked_claims(false)),
        Err(Error::InvalidOptions(m)) if m.starts_with("not_relevant can list only")
    ));
}

#[test]
fn moqt_labels_must_differ_in_strict_mode_too() {
    let same = MoqtClaimLabels {
        moqt: 327,
        reval: 327,
    };
    let token = decoded(TokenBuilder::new().moqt_at(327, scope()));
    let empty = decoded(TokenBuilder::new());
    let options = strict().moqt_claim_labels(same);
    for result in [
        token.verify_claims(&options),
        token.check_well_formed(&options),
        empty.verify_claims(&options),
    ] {
        assert!(
            matches!(
                &result,
                Err(Error::InvalidOptions(m)) if m.starts_with("moqt_claim_labels: ")
            ),
            "{result:?}"
        );
    }
    // Without either option the labels aren't read, as before
    token
        .verify_claims(&base().moqt_claim_labels(same))
        .unwrap();
    // Different labels: the claim is refused at its label
    let labels = MoqtClaimLabels {
        moqt: 327,
        reval: 328,
    };
    let message = unverified(token.verify_claims(&strict().moqt_claim_labels(labels)));
    assert!(message.starts_with("moqt: "), "{message}");
}

#[test]
fn catreplay_is_not_relevant_only_without_moq() {
    // Single-connection use under MoQ: catreplay 1 with cti and exp
    let token = decoded(
        TokenBuilder::new()
            .registered_claims(
                crate::RegisteredClaims::new()
                    .with_cti(vec![1; 8])
                    .with_expiration(u64::MAX / 2),
            )
            .custom_cbor(cat_keys::CATREPLAY, catreplay::prohibited())
            .moqt(scope()),
    );
    // verify_moqt reads catreplay, so it can't be declared not relevant
    let exempt = moq(strict()).not_relevant([cat_keys::CATREPLAY]);
    for result in [
        token.verify_claims(&exempt),
        token.check_well_formed(&exempt),
        decoded(TokenBuilder::new()).verify_claims(&exempt),
    ] {
        assert!(
            matches!(
                &result,
                Err(Error::InvalidOptions(m))
                    if m.starts_with("not_relevant lists catreplay, but verify_moqt reads it")
            ),
            "{result:?}"
        );
    }
    // The MoQ replay checks are as they were: catreplay 1 needs
    // verify_catreplay, and then a token seen on another connection is
    // refused
    let message = unverified(token.verify_claims(&moq(base())));
    assert!(message.starts_with("catreplay: under MoQ"), "{message}");
    unverified(token.verify_claims(&moq(strict())));
    token
        .verify_claims(
            &moq(strict())
                .verify_catreplay(true)
                .token_seen_before(false),
        )
        .unwrap();
    assert!(matches!(
        token.verify_claims(&moq(strict()).verify_catreplay(true).token_seen_before(true)),
        Err(Error::ReplayViolation(_))
    ));
    // Without MoQ nothing else reads it, so it can be
    let plain = with(cat_keys::CATREPLAY, catreplay::prohibited());
    plain
        .verify_claims(&strict().not_relevant([cat_keys::CATREPLAY]))
        .unwrap();
}
