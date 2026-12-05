//! Tests for MoQ Transport claims (draft-ietf-moq-c4m-02)

use crate::{
    catdpop,
    claims::{Claims, RegisteredClaims},
    constants::{cat_keys, cnf_methods, cwt_keys, moqt_keys},
    header::{Algorithm, CborValue, Header, MapKey, VerifyingKey},
    moqt::{
        BinMatch, MoqtAction, MoqtClaim, MoqtClaimLabels, MoqtRequest, MoqtRevalidation, MoqtScope,
        MoqtTarget,
    },
    token::{Token, TokenBuilder, VerificationOptions},
    utils::current_timestamp,
    Error,
};
use ct_codecs::{Base64, Base64UrlSafeNoPadding, Decoder, Encoder, Hex};
use std::collections::BTreeMap;

use MoqtAction::*;

const KEY: &[u8] = b"moqt-test-key";

/// SHA-256, via the crate's existing `hmac-sha256` dependency
fn sha256(data: &[u8]) -> [u8; 32] {
    hmac_sha256::Hash::hash(data)
}

// Same demo ES256 key pair as `src/tests.rs`; DO NOT USE IN PRODUCTION.
const ES256_PRIVATE_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7BOlgwBOMKscTUCaG3RmlSCgUznDdxMn+9Pvoqp4pUOhRANCAARWMcvR3DnF1U15IvgcOyAxr3pJPfOHcF7ESuY+H+ya3LCH03PC1d99/XgN1ldF+wmMxVhY0w9iop10N6tNZDTg";
const ES256_PUBLIC_KEY_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVjHL0dw5xdVNeSL4HDsgMa96ST3zh3BexErmPh/smtywh9NzwtXfff14DdZXRfsJjMVYWNMPYqKddDerTWQ04A==";

fn b(s: &str) -> CborValue {
    CborValue::Bytes(s.as_bytes().to_vec())
}

fn ints(v: &[i64]) -> CborValue {
    CborValue::Array(v.iter().map(|i| CborValue::Integer(*i)).collect())
}

fn arr(v: Vec<CborValue>) -> CborValue {
    CborValue::Array(v)
}

/// A moqt claim value: `{0: [scopes...]}`
fn moqt_map(scopes: Vec<CborValue>) -> CborValue {
    map(vec![(0, arr(scopes))])
}

fn map(entries: Vec<(i32, CborValue)>) -> CborValue {
    CborValue::map(entries.into_iter().collect::<BTreeMap<_, _>>())
}

fn track(action: MoqtAction, ns: &[&str], name: &str) -> MoqtRequest {
    MoqtRequest::track(action, ns.iter().copied(), name)
}

/// Build an untagged, unsigned COSE_Mac0-shaped token around a raw payload so
/// draft payload vectors can be decoded with `Token::from_bytes`.
fn token_from_payload(payload: &[u8]) -> Token {
    let mut bytes = vec![0x84, 0x43, 0xa1, 0x01, 0x05, 0xa0];
    match payload.len() {
        n if n < 24 => bytes.push(0x40 | n as u8),
        n if n < 256 => bytes.extend([0x58, n as u8]),
        n => bytes.extend([0x59, (n >> 8) as u8, n as u8]),
    }
    bytes.extend_from_slice(payload);
    bytes.push(0x40);
    Token::from_bytes(&bytes).expect("valid token structure")
}

fn signed(builder: TokenBuilder) -> Token {
    let token = builder
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(
            RegisteredClaims::new()
                .with_issuer("issuer")
                .with_audience("relay.example.com")
                .with_expiration(current_timestamp() + 3600),
        )
        .sign(KEY)
        .expect("sign");
    let decoded = Token::from_bytes(&token.to_bytes().expect("encode")).expect("decode");
    decoded
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .expect("verify");
    decoded
}

fn options(request: MoqtRequest) -> VerificationOptions {
    VerificationOptions::new()
        .expected_audience("relay.example.com")
        .verify_moqt(true)
        .moqt_request(request)
}

#[test]
fn test_moqt_action_codes_round_trip() {
    for code in 1..=9 {
        let action = MoqtAction::from_code(code).expect("known action");
        assert_eq!(action.code(), code);
    }
    assert_eq!(MoqtAction::from_code(1), Some(Setup));
    assert_eq!(MoqtAction::from_code(9), Some(SubscribeTracks));
    // Draft -01's CLIENT_SETUP code is unassigned in -02
    assert_eq!(MoqtAction::from_code(0), None);
    assert_eq!(MoqtAction::from_code(10), None);
    assert_eq!(MoqtAction::from_code(-1), None);
}

/// The action list most draft -02 §2.1.2 examples use: [2, 3, 6, 7]
const EXAMPLE_ACTIONS: [MoqtAction; 4] = [PublishNamespace, SubscribeNamespace, Publish, Fetch];

/// One Full Track Name from a draft -02 §2.1.2 example, as (namespace, track,
/// expected for the example's track actions, expected for its namespace
/// actions). Namespace actions carry no track name, so a case the example
/// prohibits only because of its track is still permitted for them.
type ExampleCase = (&'static [&'static str], &'static str, bool, bool);

/// Check every case of a §2.1.2 example against each action the example
/// lists. Actions it doesn't list are denied even where the names match.
fn check_example(claim: &MoqtClaim, actions: &[MoqtAction], cases: &[ExampleCase]) {
    for (ns, name, track_expected, ns_expected) in cases {
        for code in 1..=9 {
            let action = MoqtAction::from_code(code).unwrap();
            let listed = actions.contains(&action);
            let (request, expected) = match action.target() {
                MoqtTarget::Track => (track(action, ns, name), listed && *track_expected),
                MoqtTarget::Namespace => (
                    MoqtRequest::namespace(action, ns.iter().copied()),
                    listed && *ns_expected,
                ),
                MoqtTarget::Session => (MoqtRequest::session(action), listed),
            };
            assert_eq!(
                claim.permits(&request),
                expected,
                "{request} (case {ns:?} {name:?})"
            );
        }
    }
}

#[test]
fn test_moqt_exact_namespace_with_trailing_nil() {
    // §2.1.2 "Allow with an exact match":
    // [[2,3,6,7], ['example','com',nil], '/bob']
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![
        ints(&[2, 3, 6, 7]),
        arr(vec![b("example"), b("com"), CborValue::Null]),
        b("/bob"),
    ])]))
    .unwrap();

    check_example(
        &claim,
        &EXAMPLE_ACTIONS,
        &[
            // Permits
            (&["example", "com"], "/bob", true, true),
            // Prohibits
            (&["example", "com"], "", false, true),
            (&["example", "com"], "/bob/123", false, true),
            (&["example", "com"], "/alice", false, true),
            (&["example", "com"], "/bob/logs", false, true),
            (&["alternate", "example", "com"], "/bob", false, false),
            (&["12345"], "", false, false),
            (&["example"], "com/bob", false, false),
            (&["example", "com", "/bob"], "", false, false),
            (&["example", "com", ""], "/bob", false, false),
        ],
    );

    let built = MoqtClaim::new(vec![MoqtScope::new(EXAMPLE_ACTIONS)
        .namespace_exact("example")
        .namespace_exact("com")
        .namespace_end()
        .track_exact("/bob")]);
    assert_eq!(built, claim);
    assert_eq!(MoqtClaim::from_cbor(&built.to_cbor()).unwrap(), claim);
}

#[test]
fn test_moqt_track_prefix() {
    // §2.1.2 "Allow with a prefix match":
    // [[2,3,6,7], ['example','com',nil], [1,'/bob']]
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![
        ints(&[2, 3, 6, 7]),
        arr(vec![b("example"), b("com"), CborValue::Null]),
        arr(vec![CborValue::Integer(1), b("/bob")]),
    ])]))
    .unwrap();

    check_example(
        &claim,
        &EXAMPLE_ACTIONS,
        &[
            // Permits
            (&["example", "com"], "/bob", true, true),
            (&["example", "com"], "/bob/123", true, true),
            (&["example", "com"], "/bob/logs", true, true),
            // Prohibits
            (&["example", "com"], "", false, true),
            (&["example", "com"], "/alice", false, true),
            (&["alternate", "example", "com"], "/bob", false, false),
            (&["12345"], "", false, false),
            (&["example"], "com/bob", false, false),
        ],
    );

    let built = MoqtClaim::new(vec![MoqtScope::new(EXAMPLE_ACTIONS)
        .namespace_exact("example")
        .namespace_exact("com")
        .namespace_end()
        .track_prefix("/bob")]);
    assert_eq!(built, claim);
}

#[test]
fn test_moqt_namespace_prefix_without_track() {
    // §2.1.2 "Allow namespaces starting with ['example','com'] with any track
    // name": [[2,3,6,7], ['example','com']]
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![
        ints(&[2, 3, 6, 7]),
        arr(vec![b("example"), b("com")]),
    ])]))
    .unwrap();

    check_example(
        &claim,
        &EXAMPLE_ACTIONS,
        &[
            // Permits
            (&["example", "com"], "/bob", true, true),
            (&["example", "com", ""], "/bob", true, true),
            (&["example", "com", "bob"], "/bob", true, true),
            (&["example", "com"], "", true, true),
            (&["example", "com"], "/bob/123", true, true),
            (&["example", "com"], "/alice", true, true),
            (&["example", "com"], "/bob/logs", true, true),
            (&["example", "com", "/bob"], "", true, true),
            // Prohibits
            (&["alternate", "example", "com"], "/bob", false, false),
            (&["12345"], "", false, false),
            (&["example"], "com/bob", false, false),
        ],
    );
}

#[test]
fn test_moqt_per_field_prefix_is_case_sensitive() {
    // §2.1.2 "Allow with a prefix match on an individual namespace element":
    // [[2,3,6,7], ['example', [1,'user-'], nil], '/data']
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![
        ints(&[2, 3, 6, 7]),
        arr(vec![
            b("example"),
            arr(vec![CborValue::Integer(1), b("user-")]),
            CborValue::Null,
        ]),
        b("/data"),
    ])]))
    .unwrap();

    check_example(
        &claim,
        &EXAMPLE_ACTIONS,
        &[
            // Permits
            (&["example", "user-alice"], "/data", true, true),
            (&["example", "user-bob"], "/data", true, true),
            (&["example", "user-"], "/data", true, true),
            // Prohibits
            (&["example", "alice"], "/data", false, false),
            (&["example", "user-alice", "extra"], "/data", false, false),
            (&["example", "USER-alice"], "/data", false, false),
            (&["example"], "/data", false, false),
        ],
    );

    let built = MoqtClaim::new(vec![MoqtScope::new(EXAMPLE_ACTIONS)
        .namespace_exact("example")
        .namespace_prefix("user-")
        .namespace_end()
        .track_exact("/data")]);
    assert_eq!(built, claim);
}

#[test]
fn test_moqt_track_suffix() {
    // §2.1.2 "Allow with a suffix match on track name":
    // [[6], ['example','com',nil], [2,'.json']]
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![
        ints(&[6]),
        arr(vec![b("example"), b("com"), CborValue::Null]),
        arr(vec![CborValue::Integer(2), b(".json")]),
    ])]))
    .unwrap();

    // PUBLISH is the only listed action, so the namespace column is unused
    check_example(
        &claim,
        &[Publish],
        &[
            // Permits
            (&["example", "com"], "data.json", true, false),
            (&["example", "com"], "/api/response.json", true, false),
            (&["example", "com"], ".json", true, false),
            // Prohibits
            (&["example", "com"], "data.xml", false, false),
            (&["example", "com"], "json", false, false),
            (&["example", "com"], "data.JSON", false, false),
            (&["example", "com"], "data.json.bak", false, false),
        ],
    );

    let built = MoqtClaim::new(vec![MoqtScope::new([Publish])
        .namespace_exact("example")
        .namespace_exact("com")
        .namespace_end()
        .track_suffix(".json")]);
    assert_eq!(built, claim);
}

#[test]
fn test_moqt_draft02_multiple_publish_scopes() {
    // §2.1.3.1: two PUBLISH scopes; evaluation stops at the first that
    // permits. The draft's prose dates the exp as 2025-05-02T21:57:24Z, which
    // is 1746223044; 1750000000 is 2025-06-15T15:06:40Z. Either way it's past.
    let moqt = moqt_map(vec![
        arr(vec![
            ints(&[6]),
            arr(vec![b("example"), b("com"), CborValue::Null]),
            arr(vec![CborValue::Integer(1), b("/bob")]),
        ]),
        arr(vec![
            ints(&[6]),
            arr(vec![b("example"), b("com"), CborValue::Null]),
            b("/logs/12345/bob"),
        ]),
    ]);
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_expiration(1_750_000_000))
        .custom_cbor(moqt_keys::MOQT, moqt)
        .sign(KEY)
        .unwrap();
    let token = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    let claim = token.moqt_claim().unwrap().expect("moqt claim");
    let [first, second] = claim.scopes() else {
        panic!("expected two scopes");
    };

    let bob = || track(Publish, &["example", "com"], "/bob/123");
    let logs = || track(Publish, &["example", "com"], "/logs/12345/bob");
    let empty = || track(Publish, &["example", "com"], "");
    // /bob/123 succeeds on scope 1
    assert!(first.permits(&bob()));
    assert!(!second.permits(&bob()));
    // /logs/12345/bob fails scope 1, then succeeds on scope 2
    assert!(!first.permits(&logs()));
    assert!(second.permits(&logs()));
    // '' fails both
    assert!(!first.permits(&empty()));
    assert!(!second.permits(&empty()));

    let at = |request| {
        VerificationOptions::new()
            .verify_exp(false)
            .verify_moqt(true)
            .moqt_request(request)
    };
    assert!(token.verify_claims(&at(bob())).is_ok());
    assert!(token.verify_claims(&at(logs())).is_ok());
    assert!(matches!(
        token.verify_claims(&at(empty())),
        Err(Error::MoqtNotAuthorized(_))
    ));
    assert!(matches!(
        token.verify_claims(&at(bob()).verify_exp(true)),
        Err(Error::Expired)
    ));
}

#[test]
fn test_moqt_track_without_namespace_encodes_any_first_field() {
    let scope = MoqtScope::new([Subscribe]).track_exact("video");
    let claim = MoqtClaim::new(vec![scope]);
    let parsed = MoqtClaim::from_cbor(&claim.to_cbor()).unwrap();

    assert_eq!(
        parsed.scopes()[0].namespace_matches(),
        &[BinMatch::Prefix(Vec::new())]
    );
    assert!(parsed.permits(&track(Subscribe, &["any"], "video")));
    assert!(!parsed.permits(&track(Subscribe, &["any"], "audio")));

    // The in-memory scope behaves like the encoded one, including for an
    // empty namespace, which the encoded `[[1, h'']]` never matches
    for c in [&claim, &parsed] {
        assert!(c.permits(&track(Subscribe, &["any"], "video")));
        assert!(!c.permits(&track(Subscribe, &[], "video")));
        assert!(!c.scopes()[0].matches_name::<&[u8]>(&[], None));
    }
}

#[test]
fn test_moqt_any_scope_may_permit() {
    let claim = MoqtClaim::new(vec![
        MoqtScope::new([Subscribe]).namespace_exact("a"),
        MoqtScope::new([Publish]).namespace_exact("b"),
    ]);

    assert!(claim.permits(&track(Subscribe, &["a"], "t")));
    assert!(claim.permits(&track(Publish, &["b"], "t")));
    assert!(!claim.permits(&track(Publish, &["a"], "t")));
    assert!(!claim.permits(&track(Subscribe, &["b"], "t")));
}

#[test]
fn test_moqt_unknown_action_codes_never_match() {
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![ints(&[99])])])).unwrap();
    assert_eq!(claim.scopes()[0].action_codes(), &[99]);
    for code in 1..=9 {
        let action = MoqtAction::from_code(code).unwrap();
        assert!(!claim.permits(&track(action, &["a"], "t")));
    }
}

#[test]
fn test_moqt_role_publisher() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([PublishNamespace, Publish])
        .namespace_exact("example.com")
        .namespace_exact("alice")
        .track_prefix("video-")]);

    // Namespace actions ignore the track match
    assert!(claim.permits(&MoqtRequest::namespace(
        PublishNamespace,
        ["example.com", "alice"]
    )));
    assert!(claim.permits(&track(Publish, &["example.com", "alice"], "video-hd")));
    assert!(!claim.permits(&track(Publish, &["example.com", "alice"], "audio")));
    assert!(!claim.permits(&track(Publish, &["example.com", "bob"], "video-hd")));
    assert!(!claim.permits(&track(Subscribe, &["example.com", "alice"], "video-hd")));
    assert!(!claim.permits(&MoqtRequest::session(Setup)));
}

#[test]
fn test_moqt_role_subscriber() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([
        Setup,
        Subscribe,
        Fetch,
        TrackStatus,
        RequestUpdate,
    ])
    .namespace_exact("example.com")
    .namespace_exact("alice")]);

    // Session actions ignore namespace and track matches
    assert!(claim.permits(&MoqtRequest::session(Setup)));
    for action in [Subscribe, Fetch, TrackStatus, RequestUpdate] {
        assert!(claim.permits(&track(action, &["example.com", "alice"], "video")));
    }
    assert!(!claim.permits(&MoqtRequest::namespace(
        PublishNamespace,
        ["example.com", "alice"]
    )));
    assert!(!claim.permits(&track(Publish, &["example.com", "alice"], "video")));
}

#[test]
fn test_moqt_namespace_request_shorter_than_scope_is_denied() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([SubscribeNamespace])
        .namespace_exact("example.com")
        .namespace_exact("alice")]);

    assert!(claim.permits(&MoqtRequest::namespace(
        SubscribeNamespace,
        ["example.com", "alice"]
    )));
    assert!(!claim.permits(&MoqtRequest::namespace(SubscribeNamespace, ["example.com"])));
}

#[test]
fn test_moqt_track_action_without_track_is_denied() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([Subscribe])]);
    assert!(claim.permits(&track(Subscribe, &["a"], "t")));
    assert!(!claim.permits(&MoqtRequest::namespace(Subscribe, ["a"])));
}

#[test]
fn test_moqt_malformed_claims_are_rejected() {
    let scope = || arr(vec![ints(&[4])]);
    let malformed = [
        ("not a map", CborValue::Integer(1)),
        ("draft-01 bare array", arr(vec![scope()])),
        ("missing scopes key", map(vec![])),
        ("scopes not an array", map(vec![(0, scope())])),
        (
            "unknown map key",
            map(vec![(0, arr(vec![scope()])), (1, CborValue::Integer(0))]),
        ),
        ("no scopes", moqt_map(vec![])),
        ("empty scope", moqt_map(vec![arr(vec![])])),
        ("empty actions", moqt_map(vec![arr(vec![ints(&[])])])),
        (
            "non-int action",
            moqt_map(vec![arr(vec![arr(vec![CborValue::Text("4".into())])])]),
        ),
        (
            "too many elements",
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![b("a")]),
                b("t"),
                b("x"),
            ])]),
        ),
        (
            "empty namespace",
            moqt_map(vec![arr(vec![ints(&[4]), arr(vec![])])]),
        ),
        (
            "nil not last",
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![CborValue::Null, b("a")]),
            ])]),
        ),
        (
            "unknown match type",
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![arr(vec![CborValue::Integer(3), b("a")])]),
            ])]),
        ),
        (
            "map-form exact match",
            // draft -02 §2.1.2 uses `{ /exact/ 0: 'example.com' }` in one
            // example, but the CDDL only allows a bare bstr
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![map(vec![(0, b("a"))])]),
            ])]),
        ),
        (
            "text instead of bytes",
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![CborValue::Text("a".into())]),
            ])]),
        ),
        (
            "nil track",
            moqt_map(vec![arr(vec![
                ints(&[4]),
                arr(vec![b("a")]),
                CborValue::Null,
            ])]),
        ),
    ];

    for (name, value) in malformed {
        assert!(
            matches!(
                MoqtClaim::from_cbor(&value),
                Err(Error::MalformedClaim { claim, .. }) if claim == "moqt"
            ),
            "{name} should be rejected"
        );

        let token = signed(TokenBuilder::new().custom_cbor(moqt_keys::MOQT, value));
        let result = token.verify_claims(&options(track(Subscribe, &["a"], "t")));
        assert!(
            matches!(result, Err(Error::MalformedClaim { claim, .. }) if claim == "moqt"),
            "{name} should fail verification"
        );
    }
}

#[test]
fn test_moqt_verify_claims_round_trip() {
    let token = signed(
        TokenBuilder::new().moqt(MoqtClaim::new(vec![MoqtScope::new([Subscribe])
            .namespace_exact("example.com")
            .namespace_exact("alice")
            .track_prefix("video-")])),
    );

    assert!(token
        .verify_claims(&options(track(
            Subscribe,
            &["example.com", "alice"],
            "video-hd"
        )))
        .is_ok());
    assert!(matches!(
        token.verify_claims(&options(track(
            Subscribe,
            &["example.com", "bob"],
            "video-hd"
        ))),
        Err(Error::MoqtNotAuthorized(_))
    ));
    assert!(matches!(
        token.verify_claims(&options(track(
            Publish,
            &["example.com", "alice"],
            "video-hd"
        ))),
        Err(Error::MoqtNotAuthorized(_))
    ));
}

#[test]
fn test_moqt_session_token_rechecked_per_action() {
    // A relay keeps the token from SETUP and re-checks later actions,
    // such as REQUEST_UPDATE, which carry no token of their own.
    let token = signed(TokenBuilder::new().moqt(MoqtClaim::new(vec![
        MoqtScope::new([Setup, Subscribe, RequestUpdate]).namespace_exact("live"),
    ])));

    let claim = token.moqt_claim().unwrap().expect("moqt claim");
    assert!(claim.permits(&MoqtRequest::session(Setup)));
    assert!(claim.permits(&track(Subscribe, &["live"], "cam1")));
    assert!(claim.permits(&track(RequestUpdate, &["live"], "cam1")));
    assert!(!claim.permits(&track(Fetch, &["live"], "cam1")));

    assert!(token
        .verify_claims(&options(track(RequestUpdate, &["live"], "cam1")))
        .is_ok());
}

#[test]
fn test_moqt_absent_claim_is_denied() {
    // draft-ietf-moq-c4m §2: once a token is presented, all actions are
    // blocked unless explicitly enabled.
    let token = signed(TokenBuilder::new());
    for request in [
        MoqtRequest::session(Setup),
        MoqtRequest::namespace(SubscribeNamespace, ["a"]),
        track(Subscribe, &["a"], "t"),
    ] {
        assert!(matches!(
            token.verify_claims(&options(request)),
            Err(Error::MoqtNotAuthorized(_))
        ));
    }

    // Without verify_moqt, MoQ claims are not checked at all
    let plain = VerificationOptions::new().expected_audience("relay.example.com");
    assert!(token.verify_claims(&plain).is_ok());
}

#[test]
fn test_moqt_verify_requires_request() {
    let token = signed(TokenBuilder::new());
    let options = VerificationOptions::new()
        .expected_audience("relay.example.com")
        .verify_moqt(true);
    assert!(matches!(
        token.verify_claims(&options),
        Err(Error::UnverifiedClaim(m)) if m.contains("No MoQ request")
    ));
}

#[test]
fn test_moqt_reval_handling() {
    let scope = || MoqtClaim::new(vec![MoqtScope::new([Subscribe])]);
    let request = || track(Subscribe, &["a"], "t");

    let token = signed(TokenBuilder::new().moqt(scope()).moqt_reval(300));
    assert_eq!(token.moqt_reval().unwrap(), Some(300.0));

    // Default: this recipient cannot revalidate, so it must reject
    assert!(matches!(
        token.verify_claims(&options(request())),
        Err(Error::MoqtRevalidationUnsupported(_))
    ));
    assert!(token
        .verify_claims(&options(request()).moqt_revalidation(MoqtRevalidation::MinInterval(60)))
        .is_ok());
    assert!(matches!(
        token.verify_claims(
            &options(request()).moqt_revalidation(MoqtRevalidation::MinInterval(600))
        ),
        Err(Error::MoqtRevalidationUnsupported(_))
    ));

    // 0 means "do not revalidate" and is accepted by any recipient
    let token = signed(TokenBuilder::new().moqt(scope()).moqt_reval(0));
    assert_eq!(token.moqt_reval().unwrap(), None);
    assert!(token.verify_claims(&options(request())).is_ok());

    let token = signed(
        TokenBuilder::new()
            .moqt(scope())
            .custom_cbor(moqt_keys::MOQT_REVAL, CborValue::Integer(-1)),
    );
    assert!(matches!(
        token.verify_claims(&options(request())),
        Err(Error::MalformedClaim { claim, .. }) if claim == "moqt-reval"
    ));
}

/// HMAC key from draft -02 Appendix A.1: bytes 0x00..=0x1f
fn draft_hmac_key() -> Vec<u8> {
    (0u8..32).collect()
}

/// One draft -02 Appendix A.5 vector: a COSE_Mac0 token plus its
/// authorization tests as (action, namespace, track, expected)
struct ScopeVector {
    id: &'static str,
    /// The moqt claim value, as it appears in the vector's payload
    moqt_hex: &'static str,
    cose_hex: &'static str,
    tests: &'static [(i64, &'static [&'static str], &'static str, bool)],
}

const SCOPE_VECTORS: &[ScopeVector] = &[
    ScopeVector {
        id: "moqt_publisher_exact",
        moqt_hex: "a1008183820206824b6578616d706c652e636f6d45616c696365820146766964656f2d",
        cose_hex: "d18448a201051063434154a0584aa301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008183820206824b6578616d706c652e636f6d45616c696365820146766964656f2d5820467c57ade72d6be629b745ef33d6e28ec38ba1ca8bd3feb851f3832af94fe686",
        tests: &[
            (2, &["example.com", "alice"], "video-hd", true),
            (6, &["example.com", "alice"], "video-sd", true),
            (6, &["example.com", "alice"], "audio-main", false),
            (4, &["example.com", "alice"], "video-hd", false),
            (6, &["example.com", "bob"], "video-hd", false),
        ],
    },
    ScopeVector {
        id: "moqt_subscriber_prefix",
        moqt_hex: "a10081828303040781820152636f6e666572656e63652e6578616d706c65",
        cose_hex: "d18448a201051063434154a05845a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a10081828303040781820152636f6e666572656e63652e6578616d706c655820e0502202b8c01d5ab61508cd19b7dd943b287be0f26c3d37c12e583ca87a937b",
        tests: &[
            (4, &["conference.example.room1"], "audio", true),
            (7, &["conference.example.room2"], "video", true),
            (4, &["other.domain"], "audio", false),
            (6, &["conference.example.room1"], "audio", false),
        ],
    },
    ScopeVector {
        id: "moqt_multi_scope",
        moqt_hex: "a1008282820206824c6c6976652e6578616d706c654873747564696f2d61828204078182014c6c6976652e6578616d706c65",
        cose_hex: "d18448a201051063434154a05861a401781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008282820206824c6c6976652e6578616d706c654873747564696f2d61828204078182014c6c6976652e6578616d706c653a0001000119012c5820f1080af59a719fbcb7a036aa6f9714f52ada467b8c1677c87ade0fcfccaaf50f",
        tests: &[
            (6, &["live.example", "studio-a"], "cam1", true),
            (4, &["live.example.studio-b"], "cam1", true),
            (6, &["live.example", "studio-b"], "cam1", false),
            (2, &["other.example", "studio-a"], "", false),
        ],
    },
    ScopeVector {
        id: "moqt_admin_wildcard",
        moqt_hex: "a100818189000102030405060708",
        cose_hex: "d18448a201051063434154a05835a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008181890001020304050607085820172ebe07f227a41c319684ef916fdbf142d391fac6902e38bcdcfb3966b46a50",
        // The vector also expects action 0 to pass, but -02 Table 1 leaves 0
        // unassigned (it was CLIENT_SETUP in -01). That case is checked
        // separately in test_moqt_draft02_admin_vector_action_zero.
        tests: &[
            (6, &["any.namespace"], "any-track", true),
            (8, &["any.namespace"], "status", true),
        ],
    },
    ScopeVector {
        id: "moqt_suffix_match",
        moqt_hex: "a100818381048182024c2e6578616d706c652e636f6d8202462d617564696f",
        cose_hex: "d18448a201051063434154a05846a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a100818381048182024c2e6578616d706c652e636f6d8202462d617564696f5820602c1ceb2729485a2b5eb09249e254a41d42abd0b63b2846fd677d7fbf593920",
        tests: &[
            (4, &["cdn.example.com"], "stream1-audio", true),
            (4, &["cdn.example.com"], "stream1-video", false),
            (4, &["cdn.other.org"], "stream1-audio", false),
        ],
    },
];

/// Build the request a relay would check for `action`, using only the parts
/// of the Full Track Name that the action carries
fn request_for(action: MoqtAction, ns: &[&str], name: &str) -> MoqtRequest {
    match action.target() {
        crate::moqt::MoqtTarget::Session => MoqtRequest::session(action),
        crate::moqt::MoqtTarget::Namespace => MoqtRequest::namespace(action, ns.iter().copied()),
        crate::moqt::MoqtTarget::Track => track(action, ns, name),
    }
}

fn decode_draft_vector(cose_hex: &str) -> Token {
    let bytes = Hex::decode_to_vec(cose_hex, None).unwrap();
    let token = Token::from_bytes(&bytes).expect("decode draft vector");
    token
        .verify_with_key(VerifyingKey::HmacSha256(&draft_hmac_key()))
        .expect("draft vector MAC verifies");
    token
}

#[test]
fn test_moqt_draft02_scope_vectors() {
    for vector in SCOPE_VECTORS {
        let token = decode_draft_vector(vector.cose_hex);
        let claim = token
            .moqt_claim()
            .unwrap()
            .unwrap_or_else(|| panic!("{}: moqt claim", vector.id));

        for (code, ns, name, expected) in vector.tests {
            let action = MoqtAction::from_code(*code).expect("known action");
            let request = request_for(action, ns, name);
            assert_eq!(
                claim.permits(&request),
                *expected,
                "{}: {request}",
                vector.id
            );

            // The full verify_claims path agrees. The vectors' exp is in the
            // past, so don't check it. multi_scope carries moqt-reval 300.
            let options = VerificationOptions::new()
                .verify_exp(false)
                .verify_moqt(true)
                .moqt_revalidation(MoqtRevalidation::MinInterval(60))
                .moqt_request(request.clone());
            assert_eq!(
                token.verify_claims(&options).is_ok(),
                *expected,
                "{}: verify_claims {request}",
                vector.id
            );
        }

        // Re-encoding the parsed claim reproduces the vector's bytes exactly
        let expected = Hex::decode_to_vec(format!("3a00010000{}", vector.moqt_hex), None).unwrap();
        let encoded = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .moqt(claim)
            .sign(KEY)
            .unwrap()
            .to_bytes()
            .unwrap();
        assert!(
            encoded
                .windows(expected.len())
                .any(|w| w == expected.as_slice()),
            "{}: re-encoded claim should match the vector",
            vector.id
        );
    }
}

#[test]
fn test_moqt_draft02_admin_vector_action_zero() {
    // The admin vector lists actions [0..=8] under draft -01 names
    // (ClientSetup, ServerSetup, ...) and expects action 0 to pass. In -02,
    // Table 1 is normative, and it leaves 0 unassigned and makes 1 SETUP. So
    // code 0 is kept as an unknown code that matches nothing, code 1 permits
    // SETUP, and SUBSCRIBE_TRACKS (9) is not granted.
    let token = decode_draft_vector(SCOPE_VECTORS[3].cose_hex);
    let claim = token.moqt_claim().unwrap().expect("moqt claim");
    assert_eq!(
        claim.scopes()[0].action_codes(),
        &[0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(MoqtAction::from_code(0), None);
    assert!(claim.permits(&MoqtRequest::session(Setup)));
    assert!(!claim.permits(&MoqtRequest::namespace(SubscribeTracks, ["any"])));
}

#[test]
fn test_moqt_draft02_catu_with_moqt_vector() {
    // cbor_catu_with_moqt (Appendix A.2): catu and moqt in one claim set
    let payload = Hex::decode_to_vec(
        "a2190138a201a1006b6578616d706c652e636f6d03a101652f766f642f\
         3a00010000a1008182820407824b6578616d706c652e636f6d43766f64",
        None,
    )
    .unwrap();
    let token = token_from_payload(&payload);
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&map(vec![
            (1, map(vec![(0, text("example.com"))])),
            (3, map(vec![(1, text("/vod/"))])),
        ]))
    );
    let claim = token.moqt_claim().unwrap().expect("moqt claim");
    assert_eq!(
        claim,
        MoqtClaim::new(vec![MoqtScope::new([Subscribe, Fetch])
            .namespace_exact("example.com")
            .namespace_exact("vod")])
    );
    assert!(claim.permits(&track(Subscribe, &["example.com", "vod"], "movie")));
    assert!(claim.permits(&track(Fetch, &["example.com", "vod", "x"], "movie")));
    assert!(!claim.permits(&track(Publish, &["example.com", "vod"], "movie")));
}

#[test]
fn test_moqt_reval_draft02_integer_vector() {
    // moqt_multi_scope carries -65538 /moqt-reval/: 300 as an integer
    let token = decode_draft_vector(SCOPE_VECTORS[2].cose_hex);
    assert_eq!(
        token.get_custom_claim(moqt_keys::MOQT_REVAL),
        Some(&CborValue::Integer(300))
    );
    assert_eq!(token.moqt_reval().unwrap(), Some(300.0));
}

#[test]
fn test_moqt_reval_half_float() {
    // moqt-reval is a CDDL `number`, so floats are valid too: {-65538: 300.0}
    // as a half-float
    let payload = Hex::decode_to_vec("a13a00010001f95cb0", None).unwrap();
    let token = token_from_payload(&payload);
    assert_eq!(
        token.get_custom_claim(moqt_keys::MOQT_REVAL),
        Some(&CborValue::Float(300.0))
    );
    assert_eq!(token.moqt_reval().unwrap(), Some(300.0));
}

#[test]
fn test_moqt_claim_encodes_as_map() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([Subscribe])]);
    assert_eq!(claim.to_cbor(), moqt_map(vec![arr(vec![ints(&[4])])]));
}

#[test]
fn test_moqt_draft01_array_form_is_rejected() {
    let legacy = arr(vec![arr(vec![ints(&[4])])]);
    match MoqtClaim::from_cbor(&legacy) {
        Err(Error::MalformedClaim { claim, reason }) if claim == "moqt" => {
            assert!(reason.contains("draft-ietf-moq-c4m-01"))
        }
        other => panic!("expected a malformed moqt claim, got {other:?}"),
    }
}

#[test]
fn test_moqt_subscribe_tracks_is_namespace_scoped() {
    let claim = MoqtClaim::new(vec![MoqtScope::new([SubscribeTracks])
        .namespace_exact("example.com")
        .namespace_exact("alice")
        .track_prefix("video-")]);

    assert_eq!(SubscribeTracks.target(), crate::moqt::MoqtTarget::Namespace);
    // The track match does not apply: SUBSCRIBE_TRACKS carries a namespace
    // prefix only
    assert!(claim.permits(&MoqtRequest::namespace(
        SubscribeTracks,
        ["example.com", "alice"]
    )));
    assert!(claim.permits(&MoqtRequest::namespace(
        SubscribeTracks,
        ["example.com", "alice", "room1"]
    )));
    // A shorter prefix would cover more than the scope grants
    assert!(!claim.permits(&MoqtRequest::namespace(SubscribeTracks, ["example.com"])));
    assert!(!claim.permits(&MoqtRequest::namespace(
        SubscribeNamespace,
        ["example.com", "alice"]
    )));
}

#[test]
fn test_moqt_catreplay_single_connection_requires_cti_exp_and_a_stated_binding() {
    let scope = || MoqtClaim::new(vec![MoqtScope::new([Subscribe])]);
    let request = || track(Subscribe, &["a"], "t");
    let build = |cti: bool, exp: bool| {
        let mut registered = RegisteredClaims::new().with_audience("relay.example.com");
        if cti {
            registered = registered.with_cti(b"token-1".to_vec());
        }
        if exp {
            registered = registered.with_expiration(current_timestamp() + 3600);
        }
        let token = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .registered_claims(registered)
            .custom_int(cat_keys::CATREPLAY, 1)
            .moqt(scope())
            .sign(KEY)
            .unwrap();
        Token::from_bytes(&token.to_bytes().unwrap()).unwrap()
    };

    // The relay must say whether the token was seen on another connection.
    assert!(matches!(
        build(true, true).verify_claims(&options(request())),
        Err(Error::UnverifiedClaim(m)) if m.starts_with("catreplay")
    ));
    let first_use = || {
        options(request())
            .verify_catreplay(true)
            .token_seen_before(false)
    };
    assert!(build(true, true).verify_claims(&first_use()).is_ok());
    for (cti, exp) in [(false, true), (true, false), (false, false)] {
        assert!(
            matches!(
                build(cti, exp).verify_claims(&first_use()),
                Err(Error::MalformedClaim { claim, .. }) if claim == "catreplay"
            ),
            "cti={cti} exp={exp} should be rejected"
        );
    }

    // Reuse on the same connection is allowed: the relay doesn't set
    // token_seen_before. On another connection it does, and the token is
    // rejected.
    let token = build(true, true);
    let replayed = options(request())
        .verify_catreplay(true)
        .token_seen_before(true);
    assert!(matches!(
        token.verify_claims(&replayed),
        Err(Error::ReplayViolation(_))
    ));
}

#[test]
fn test_moqt_catreplay_other_values_allow_reuse() {
    // §3: catreplay absent or 0 applies no replay protection, and 2 is
    // implementation-defined (this library accepts it and leaves any logging
    // to the caller). Neither needs cti, and a token already seen on another
    // connection is still accepted.
    let scope = || MoqtClaim::new(vec![MoqtScope::new([Subscribe])]);
    let replayed = |token: Token| {
        token.verify_claims(
            &options(track(Subscribe, &["a"], "t"))
                .verify_catreplay(true)
                .token_seen_before(true),
        )
    };

    assert!(replayed(signed(TokenBuilder::new().moqt(scope()))).is_ok());
    for value in [0, 2] {
        let token = signed(
            TokenBuilder::new()
                .moqt(scope())
                .custom_int(cat_keys::CATREPLAY, value),
        );
        assert!(replayed(token).is_ok(), "catreplay {value}");
    }
}

#[test]
fn test_moqt_cnf_requires_dpop_confirmation() {
    let cnf = map(vec![(cnf_methods::CKT, CborValue::Bytes(vec![0x75; 32]))]);
    let token = signed(
        TokenBuilder::new()
            .moqt(MoqtClaim::new(vec![MoqtScope::new([Subscribe])]))
            .custom_cbor(cwt_keys::CNF, cnf),
    );
    let request = || track(Subscribe, &["a"], "t");

    assert!(matches!(
        token.verify_claims(&options(request())),
        Err(Error::MoqtDpopRequired(_))
    ));
    assert!(token
        .verify_claims(&options(request()).dpop_verified(true))
        .is_ok());
    // Confirming DPoP does not bypass the scope check
    assert!(matches!(
        token.verify_claims(&options(track(Publish, &["a"], "t")).dpop_verified(true)),
        Err(Error::MoqtNotAuthorized(_))
    ));
}

/// Appendix A.1 ES256 key pair (the RFC 6979 A.2.5 P-256 test key)
const DRAFT_ES256_D: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
const DRAFT_ES256_X: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
const DRAFT_ES256_Y: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

fn hex(s: &str) -> Vec<u8> {
    Hex::decode_to_vec(s, None).unwrap()
}

/// The Appendix A.1 public key as SPKI DER
fn draft_es256_spki() -> Vec<u8> {
    hex(&format!(
        "3059301306072a8648ce3d020106082a8648ce3d03010703420004{DRAFT_ES256_X}{DRAFT_ES256_Y}"
    ))
}

/// The Appendix A.1 private key as PKCS#8 DER (no embedded public key)
fn draft_es256_pkcs8() -> Vec<u8> {
    hex(&format!(
        "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420{DRAFT_ES256_D}"
    ))
}

#[test]
fn test_moqt_draft02_dpop_example_token() {
    // §4.2.1: SUBSCRIBE and FETCH on ('cdn', 'example.com') for tracks
    // starting with '/sports/', bound to the client's key by cnf/ckt
    let ckt = hex("750ca40795ab23e51a75dc76fa12c052f6f6c57ba8a732337b91f096592b6ef6");

    // The ckt is the COSE Key Thumbprint (RFC 9679) of the Appendix A.1 key
    let mut cose_key = hex("a401022001215820");
    cose_key.extend(hex(DRAFT_ES256_X));
    cose_key.extend(hex("225820"));
    cose_key.extend(hex(DRAFT_ES256_Y));
    assert_eq!(sha256(&cose_key).as_slice(), ckt.as_slice());

    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_expiration(1_750_000_000))
        .custom_cbor(
            cwt_keys::CNF,
            map(vec![(cnf_methods::CKT, CborValue::Bytes(ckt))]),
        )
        .custom_cbor(
            cat_keys::CATDPOP,
            map(vec![
                (catdpop::WINDOW, CborValue::Integer(300)),
                (catdpop::JTI, CborValue::Integer(1)),
            ]),
        )
        .custom_cbor(
            moqt_keys::MOQT,
            moqt_map(vec![arr(vec![
                ints(&[4, 7]),
                arr(vec![b("cdn"), b("example.com"), CborValue::Null]),
                arr(vec![CborValue::Integer(1), b("/sports/")]),
            ])]),
        )
        .sign(KEY)
        .unwrap();
    let token = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();

    // The example's exp is in the past, so it isn't checked here
    let at = |request| {
        VerificationOptions::new()
            .verify_exp(false)
            .verify_moqt(true)
            .moqt_request(request)
    };
    let live = || track(Subscribe, &["cdn", "example.com"], "/sports/live");

    assert!(matches!(
        token.verify_claims(&at(live())),
        Err(Error::MoqtDpopRequired(_))
    ));
    let proven = |request| at(request).dpop_verified(true);
    assert!(token.verify_claims(&proven(live())).is_ok());
    assert!(token
        .verify_claims(&proven(track(
            Fetch,
            &["cdn", "example.com"],
            "/sports/archive"
        )))
        .is_ok());

    for denied in [
        // nil pins the namespace to exactly two fields
        track(Subscribe, &["cdn", "example.com", "eu"], "/sports/live"),
        track(Subscribe, &["cdn", "example.com"], "/news/live"),
        track(Publish, &["cdn", "example.com"], "/sports/live"),
    ] {
        assert!(
            matches!(
                token.verify_claims(&proven(denied.clone())),
                Err(Error::MoqtNotAuthorized(_))
            ),
            "{denied}"
        );
    }
}

#[test]
fn test_float_encoding_uses_shortest_width() {
    let cases: [(f64, &str); 4] = [
        (300.0, "f95cb0"),
        (1.5, "f93e00"),
        (100000.0, "fa47c35000"),
        (1.1, "fb3ff199999999999a"),
    ];

    for (value, expected_hex) in cases {
        let token = signed(TokenBuilder::new().custom_cbor(900, CborValue::Float(value)));
        assert_eq!(
            token.get_custom_claim(900),
            Some(&CborValue::Float(value)),
            "{value} should round-trip"
        );

        let fresh = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(900, CborValue::Float(value))
            .sign(KEY)
            .unwrap();
        let bytes = fresh.to_bytes().unwrap();
        let expected = Hex::decode_to_vec(expected_hex, None).unwrap();
        assert!(
            bytes
                .windows(expected.len())
                .any(|w| w == expected.as_slice()),
            "{value} should encode as {expected_hex}"
        );
    }
}

#[test]
fn test_moqt_es256_publisher_validates_with_public_key() {
    let private_key = Base64::decode_to_vec(ES256_PRIVATE_KEY_B64, None).unwrap();
    let public_key = Base64::decode_to_vec(ES256_PUBLIC_KEY_B64, None).unwrap();

    let token = TokenBuilder::new()
        .algorithm(Algorithm::Es256)
        .registered_claims(
            RegisteredClaims::new()
                .with_audience("publisher.example.com")
                .with_expiration(current_timestamp() + 3600),
        )
        .moqt(MoqtClaim::new(vec![MoqtScope::new([Subscribe])
            .namespace_exact("example.com")
            .namespace_exact("alice")]))
        .sign(&private_key)
        .unwrap();

    // The publisher only holds the issuer's public key.
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    decoded
        .verify_with_key(VerifyingKey::Es256(&public_key))
        .unwrap();

    let options = VerificationOptions::new()
        .expected_audience("publisher.example.com")
        .require_aud(true)
        .verify_moqt(true);
    assert!(decoded
        .verify_claims(&options.clone().moqt_request(track(
            Subscribe,
            &["example.com", "alice"],
            "video"
        )))
        .is_ok());
    assert!(matches!(
        decoded.verify_claims(&options.moqt_request(track(
            Subscribe,
            &["example.com", "bob"],
            "video"
        ))),
        Err(Error::MoqtNotAuthorized(_))
    ));
}

#[test]
fn test_moqt_custom_claim_labels() {
    // An issuer using non-default labels before IANA assignment
    let labels = MoqtClaimLabels {
        moqt: 60001,
        reval: 60002,
    };
    let claim = MoqtClaim::new(vec![MoqtScope::new([Subscribe]).namespace_exact("a")]);
    let token = signed(
        TokenBuilder::new()
            .custom_cbor(labels.moqt, claim.to_cbor())
            .custom_cbor(labels.reval, CborValue::Integer(120)),
    );
    let request = || track(Subscribe, &["a"], "t");

    // At the default labels the token carries no moqt claim, so it's denied
    assert_eq!(token.moqt_claim().unwrap(), None);
    assert!(matches!(
        token.verify_claims(&options(request())),
        Err(Error::MoqtNotAuthorized(_))
    ));

    // With the issuer's labels, both claims are read and enforced
    assert_eq!(token.moqt_claim_at(labels.moqt).unwrap(), Some(claim));
    assert_eq!(token.moqt_reval_at(labels.reval).unwrap(), Some(120.0));
    let custom = || options(request()).moqt_claim_labels(labels);
    assert!(matches!(
        token.verify_claims(&custom()),
        Err(Error::MoqtRevalidationUnsupported(_))
    ));
    assert!(token
        .verify_claims(&custom().moqt_revalidation(MoqtRevalidation::MinInterval(60)))
        .is_ok());
    assert!(matches!(
        token.verify_claims(
            &custom()
                .moqt_revalidation(MoqtRevalidation::MinInterval(60))
                .moqt_request(track(Subscribe, &["b"], "t"))
        ),
        Err(Error::MoqtNotAuthorized(_))
    ));

    // Default::default() uses the provisional labels, not 0
    assert_eq!(
        VerificationOptions::default().moqt_claim_labels,
        MoqtClaimLabels {
            moqt: moqt_keys::MOQT,
            reval: moqt_keys::MOQT_REVAL
        }
    );
}

#[test]
fn test_moqt_equal_claim_labels_are_invalid_options() {
    // At one label, moqt-reval would be read from the moqt claim. The options
    // are rejected whatever the token holds, before any claim is read.
    let claim = MoqtClaim::new(vec![MoqtScope::new([Subscribe]).namespace_exact("a")]);
    let with_claim = signed(TokenBuilder::new().custom_cbor(327, claim.to_cbor()));
    let without_claim = signed(TokenBuilder::new());
    let equal = MoqtClaimLabels {
        moqt: 327,
        reval: 327,
    };
    for token in [&with_claim, &without_claim] {
        assert!(matches!(
            token.verify_claims(&options(track(Subscribe, &["a"], "t")).moqt_claim_labels(equal)),
            Err(Error::InvalidOptions(m)) if m.contains("moqt and reval must be different labels")
        ));
    }
    // One label equal to the other's default collides too.
    let with_default = MoqtClaimLabels {
        moqt: moqt_keys::MOQT_REVAL,
        ..MoqtClaimLabels::default()
    };
    assert!(matches!(
        with_claim
            .verify_claims(&options(track(Subscribe, &["a"], "t")).moqt_claim_labels(with_default)),
        Err(Error::InvalidOptions(_))
    ));
    // The labels are read only under verify_moqt, so without it they're unused.
    assert!(with_claim
        .verify_claims(
            &VerificationOptions::new()
                .expected_audience("relay.example.com")
                .moqt_claim_labels(equal)
        )
        .is_ok());
}

#[test]
fn test_moqt_hmac_forgery_over_public_key_is_rejected() {
    // An attacker who knows a validator's ES256 public key forges an HS256
    // token whose MAC uses the public key bytes as the secret, with a scope
    // that would permit the request. The signature check must reject it
    // before any scope is consulted.
    let public_key = Base64::decode_to_vec(ES256_PUBLIC_KEY_B64, None).unwrap();
    let forged = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .moqt(MoqtClaim::new(vec![MoqtScope::new([Subscribe])]))
        .sign(&public_key)
        .unwrap();
    let decoded = Token::from_bytes(&forged.to_bytes().unwrap()).unwrap();

    assert!(matches!(
        decoded.verify_with_key(VerifyingKey::Es256(&public_key)),
        Err(Error::InvalidAlgorithm(_))
    ));
}

#[test]
fn test_moqt_matches_name_ignores_actions() {
    let scope = MoqtScope::new([PublishNamespace, Publish])
        .namespace_exact("example.com")
        .namespace_prefix("user-")
        .namespace_end()
        .track_suffix(".mp4");

    // Names only: actions are not consulted
    assert!(scope.matches_name(&["example.com", "user-alice"], Some(b"cam.mp4".as_slice())));
    assert!(!scope.matches_name(&["example.com", "user-alice"], Some(b"cam.ts".as_slice())));
    // Namespace only when no track is given
    assert!(scope.matches_name(&["example.com", "user-alice"], None));
    // Trailing nil pins the length; shorter namespaces never match
    assert!(!scope.matches_name(&["example.com", "user-alice", "x"], None));
    assert!(!scope.matches_name(&["example.com"], None));
    assert!(!scope.matches_name(&["example.com", "USER-alice"], None));

    // Same answers as permits() for an action the scope lists
    for (ns, name) in [
        (["example.com", "user-alice"], "cam.mp4"),
        (["example.com", "user-alice"], "cam.ts"),
        (["example.com", "admin"], "cam.mp4"),
    ] {
        assert_eq!(
            scope.matches_name(&ns, Some(name.as_bytes())),
            scope.permits(&track(Publish, &ns, name))
        );
    }
}

/// A COSE_Mac0 token MACed over `protected` and `payload` exactly as given
fn mac0_over(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut input = Vec::new();
    minicbor::Encoder::new(&mut input)
        .array(4)
        .and_then(|e| e.str("MAC0"))
        .and_then(|e| e.bytes(protected))
        .and_then(|e| e.bytes(&[]))
        .and_then(|e| e.bytes(payload))
        .unwrap();
    let tag = crate::utils::compute_hmac_sha256(KEY, &input);
    let mut out = Vec::new();
    minicbor::Encoder::new(&mut out)
        .array(4)
        .and_then(|e| e.bytes(protected))
        .and_then(|e| e.map(0))
        .and_then(|e| e.bytes(payload))
        .and_then(|e| e.bytes(&tag))
        .unwrap();
    out
}

#[test]
fn test_nan_values_keep_the_signed_bytes() {
    // A single-precision NaN, which re-encoding would shorten to half
    // precision. Under IEEE equality the decoded token looked modified, so it
    // was re-encoded and failed verification.
    let hs256 = Hex::decode_to_vec("a10105", None).unwrap();
    let nan_payload = Hex::decode_to_vec("a1190384fa7fc00000", None).unwrap();
    let token = Token::from_bytes(&mac0_over(&hs256, &nan_payload)).unwrap();
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .expect("NaN in the payload");
    // Re-encoding keeps the signed bytes (to_bytes adds the CWT and COSE tags)
    assert!(token
        .to_bytes()
        .unwrap()
        .ends_with(&mac0_over(&hs256, &nan_payload)));

    let nan_protected = Hex::decode_to_vec("a20105190384fa7fc00000", None).unwrap();
    let token = Token::from_bytes(&mac0_over(&nan_protected, &[0xa0])).unwrap();
    token
        .verify_with_key(VerifyingKey::HmacSha256(KEY))
        .expect("NaN in the protected header");
}

#[test]
fn test_float_numeric_dates_are_enforced() {
    let check = |hex: &str| {
        token_from_payload(&Hex::decode_to_vec(hex, None).unwrap())
            .verify_claims(&VerificationOptions::new())
    };
    // exp 1.5 (half float) is long past. Previously a float exp was dropped,
    // so the token never expired.
    assert!(matches!(check("a104f93e00"), Err(Error::Expired)));
    // exp and nbf 4000000000.5 are in the future
    assert!(check("a104fb41edcd6500100000").is_ok());
    assert!(matches!(
        check("a105fb41edcd6500100000"),
        Err(Error::NotYetValid)
    ));
    // NaN, infinities and negative zero are not valid NumericDates
    // (CTA-5007-B §4.5), so the strict claims decoder rejects them. Without
    // that, exp +Infinity would never expire and nbf -Infinity would always be
    // valid.
    for hex in [
        "a104f97e00",
        "a105f97e00",
        "a104f98000",
        "a105f98000",
        "a104f97c00",
        "a105f9fc00",
        "a104f9fc00",
        "a105f97c00",
    ] {
        let payload = Hex::decode_to_vec(hex, None).unwrap();
        let header = [
            0x84,
            0x43,
            0xa1,
            0x01,
            0x05,
            0xa0,
            0x40 | payload.len() as u8,
        ];
        let bytes = [&header[..], &payload, &[0x40]].concat();
        assert!(
            matches!(
                Token::from_bytes(&bytes),
                Err(Error::InvalidRegisteredClaim(_))
            ),
            "{hex}"
        );
    }
}

#[test]
fn test_float_numeric_dates_round_toward_rejection() {
    use crate::claims::keys;
    let map = BTreeMap::from([
        (keys::EXP.into(), CborValue::Float(1_700_000_000.5)),
        (keys::NBF.into(), CborValue::Float(1_700_000_000.5)),
        (keys::IAT.into(), CborValue::Float(-5.0)),
    ]);
    let claims = RegisteredClaims::from_map(&map);
    assert_eq!(claims.exp, Some(1_700_000_000));
    assert_eq!(claims.nbf, Some(1_700_000_001));
    assert_eq!(claims.iat, Some(0));

    // Non-finite values take the same path as NaN (0 for exp and iat,
    // u64::MAX for nbf) instead of saturating
    let map = BTreeMap::from([
        (keys::EXP.into(), CborValue::Float(f64::INFINITY)),
        (keys::NBF.into(), CborValue::Float(f64::NEG_INFINITY)),
        (keys::IAT.into(), CborValue::Float(f64::INFINITY)),
    ]);
    let claims = RegisteredClaims::from_map(&map);
    assert_eq!(claims.exp, Some(0));
    assert_eq!(claims.nbf, Some(u64::MAX));
    assert_eq!(claims.iat, Some(0));
}

// Appendix A.2, A.3, A.4 and A.7 vectors. The A.7 time checks use each
// vector's reference_time through `VerificationOptions::now`.

/// A.7 reference times
const A7_REFERENCE_TIME_EARLY: u64 = 1_700_000_000;
const A7_REFERENCE_TIME: u64 = 1_700_003_600;

/// Re-encode a decoded token's claims from the claim values, not from the
/// signed bytes cached at decode time
fn reencoded_payload(token: &Token) -> Vec<u8> {
    Token::new(
        Header::new().with_algorithm(Algorithm::HmacSha256),
        token.claims.clone(),
        Vec::new(),
    )
    .get_payload_bytes()
    .unwrap()
}

/// Decode an Appendix A.2 payload, checking it re-encodes to the same bytes
fn decode_cbor_vector(payload_hex: &str) -> Token {
    let payload = hex(payload_hex);
    let token = token_from_payload(&payload);
    assert_eq!(
        Hex::encode_to_string(reencoded_payload(&token)).unwrap(),
        payload_hex
    );
    token
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

#[test]
fn test_draft02_cbor_issuer_only() {
    // cbor_issuer_only (Appendix A.2)
    let token = decode_cbor_vector("a101781868747470733a2f2f617574682e6578616d706c652e636f6d");
    assert_eq!(token.issuer(), Some("https://auth.example.com"));
    assert!(token.claims.custom.is_empty());
}

#[test]
fn test_draft02_cbor_core_claims() {
    // cbor_core_claims (Appendix A.2). An array aud isn't held in the claim
    // values, so the payload isn't re-encoded here.
    let token = token_from_payload(&hex(
        "a501781868747470733a2f2f617574682e6578616d706c652e636f6d0381781968747470733a2f2f72656c\
         61792e6578616d706c652e636f6d041a65554280051a6553f100074e746573742d746f6b656e2d303031",
    ));
    assert_eq!(token.issuer(), Some("https://auth.example.com"));
    assert_eq!(token.audiences(), vec!["https://relay.example.com"]);
    assert_eq!(token.expiration(), Some(1_700_086_400));
    assert_eq!(token.not_before(), Some(1_700_000_000));
    assert_eq!(
        token.claims.registered.cti.as_deref(),
        Some(b"test-token-001".as_slice())
    );
}

#[test]
fn test_draft02_cbor_network_identifiers() {
    // cbor_network_identifiers (Appendix A.2): an address, a prefix, an ASN
    // and an ASN range, the first two as RFC 9164 tagged values
    use crate::cat_claims::catnip::{self, NetworkIdentifier};
    let token = decode_cbor_vector("a119013784d83444c0a80164d8348208410a19fc008219fc0019fd00");
    let ids = catnip::parse(token.get_custom_claim(cat_keys::CATNIP).unwrap()).unwrap();
    assert_eq!(
        ids,
        vec![
            NetworkIdentifier::Address("192.168.1.100".parse().unwrap()),
            NetworkIdentifier::Prefix("10.0.0.0".parse().unwrap(), 8),
            NetworkIdentifier::Asn(64512),
            NetworkIdentifier::AsnRange(64512, 64768),
        ]
    );
}

#[test]
fn test_draft02_cbor_cat_version_uri() {
    // cbor_cat_version_uri (Appendix A.2): catv 1, catu host exact
    let token = decode_cbor_vector("a219013601190138a101a1006b6578616d706c652e636f6d");
    assert_eq!(token.get_custom_int(cat_keys::CATV), Some(1));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&map(vec![(1, map(vec![(0, text("example.com"))]))]))
    );
    // catv 1 is the supported version, so verification gets past it to catu
    let at = |uri: &str| VerificationOptions::new().verify_catu(true).uri(uri);
    assert!(token.verify_claims(&at("https://example.com/")).is_ok());
    assert!(matches!(
        token.verify_claims(&at("https://other.example/")),
        Err(Error::InvalidUriClaim(_))
    ));
}

#[test]
fn test_draft02_cbor_uri_match_rules() {
    // cbor_uri_match_rules (Appendix A.2): host exact, path prefix, extension
    // exact
    let token = decode_cbor_vector(
        "a1190138a301a1006b6578616d706c652e636f6d03a101652f766f642f08a100652e6d337538",
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&map(vec![
            (1, map(vec![(0, text("example.com"))])),
            (3, map(vec![(1, text("/vod/"))])),
            (8, map(vec![(0, text(".m3u8"))])),
        ]))
    );

    let at = |uri: &str| VerificationOptions::new().verify_catu(true).uri(uri);
    assert!(token
        .verify_claims(&at("https://example.com/vod/master.m3u8"))
        .is_ok());
    for uri in [
        "https://example.com/vod/seg1.ts",
        "https://example.com/live/master.m3u8",
        "https://other.example/vod/master.m3u8",
    ] {
        assert!(
            matches!(
                token.verify_claims(&at(uri)),
                Err(Error::InvalidUriClaim(_))
            ),
            "{uri}"
        );
    }
}

#[test]
fn test_draft02_cbor_alpn() {
    // cbor_alpn (Appendix A.2)
    let token = decode_cbor_vector("a119013a82466d6f712d3030426833");
    assert_eq!(
        token.get_custom_claim(cat_keys::CATALPN),
        Some(&arr(vec![b("moq-00"), b("h3")]))
    );
}

#[test]
fn test_draft02_cbor_geographic_claims() {
    // cbor_geographic_claims (Appendix A.2): geohash (282), ISO 3166 codes,
    // coordinates and altitude
    let payload = "a419011a6639713879796b19013c8262555362434119013d8183fb4042e32fec56d5d0\
                   fbc05e9ad77318fc50186419013e820a05";
    let token = decode_cbor_vector(payload);
    assert_eq!(token.get_custom_string(cat_keys::GEOHASH), Some("9q8yyk"));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATGEOISO3166),
        Some(&arr(vec![text("US"), text("CA")]))
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATGEOCOORD),
        Some(&arr(vec![arr(vec![
            CborValue::Float(37.7749),
            CborValue::Float(-122.4194),
            CborValue::Integer(100),
        ])]))
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATGEOALT),
        Some(&ints(&[10, 5]))
    );

    // Neither coordinate fits a shorter float, so both stay float64
    let reencoded = Hex::encode_to_string(reencoded_payload(&token)).unwrap();
    assert!(reencoded.contains("fb4042e32fec56d5d0fbc05e9ad77318fc50"));
}

const TOKEN_HMAC_MINIMAL_HEX: &str = "d18448a201051063434154a0583fa301781868747470733a2f2f6175\
    74682e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f6d041a\
    65554280582016ca16a2d4e2476528ae858d91b00f257a507fe57284bfb13d7d6ca1f065e230";

#[test]
fn test_draft02_token_hmac_minimal() {
    // token_hmac_minimal (Appendix A.3): MAC verifies with the A.1 key
    let token = decode_draft_vector(TOKEN_HMAC_MINIMAL_HEX);
    assert_eq!(token.issuer(), Some("https://auth.example.com"));
    assert_eq!(token.audiences(), vec!["https://relay.example.com"]);
    assert_eq!(token.expiration(), Some(1_700_086_400));
    // Re-encoding keeps the signed bytes (to_bytes adds the CWT tag)
    let mut expected = vec![0xd8, 0x3d];
    expected.extend(hex(TOKEN_HMAC_MINIMAL_HEX));
    assert_eq!(token.to_bytes().unwrap(), expected);

    // The vector is marked valid. Its aud must be matched (the crate fails
    // closed on an unchecked aud), so name it as the expected audience.
    let valid = VerificationOptions::new()
        .now(A7_REFERENCE_TIME)
        .expected_issuer("https://auth.example.com")
        .expected_audience("https://relay.example.com");
    assert!(token.verify_claims(&valid).is_ok());
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new().now(A7_REFERENCE_TIME)),
        Err(Error::UnverifiedClaim(_))
    ));
}

const TOKEN_HMAC_FULL_HEX: &str = "d18448a201051063434154a058abaa01781a68747470733a2f2f697373\
    7565722e6d6f712e6578616d706c650276757365723a616c696365406578616d706c652e636f6d0382781a6874\
    7470733a2f2f72656c6179312e6578616d706c652e636f6d781a68747470733a2f2f72656c6179322e6578616d\
    706c652e636f6d041a65554280051a6553f100061a6553f100074a766563746f722d3030321901360119013781\
    d83444cb007132190138a103a101662f6c6976652f582029c1a6612ce6d49273fd8c0116b9decbc287662d5ba5\
    d67defafaf6ff0c11278";

#[test]
fn test_draft02_token_hmac_full() {
    // token_hmac_full (Appendix A.3): every decoded claim value, and the
    // vector's "valid" verdict. (tests_cbor_tags covers its tagged catnip.)
    use crate::cat_claims::catnip::{self, NetworkIdentifier};
    let token = decode_draft_vector(TOKEN_HMAC_FULL_HEX);
    assert_eq!(token.issuer(), Some("https://issuer.moq.example"));
    assert_eq!(token.subject(), Some("user:alice@example.com"));
    assert_eq!(
        token.audiences(),
        vec!["https://relay1.example.com", "https://relay2.example.com"]
    );
    assert_eq!(token.expiration(), Some(1_700_086_400));
    assert_eq!(token.not_before(), Some(1_700_000_000));
    assert_eq!(token.issued_at(), Some(1_700_000_000));
    assert_eq!(
        token.claims.registered.cti.as_deref(),
        Some(b"vector-002".as_slice())
    );
    assert_eq!(token.get_custom_int(cat_keys::CATV), Some(1));
    assert_eq!(
        catnip::parse(token.get_custom_claim(cat_keys::CATNIP).unwrap()).unwrap(),
        vec![NetworkIdentifier::Address("203.0.113.50".parse().unwrap())]
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&map(vec![(3, map(vec![(1, text("/live/"))]))]))
    );

    // Valid at the A.7 reference time for either listed relay. Erratum in
    // the draft: its catnip lists the full address 203.0.113.50, which
    // CTA-5007-B 4.6.9 makes invalid in an unencrypted token, so it verifies
    // only with the non-conformant opt-in for precise entries.
    let client: std::net::IpAddr = "203.0.113.50".parse().unwrap();
    for relay in ["https://relay1.example.com", "https://relay2.example.com"] {
        let options = VerificationOptions::new()
            .now(A7_REFERENCE_TIME)
            .expected_issuer("https://issuer.moq.example")
            .expected_audience(relay)
            .uri(format!("{relay}/live/stream"))
            .client_ip(client);
        assert!(
            matches!(
                token.verify_claims(&options),
                Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
            ),
            "{relay}"
        );
        assert!(
            token
                .verify_claims(&options.allow_unencrypted_precise_catnip(true))
                .is_ok(),
            "{relay}"
        );
    }
}

const DPOP_JWK_BINDING_HEX: &str = "d18448a201051063434154a05852a401781868747470733a2f2f6175\
    74682e6578616d706c652e636f6d041a6555428008a119014358200cebf1bc9880748a95588905b79843b42ba7\
    5cb174055e3e246bf87fe00b4a6d190141a200183c01015820cef11ccef3533e37884638bbff1e08cbcf3d6846\
    afcc0257bf2530416b076242";
const DPOP_NO_JTI_HEX: &str = "d18448a201051063434154a05853a401781868747470733a2f2f617574682e\
    6578616d706c652e636f6d041a6555428008a119014358203c82dfd6358ba804bd90879c34e743bbe13aeab798\
    0664944f37a0ec0063fe95190141a20019012c01005820ecb7a5b5667b95f20c673417718eac9f5d997fd42748\
    5942a61048cdd8c50e0c";
const DPOP_ES256_REAL_BINDING_HEX: &str = "d28448a201261063434154a0586da501781868747470733a2f\
    2f617574682e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f\
    6d041a6555428008a119014358200cebf1bc9880748a95588905b79843b42ba75cb174055e3e246bf87fe00b4a\
    6d190141a10018785840cdb69dc3db876b1d05a8f808e5286a861026fc8b58b9a9aa97f23bdf0253ff56357f91\
    29ee9b09667701357c8d700721b3029928d4fe573d56a88744dce04f82";

#[test]
fn test_moqt_draft02_dpop_vectors_require_proof() {
    // Appendix A.4: each token carries cnf (jkt, key 323) and catdpop
    let jkt = hex("0cebf1bc9880748a95588905b79843b42ba75cb174055e3e246bf87fe00b4a6d");
    let no_jti_jkt = hex("3c82dfd6358ba804bd90879c34e743bbe13aeab7980664944f37a0ec0063fe95");

    // jkt is the RFC 7638 thumbprint of the A.1 key; dpop_no_jti's is
    // SHA-256('test-public-key-material')
    let jwk = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        Base64UrlSafeNoPadding::encode_to_string(hex(DRAFT_ES256_X)).unwrap(),
        Base64UrlSafeNoPadding::encode_to_string(hex(DRAFT_ES256_Y)).unwrap(),
    );
    assert_eq!(sha256(jwk.as_bytes()).as_slice(), jkt.as_slice());
    assert_eq!(
        sha256(b"test-public-key-material").as_slice(),
        no_jti_jkt.as_slice()
    );

    let es256 = Token::from_bytes(&hex(DPOP_ES256_REAL_BINDING_HEX)).unwrap();
    es256
        .verify_with_key(VerifyingKey::Es256(&draft_es256_spki()))
        .expect("dpop_es256_real_binding signature verifies");

    let vectors = [
        (
            "dpop_jwk_binding",
            decode_draft_vector(DPOP_JWK_BINDING_HEX),
            jkt.clone(),
            map(vec![
                (catdpop::WINDOW, CborValue::Integer(60)),
                (catdpop::JTI, CborValue::Integer(1)),
            ]),
        ),
        (
            "dpop_no_jti",
            decode_draft_vector(DPOP_NO_JTI_HEX),
            no_jti_jkt,
            map(vec![
                (catdpop::WINDOW, CborValue::Integer(300)),
                (catdpop::JTI, CborValue::Integer(0)),
            ]),
        ),
        (
            "dpop_es256_real_binding",
            es256,
            jkt,
            map(vec![(catdpop::WINDOW, CborValue::Integer(120))]),
        ),
    ];

    for (id, token, cnf_jkt, catdpop) in vectors {
        assert_eq!(token.issuer(), Some("https://auth.example.com"), "{id}");
        assert_eq!(token.expiration(), Some(1_700_086_400), "{id}");
        let aud: &[&str] = if id == "dpop_es256_real_binding" {
            &["https://relay.example.com"]
        } else {
            &[]
        };
        assert_eq!(token.audiences(), aud, "{id}");
        assert_eq!(
            token.get_custom_claim(cwt_keys::CNF),
            Some(&map(vec![(cnf_methods::JKT, CborValue::Bytes(cnf_jkt))])),
            "{id}"
        );
        assert_eq!(
            token.get_custom_claim(cat_keys::CATDPOP),
            Some(&catdpop),
            "{id}"
        );

        // exp (1700086400) is past, so it isn't checked here
        let at = || {
            // Only dpop_es256_real_binding carries an aud; this test isn't
            // about aud, so expect whatever each token names (if anything).
            VerificationOptions::new()
                .verify_exp(false)
                .expected_audiences(token.audiences())
                .verify_moqt(true)
                .moqt_request(MoqtRequest::session(Setup))
        };
        assert!(
            matches!(token.verify_claims(&at()), Err(Error::MoqtDpopRequired(_))),
            "{id}"
        );
        // With a verified proof the token is still denied: it has no moqt
        // claim
        assert!(
            matches!(
                token.verify_claims(&at().dpop_verified(true)),
                Err(Error::MoqtNotAuthorized(_))
            ),
            "{id}"
        );
    }
}

#[test]
fn test_draft02_es256_vector_signature_is_reproducible() {
    // dpop_es256_real_binding (Appendix A.4) is signed with deterministic
    // RFC 6979 ECDSA and has a low s, so signing the same protected header
    // and claims with the A.1 private key reproduces it byte for byte.
    // TokenBuilder can't set the header's typ (16: "CAT"), so the token is
    // assembled with Token::new and signed with the ES256 primitive that
    // TokenBuilder::sign uses.
    let mut header = Header::new().with_algorithm(Algorithm::Es256);
    header.protected.insert(16.into(), text("CAT"));

    let mut claims = Claims::new().with_registered_claims(
        RegisteredClaims::new()
            .with_issuer("https://auth.example.com")
            .with_expiration(1_700_086_400),
    );
    // aud is an array here, which RegisteredClaims can't hold yet
    claims.custom.insert(
        cwt_keys::AUD.into(),
        arr(vec![text("https://relay.example.com")]),
    );
    claims.custom.insert(
        cwt_keys::CNF.into(),
        map(vec![(
            323,
            CborValue::Bytes(hex(
                "0cebf1bc9880748a95588905b79843b42ba75cb174055e3e246bf87fe00b4a6d",
            )),
        )]),
    );
    claims.custom.insert(
        cat_keys::CATDPOP.into(),
        map(vec![(catdpop::WINDOW, CborValue::Integer(120))]),
    );

    let unsigned = Token::new(header.clone(), claims.clone(), Vec::new());
    let mut input = Vec::new();
    minicbor::Encoder::new(&mut input)
        .array(4)
        .and_then(|e| e.str("Signature1"))
        .and_then(|e| e.bytes(&hex("a201261063434154")))
        .and_then(|e| e.bytes(&[]))
        .and_then(|e| e.bytes(&unsigned.get_payload_bytes().unwrap()))
        .unwrap();
    let signature = crate::utils::compute_es256(&draft_es256_pkcs8(), &input).unwrap();

    let mut expected = vec![0xd8, 0x3d]; // to_bytes adds the CWT tag
    expected.extend(hex(DPOP_ES256_REAL_BINDING_HEX));
    assert_eq!(
        Token::new(header, claims, signature).to_bytes().unwrap(),
        expected
    );
}

// Appendix A.7 tokens, decoded from their base64url "token" values
const VALID_BASIC_HEX: &str = "d18448a201051063434154a05845a401781868747470733a2f2f617574682e\
    6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f6d041a655542\
    80051a6553f1005820fdf4bdf10d865c1a2ccb998cc3de6178f3f105aea820e5cb34ad190550e3fc62";
const INVALID_EXPIRED_HEX: &str = "d18448a201051063434154a05822a201781868747470733a2f2f617574\
    682e6578616d706c652e636f6d041a5f5e10005820cd227503436aac1e8f25f068f4b736f51c8608a4185e55b5\
    6822d813ed46ba68";
const INVALID_NOT_YET_VALID_HEX: &str = "d18448a201051063434154a05828a301781868747470733a2f2f\
    617574682e6578616d706c652e636f6d041a65569400051a6555428058202b444a6a507d4a888acccdebf278ba\
    fab7fcbe2faa2179a246514f61c216116e";
const INVALID_WRONG_ISSUER_HEX: &str = "d18448a201051063434154a0583fa301781868747470733a2f2f65\
    76696c2e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f6d04\
    1a655542805820e990b5b8c03310a708394c6c7885f97665375495e904aa91959382eb6d0a9682";
const INVALID_WRONG_AUDIENCE_HEX: &str = "d18448a201051063434154a05845a301781868747470733a2f2f\
    617574682e6578616d706c652e636f6d0381781f68747470733a2f2f6f746865722d72656c61792e6578616d70\
    6c652e636f6d041a655542805820e78224924d02468d1c106439d7121555ca34d8f40fc19d1a42e63ab888076a\
    57";
const INVALID_TAMPERED_SIGNATURE_HEX: &str = "d18448a201051063434154a0583fa301781868747470733a\
    2f2f617574682e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e63\
    6f6d041a655542805820e9ca16a2d4e2476528ae858d91b00f257a507fe57284bfb13d7d6ca1f065e230";
/// Also the invalid_algorithm_mismatch token
const INVALID_WRONG_KEY_HEX: &str = "d18448a201051063434154a05822a201781868747470733a2f2f6175\
    74682e6578616d706c652e636f6d041a655542805820aa0f64d40768ce11a942ea4b5ada9b51eefc7a7e567423\
    d2f4455dcc09b67e03";

#[test]
fn test_draft02_validation_vector_macs_verify() {
    // Appendix A.7: every token except invalid_tampered_signature carries a
    // valid MAC under the A.1 key (decode_draft_vector checks it)
    for cose_hex in [
        VALID_BASIC_HEX,
        INVALID_EXPIRED_HEX,
        INVALID_NOT_YET_VALID_HEX,
        INVALID_WRONG_ISSUER_HEX,
        INVALID_WRONG_AUDIENCE_HEX,
        INVALID_WRONG_KEY_HEX,
    ] {
        let token = decode_draft_vector(cose_hex);
        assert!(token.issuer().is_some());
    }
}

#[test]
fn test_draft02_valid_basic() {
    // valid_basic (Appendix A.7): valid at its reference time for the expected
    // issuer and audience
    let options = VerificationOptions::new()
        .now(A7_REFERENCE_TIME)
        .expected_issuer("https://auth.example.com")
        .expected_audience("https://relay.example.com");
    assert!(decode_draft_vector(VALID_BASIC_HEX)
        .verify_claims(&options)
        .is_ok());
}

#[test]
fn test_draft02_invalid_expired() {
    // invalid_expired (Appendix A.7): exp 1600000000
    let token = decode_draft_vector(INVALID_EXPIRED_HEX);
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new().now(A7_REFERENCE_TIME_EARLY)),
        Err(Error::Expired)
    ));
}

#[test]
fn test_draft02_invalid_not_yet_valid() {
    // invalid_not_yet_valid (Appendix A.7): nbf 1700086400 is after the
    // reference time
    let token = decode_draft_vector(INVALID_NOT_YET_VALID_HEX);
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new().now(A7_REFERENCE_TIME_EARLY)),
        Err(Error::NotYetValid)
    ));
}

#[test]
fn test_draft02_invalid_wrong_audience() {
    // invalid_wrong_audience (Appendix A.7): aud [https://other-relay...]
    let options = VerificationOptions::new()
        .now(A7_REFERENCE_TIME)
        .expected_issuer("https://auth.example.com")
        .expected_audience("https://relay.example.com");
    assert!(matches!(
        decode_draft_vector(INVALID_WRONG_AUDIENCE_HEX).verify_claims(&options),
        Err(Error::InvalidAudience)
    ));
}

#[test]
fn test_draft02_invalid_wrong_issuer() {
    // invalid_wrong_issuer (Appendix A.7): iss https://evil.example.com
    let options = VerificationOptions::new()
        .now(A7_REFERENCE_TIME)
        .expected_issuer("https://auth.example.com")
        .expected_audience("https://relay.example.com");
    assert!(matches!(
        decode_draft_vector(INVALID_WRONG_ISSUER_HEX).verify_claims(&options),
        Err(Error::InvalidIssuer)
    ));
    // With only the vector's own options (no expected audience), the issuer
    // is still what fails: it's checked before the unmatched aud.
    let vector_options = VerificationOptions::new()
        .now(A7_REFERENCE_TIME)
        .expected_issuer("https://auth.example.com");
    assert!(matches!(
        decode_draft_vector(INVALID_WRONG_ISSUER_HEX).verify_claims(&vector_options),
        Err(Error::InvalidIssuer)
    ));
    // The same token from the expected issuer passes
    assert!(decode_draft_vector(TOKEN_HMAC_MINIMAL_HEX)
        .verify_claims(&options)
        .is_ok());
}

#[test]
fn test_draft02_invalid_tampered_signature() {
    // invalid_tampered_signature (Appendix A.7): token_hmac_minimal with the
    // first tag byte flipped
    let token = Token::from_bytes(&hex(INVALID_TAMPERED_SIGNATURE_HEX)).unwrap();
    assert!(matches!(
        token.verify_with_key(VerifyingKey::HmacSha256(&draft_hmac_key())),
        Err(Error::SignatureVerification)
    ));
}

#[test]
fn test_draft02_invalid_wrong_key() {
    // invalid_wrong_key (Appendix A.7): verified with 32 bytes of 0xff
    let token = Token::from_bytes(&hex(INVALID_WRONG_KEY_HEX)).unwrap();
    assert!(matches!(
        token.verify_with_key(VerifyingKey::HmacSha256(&[0xff; 32])),
        Err(Error::SignatureVerification)
    ));
    assert!(token
        .verify_with_key(VerifyingKey::HmacSha256(&draft_hmac_key()))
        .is_ok());
}

#[test]
fn test_draft02_invalid_algorithm_mismatch() {
    // invalid_algorithm_mismatch (Appendix A.7): a COSE_Mac0 token checked by
    // an ES256 verifier. The vector names the error "InvalidTokenFormat";
    // this library rejects the alg/key mismatch before any cryptography, as
    // InvalidAlgorithm.
    let token = Token::from_bytes(&hex(INVALID_WRONG_KEY_HEX)).unwrap();
    assert!(matches!(
        token.verify_with_key(VerifyingKey::Es256(&draft_es256_spki())),
        Err(Error::InvalidAlgorithm(_))
    ));
}

// Appendix A.6 composite claim vectors. The or, nor and and claims have no
// assigned claim keys yet, so every composite claim in these vectors is
// encoded under key 0.
struct CompositeVector {
    id: &'static str,
    cose_hex: &'static str,
    /// The composite claim's value, as encoded under key 0
    composite_hex: &'static str,
}

const COMPOSITE_VECTORS: &[CompositeVector] = &[
    CompositeVector {
        id: "composite_or_simple",
        cose_hex: "d18448a201051063434154a05877a301781868747470733a2f2f617574682e6578616d706c65\
            2e636f6d041a655542800082a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a\
            6555428019013601a301781f68747470733a2f2f617574682d6261636b75702e6578616d706c652e636f\
            6d041a655550901901360158208ebb4ac5a34771116903baff5e544f3047468faeb077820f26ea2df940\
            b6c58d",
        composite_hex: "82a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542801901\
            3601a301781f68747470733a2f2f617574682d6261636b75702e6578616d706c652e636f6d041a655550\
            9019013601",
    },
    CompositeVector {
        id: "composite_and",
        cose_hex: "d18448a201051063434154a05841a301781868747470733a2f2f617574682e6578616d706c65\
            2e636f6d041a655542800082a2041a6555428019013601a2041a6555428019013781d834440a00000058\
            208ca3213e71dfe3900fd910fcb7f6d365949e72e81ceba80f2ff24048502e9a1a",
        composite_hex: "82a2041a6555428019013601a2041a6555428019013781d834440a000000",
    },
    CompositeVector {
        id: "composite_nor",
        cose_hex: "d18448a201051063434154a05849a301781868747470733a2f2f617574682e6578616d706c65\
            2e636f6d041a655542800081a201781b68747470733a2f2f7265766f6b65642e6578616d706c652e636f\
            6d041a655542805820a5419cd0db084ac9efc26c21ff2663b4ec0cff6622ae48719f65738cb93fd19e",
        composite_hex: "81a201781b68747470733a2f2f7265766f6b65642e6578616d706c652e636f6d041a655542\
            80",
    },
    CompositeVector {
        id: "composite_nested",
        cose_hex: "d18448a201051063434154a0587ea301781868747470733a2f2f617574682e6578616d706c65\
            2e636f6d041a655542800082a201781b68747470733a2f2f7072696d6172792e6578616d706c652e636f\
            6d041a65554280a10082a201781d68747470733a2f2f7365636f6e646172792e6578616d706c652e636f\
            6d041a65554280a2041a65554280190136015820c60304bcd67f2f78bf9e83e84fe3a2d13f8e809659a3\
            2cc480c76cfe5ae1da06",
        composite_hex: "82a201781b68747470733a2f2f7072696d6172792e6578616d706c652e636f6d041a655542\
            80a10082a201781d68747470733a2f2f7365636f6e646172792e6578616d706c652e636f6d041a655542\
            80a2041a6555428019013601",
    },
];

/// Decode one CBOR item into the crate's claim value type, by way of an
/// unsigned token whose claims are `{900: item}`
fn cbor_value(item_hex: &str) -> CborValue {
    let mut payload = hex("a1190384");
    payload.extend(hex(item_hex));
    token_from_payload(&payload)
        .get_custom_claim(900)
        .expect("claim 900")
        .clone()
}

#[test]
fn test_draft02_composite_vectors_are_unknown_claims() {
    // Appendix A.6: each vector decodes and its MAC verifies under the A.1
    // key. The composite claim at key 0 is kept as an unknown claim and never
    // evaluated, so verification rests on the outer iss and exp alone.
    //
    // FIXME(spec-vector): the draft says a verifier fails to parse these
    // claims because 0 isn't a valid claim key. The crate decodes key 0 like
    // any other unknown claim and ignores it (RFC 8392 and CTA-5007-B 4.5
    // both have recipients ignore claims they don't understand), so the
    // draft's sentence looks like an erratum rather than a crate bug. But
    // once the composite claims get real keys, ignoring an "and" or "nor"
    // would be fail-open (an "and" adds restrictions, a "nor" excludes claim
    // sets), so these tests must then change to real evaluation, or to
    // rejection of a composite claim the crate can't evaluate.
    for vector in COMPOSITE_VECTORS {
        let token = decode_draft_vector(vector.cose_hex);
        assert_eq!(
            token.issuer(),
            Some("https://auth.example.com"),
            "{}",
            vector.id
        );
        assert_eq!(token.expiration(), Some(1_700_086_400), "{}", vector.id);
        assert_eq!(
            token.claims.custom.keys().cloned().collect::<Vec<_>>(),
            vec![MapKey::Int(0)],
            "{}: only the composite claim is left unrecognised",
            vector.id
        );
        assert_eq!(
            token.get_custom_claim(0),
            Some(&cbor_value(vector.composite_hex)),
            "{}",
            vector.id
        );

        // Accepted at the A.7 reference time for the outer issuer. None of
        // the claims inside the composite (catv, catnip, nested iss and exp)
        // is looked at.
        let options = VerificationOptions::new()
            .now(A7_REFERENCE_TIME)
            .expected_issuer("https://auth.example.com");
        assert!(token.verify_claims(&options).is_ok(), "{}", vector.id);
        // And refused once the outer exp has passed, whatever the composite
        // says
        assert!(
            matches!(
                token.verify_claims(&VerificationOptions::new().now(1_700_086_400)),
                Err(Error::Expired)
            ),
            "{}",
            vector.id
        );
    }
}

#[test]
fn test_draft02_composite_nested_structure() {
    // composite_nested: an "or" of a plain claim set and a claim set holding
    // a nested "and" (also under key 0). The nesting survives decoding.
    let token = decode_draft_vector(COMPOSITE_VECTORS[3].cose_hex);
    let Some(CborValue::Array(alternatives)) = token.get_custom_claim(0) else {
        panic!("composite claim is an array");
    };
    assert_eq!(alternatives.len(), 2);
    assert_eq!(
        alternatives[0],
        map(vec![
            (1, text("https://primary.example.com")),
            (4, CborValue::Integer(1_700_086_400)),
        ])
    );
    assert_eq!(
        alternatives[1],
        map(vec![(
            0,
            arr(vec![
                map(vec![
                    (1, text("https://secondary.example.com")),
                    (4, CborValue::Integer(1_700_086_400)),
                ]),
                map(vec![
                    (4, CborValue::Integer(1_700_086_400)),
                    (cat_keys::CATV, CborValue::Integer(1)),
                ]),
            ])
        )])
    );
}

#[test]
fn test_moqt_actions_are_encoded_sorted_and_deduplicated() {
    // Built scopes have one encoding whatever order, or repetition, the
    // actions are given in.
    let built = MoqtClaim::new(vec![MoqtScope::new([
        Fetch,
        Publish,
        Fetch,
        PublishNamespace,
    ])
    .namespace_exact("a")]);
    assert_eq!(built.scopes()[0].action_codes(), &[2, 6, 7]);
    assert_eq!(
        built.to_cbor(),
        moqt_map(vec![arr(vec![ints(&[2, 6, 7]), arr(vec![b("a")])])])
    );
    assert_eq!(
        MoqtScope::from_action_codes([99, 1, 99, -1]).action_codes(),
        &[-1, 1, 99]
    );
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .moqt(MoqtClaim::new(vec![MoqtScope::new([
            Subscribe, Setup, Subscribe,
        ])]))
        .sign(KEY)
        .unwrap();
    let decoded = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    assert_eq!(
        decoded.claims.custom.get(&MapKey::from(moqt_keys::MOQT)),
        Some(&moqt_map(vec![arr(vec![ints(&[1, 4])])]))
    );
}

#[test]
fn test_moqt_decoding_accepts_unsorted_and_duplicate_actions() {
    // Decoding stays tolerant: other issuers' tokens are read as encoded,
    // and authorize the same set of actions.
    let claim = MoqtClaim::from_cbor(&moqt_map(vec![arr(vec![ints(&[6, 2, 6])])])).unwrap();
    assert_eq!(claim.scopes()[0].action_codes(), &[6, 2, 6]);
    let token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(moqt_keys::MOQT, moqt_map(vec![arr(vec![ints(&[6, 2, 6])])]))
        .sign(KEY)
        .unwrap();
    let token = Token::from_bytes(&token.to_bytes().unwrap()).unwrap();
    for (request, expected) in [
        (MoqtRequest::namespace(PublishNamespace, ["a"]), true),
        (track(Publish, &["a"], "t"), true),
        (track(Subscribe, &["a"], "t"), false),
    ] {
        let options = VerificationOptions::new()
            .verify_exp(false)
            .verify_moqt(true)
            .moqt_request(request.clone());
        assert_eq!(token.verify_claims(&options).is_ok(), expected, "{request}");
    }
}
