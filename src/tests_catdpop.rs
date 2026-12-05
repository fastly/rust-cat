//! The `catdpop` claim (CTA-5007-B 4.8.2): checked whenever present, with
//! `crit` honoured and `window`/`jti` values never a reason to reject.

use std::collections::BTreeMap;

use crate::cat_claims::catdpop::{self, DpopSettings, JtiMode};
use crate::VerificationOptions;
use crate::{cat_keys, header::Algorithm, token::TokenBuilder, CborValue, Error, Token};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn with_catdpop(value: CborValue) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATDPOP, value)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn settings(entries: &[(i32, CborValue)]) -> CborValue {
    CborValue::map(entries.iter().cloned().collect::<BTreeMap<_, _>>())
}

fn int(v: i64) -> CborValue {
    CborValue::Integer(v)
}

fn read(token: &Token) -> DpopSettings {
    token.dpop_settings().unwrap().expect("catdpop present")
}

#[test]
fn settings_are_exposed_for_the_proof_verifier() {
    let token = with_catdpop(settings(&[
        (catdpop::WINDOW, int(30)),
        (catdpop::JTI, int(1)),
    ]));
    token.verify_claims(&VerificationOptions::new()).unwrap();
    let s = read(&token);
    assert_eq!(s.window, Some(30));
    assert_eq!(s.jti, JtiMode::MayDetectReplay);

    // Absent settings: the recipient picks the window, and jti is ignored.
    let empty = with_catdpop(settings(&[]));
    empty.verify_claims(&VerificationOptions::new()).unwrap();
    assert_eq!(read(&empty).window, None);
    assert_eq!(read(&empty).jti, JtiMode::Ignore);

    let bare = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    assert_eq!(bare.dpop_settings().unwrap(), None);
}

#[test]
fn window_and_jti_values_are_never_a_reason_to_reject() {
    for (window, jti) in [(0, 0), (u32::MAX as i64, 2), (5, 99)] {
        let token = with_catdpop(settings(&[
            (catdpop::WINDOW, int(window)),
            (catdpop::JTI, int(jti)),
        ]));
        token.verify_claims(&VerificationOptions::new()).unwrap();
        // A jti value the recipient doesn't understand means 0.
        if jti != 1 {
            assert_eq!(read(&token).jti, JtiMode::Ignore, "jti {jti}");
        }
    }
    // Settings nobody marked critical are ignored, private negatives included.
    with_catdpop(settings(&[(7, int(1)), (-5, CborValue::Text("x".into()))]))
        .verify_claims(&VerificationOptions::new())
        .unwrap();
}

#[test]
fn malformed_or_uncomprehended_critical_settings_are_rejected() {
    for (value, why) in [
        (int(1), "expected a map"),
        (
            settings(&[(catdpop::CRIT, int(7))]),
            "crit must be an array",
        ),
        (
            settings(&[(
                catdpop::CRIT,
                CborValue::Array(vec![CborValue::Text("x".into())]),
            )]),
            "integer setting keys",
        ),
        (
            settings(&[(catdpop::CRIT, CborValue::Array(vec![int(0)]))]),
            "always understood",
        ),
        (
            settings(&[(catdpop::CRIT, CborValue::Array(vec![int(-1)]))]),
            "always understood",
        ),
        (
            settings(&[(catdpop::CRIT, CborValue::Array(vec![int(7)])), (7, int(1))]),
            "doesn't understand",
        ),
        (
            settings(&[(catdpop::CRIT, CborValue::Array(vec![int(-5)]))]),
            "doesn't understand",
        ),
        (
            settings(&[(catdpop::WINDOW, CborValue::Text("30".into()))]),
            "window must be an unsigned integer",
        ),
        (
            settings(&[(catdpop::WINDOW, int(-1))]),
            "window must be an unsigned integer",
        ),
        (
            settings(&[(catdpop::JTI, CborValue::Float(1.0))]),
            "jti must be an unsigned integer",
        ),
    ] {
        let token = with_catdpop(value);
        for result in [
            token.verify_claims(&VerificationOptions::new()),
            token.dpop_settings().map(|_| ()),
        ] {
            match result {
                Err(Error::MalformedClaim { claim, reason: m }) if claim == "catdpop" => {
                    assert!(m.contains(why), "{why}: {m}")
                }
                other => panic!("{why}: {other:?}"),
            }
        }
    }
    // An empty crit lists nothing to misunderstand.
    with_catdpop(settings(&[(catdpop::CRIT, CborValue::Array(vec![]))]))
        .verify_claims(&VerificationOptions::new())
        .unwrap();
}
