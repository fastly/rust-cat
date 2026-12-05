//! Audience verification (CTA-5007-B 4.6.2, RFC 8392 3.1.3, RFC 7519 4.1.3):
//! a present `aud` must list one of the recipient's audiences, an empty one
//! never matches, and an absent one is fine unless an audience is expected or
//! required. `allow_missing_aud` lets an expected audience apply to a present
//! `aud` alone. Skipping the match is an explicit, non-conformant opt-out.

use crate::{
    header::Algorithm, token::TokenBuilder, Error, RegisteredClaims, Token, VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn token(claims: RegisteredClaims) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(claims)
        .sign(KEY)
        .unwrap();
    // Check the decoded form, as a recipient sees it.
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

#[derive(Debug)]
enum Outcome {
    Ok,
    Missing,
    Unverified,
    Invalid,
    Contradictory,
}

fn outcome(token: &Token, options: VerificationOptions) -> Outcome {
    match token.verify_claims(&options) {
        Ok(()) => Outcome::Ok,
        Err(Error::MissingClaim(c)) if c == "aud" => Outcome::Missing,
        Err(Error::UnverifiedClaim(c)) if c.starts_with("aud") => Outcome::Unverified,
        Err(Error::InvalidAudience) => Outcome::Invalid,
        Err(Error::InvalidOptions(m))
            if m.contains("skip_audience_check") || m.contains("allow_missing_aud") =>
        {
            Outcome::Contradictory
        }
        Err(other) => panic!("unexpected error: {other}"),
    }
}

fn check(token: &Token, options: VerificationOptions, want: Outcome) {
    let got = outcome(token, options.clone());
    assert_eq!(
        format!("{got:?}"),
        format!("{want:?}"),
        "aud {:?} with {options:?}",
        token.audience()
    );
}

fn opts() -> VerificationOptions {
    VerificationOptions::new()
}

#[test]
fn a_present_aud_needs_the_recipients_identity() {
    // Probe Q1: a token for someone else, verified with default options.
    let other = token(RegisteredClaims::new().with_audience("someone-else"));
    check(&other, opts(), Outcome::Unverified);
    check(&other, opts().expected_audience("me"), Outcome::Invalid);
    check(
        &other,
        opts().expected_audience("someone-else"),
        Outcome::Ok,
    );
    // require_aud only requires presence; the recipient still has to match.
    check(&other, opts().require_aud(true), Outcome::Unverified);
}

#[test]
fn a_recipient_can_answer_to_several_audiences() {
    let one = token(RegisteredClaims::new().with_audience("cdn-b"));
    check(
        &one,
        opts().expected_audiences(["cdn-a", "cdn-b"]),
        Outcome::Ok,
    );
    check(
        &one,
        opts().expected_audience("cdn-a").expected_audience("cdn-b"),
        Outcome::Ok,
    );
    check(
        &one,
        opts().expected_audiences(["cdn-a", "cdn-c"]),
        Outcome::Invalid,
    );

    let many = token(RegisteredClaims::new().with_audiences(["relay-a", "relay-b"]));
    check(&many, opts(), Outcome::Unverified);
    check(&many, opts().expected_audience("relay-b"), Outcome::Ok);
    check(
        &many,
        opts().expected_audiences(["x", "relay-a"]),
        Outcome::Ok,
    );
    check(&many, opts().expected_audience("relay-c"), Outcome::Invalid);
}

#[test]
fn an_empty_aud_never_matches() {
    let empty = token(RegisteredClaims::new().with_audiences(Vec::<String>::new()));
    // Probes Q2-Q4.
    check(&empty, opts(), Outcome::Unverified);
    check(&empty, opts().expected_audience("me"), Outcome::Invalid);
    check(&empty, opts().require_aud(true), Outcome::Unverified);
}

#[test]
fn an_absent_aud_is_fine_unless_expected_or_required() {
    let bare = token(RegisteredClaims::new());
    check(&bare, opts(), Outcome::Ok);
    check(&bare, opts().require_aud(true), Outcome::Missing);
    check(&bare, opts().expected_audience("me"), Outcome::Missing);
    check(&bare, opts().skip_audience_check(true), Outcome::Ok);
    check(
        &bare,
        opts().skip_audience_check(true).require_aud(true),
        Outcome::Missing,
    );
}

#[test]
fn allow_missing_aud_checks_only_a_present_aud() {
    let me = || opts().expected_audience("me").allow_missing_aud(true);
    let bare = token(RegisteredClaims::new());
    let mine = token(RegisteredClaims::new().with_audience("me"));
    let other = token(RegisteredClaims::new().with_audience("someone-else"));
    let empty = token(RegisteredClaims::new().with_audiences(Vec::<String>::new()));
    check(&bare, me(), Outcome::Ok);
    check(&mine, me(), Outcome::Ok);
    check(&other, me(), Outcome::Invalid);
    check(&empty, me(), Outcome::Invalid);
    // Without an expected audience it changes nothing: a present aud is
    // still unverified, an absent one still accepted.
    let alone = || opts().allow_missing_aud(true);
    check(&bare, alone(), Outcome::Ok);
    check(&other, alone(), Outcome::Unverified);
    // With require_aud it contradicts itself, whatever the token.
    for t in [&bare, &mine, &other] {
        check(t, me().require_aud(true), Outcome::Contradictory);
        check(t, alone().require_aud(true), Outcome::Contradictory);
    }
    // Off by default, in new() and Default alike.
    assert!(!VerificationOptions::new().allow_missing_aud);
    assert!(!VerificationOptions::default().allow_missing_aud);
}

#[test]
fn matching_is_exact_and_case_sensitive() {
    let upper = token(RegisteredClaims::new().with_audience("https://CDN.example.com"));
    check(
        &upper,
        opts().expected_audience("https://cdn.example.com"),
        Outcome::Invalid,
    );
    check(
        &upper,
        opts().expected_audience("https://CDN.example.com/"),
        Outcome::Invalid,
    );
    check(
        &upper,
        opts().expected_audience("https://CDN.example.com"),
        Outcome::Ok,
    );
}

#[test]
fn skipping_the_audience_check_is_explicit() {
    let other = token(RegisteredClaims::new().with_audience("someone-else"));
    let empty = token(RegisteredClaims::new().with_audiences(Vec::<String>::new()));
    for t in [&other, &empty] {
        check(t, opts().skip_audience_check(true), Outcome::Ok);
        check(
            t,
            opts().skip_audience_check(true).require_aud(true),
            Outcome::Ok,
        );
        // Naming an audience and skipping the check contradict each other.
        check(
            t,
            opts().skip_audience_check(true).expected_audience("me"),
            Outcome::Contradictory,
        );
    }
    // Off by default, in new() and Default alike.
    assert!(!VerificationOptions::new().skip_audience_check);
    assert!(!VerificationOptions::default().skip_audience_check);
}

#[test]
fn contradictory_options_are_reported_whatever_the_token() {
    let contradictory = || opts().skip_audience_check(true).expected_audience("me");
    // A token that fails an earlier check (exp, catv) still reports the
    // misconfiguration, as does one with no claims at all.
    let expired = token(RegisteredClaims::new().with_expiration(1000));
    let newer_version = {
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(crate::cat_keys::CATV, crate::CborValue::Integer(2))
            .sign(KEY)
            .unwrap();
        Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
    };
    let bare = token(RegisteredClaims::new());
    for t in [&expired, &newer_version, &bare] {
        assert!(matches!(
            t.verify_claims(&contradictory().now(2000)),
            Err(Error::InvalidOptions(_))
        ));
    }
}

#[test]
fn require_exp_without_verify_exp_is_contradictory() {
    let with_exp = token(RegisteredClaims::new().with_expiration(4_000_000_000));
    let without_exp = token(RegisteredClaims::new());
    // The pair is rejected whatever the token holds.
    for t in [&with_exp, &without_exp] {
        assert!(matches!(
            t.verify_claims(&VerificationOptions::new().verify_exp(false).require_exp(true)),
            Err(Error::InvalidOptions(m)) if m.contains("require_exp needs verify_exp")
        ));
    }
    // Each on its own behaves as before.
    assert!(matches!(
        without_exp.verify_claims(&VerificationOptions::new().require_exp(true)),
        Err(Error::MissingClaim(c)) if c == "exp"
    ));
    with_exp
        .verify_claims(&VerificationOptions::new().require_exp(true))
        .unwrap();
    without_exp
        .verify_claims(&VerificationOptions::new().verify_exp(false))
        .unwrap();
}
