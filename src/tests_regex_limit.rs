//! The limit on how many `catu` and `cath` regexes a token may hold
//! (`VerificationOptions::max_regexes`, `DEFAULT_MAX_REGEXES`)

use crate::cat_claims::catif::{Action, Part};
use crate::constants::{cat_keys, cwt_keys, uri_components};
use crate::token::DEFAULT_MAX_REGEXES;
use crate::{
    cath, catif, catu, header::Algorithm, token::TokenBuilder, CborValue, Error, Token,
    VerificationOptions,
};
use std::collections::BTreeMap;

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

/// A cath claim with `n` headers `x-0`, `x-1`, ..., each matched by `^v$`
fn cath_regexes(n: usize) -> CborValue {
    cath::create((0..n).map(|i| (format!("x-{i}"), catu::regex_match("^v$", vec![])))).unwrap()
}

/// Request headers satisfying `cath_regexes(n)`
fn headers(n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|i| (format!("x-{i}"), "v".to_string()))
        .collect()
}

fn sign(claims: &[(i32, CborValue)]) -> Token {
    claims
        .iter()
        .fold(
            TokenBuilder::new().algorithm(Algorithm::HmacSha256),
            |b, (k, v)| b.custom_cbor(*k, v.clone()),
        )
        .sign(KEY)
        .unwrap()
}

/// How many regexes `f` compiles on this thread
fn regex_compiles(f: impl FnOnce()) -> usize {
    let before = crate::token::REGEX_COMPILES.with(std::cell::Cell::get);
    f();
    crate::token::REGEX_COMPILES.with(std::cell::Cell::get) - before
}

#[track_caller]
fn malformed(result: Result<(), Error>, claim: &str) -> String {
    Error::malformed_reason(result, claim)
}

#[test]
fn the_default_limit_is_32() {
    assert_eq!(DEFAULT_MAX_REGEXES, 32);
    assert_eq!(VerificationOptions::new().max_regexes, DEFAULT_MAX_REGEXES);
}

#[test]
fn a_cath_claim_at_the_limit_is_checked() {
    let token = sign(&[(cat_keys::CATH, cath_regexes(32))]);
    let options = VerificationOptions::new().request_headers(headers(32));
    token.check_well_formed(&options).unwrap();
    token.verify_claims(&options).unwrap();
}

#[test]
fn a_cath_claim_over_the_limit_is_malformed_before_any_regex_is_compiled() {
    let token = sign(&[(cat_keys::CATH, cath_regexes(33))]);
    let options = VerificationOptions::new().request_headers(headers(33));
    let expected = "the token holds at least 33 catu and cath regexes, more than the 32 this \
                    verification accepts (VerificationOptions::max_regexes)";
    let compiles = regex_compiles(|| {
        assert_eq!(
            malformed(token.check_well_formed(&options), "cath"),
            expected
        );
        assert_eq!(malformed(token.verify_claims(&options), "cath"), expected);
    });
    assert_eq!(compiles, 0);

    // A higher limit accepts it
    token.verify_claims(&options.max_regexes(33)).unwrap();
}

#[test]
fn catu_and_cath_regexes_are_counted_together() {
    // Two URI components with a regex each, plus 31 headers
    let mut components = BTreeMap::new();
    components.insert(
        uri_components::HOST,
        catu::regex_match("^example\\.com$", vec![]),
    );
    components.insert(uri_components::PATH, catu::regex_match("^/v$", vec![]));
    let token = sign(&[
        (cat_keys::CATU, catu::create(components)),
        (cat_keys::CATH, cath_regexes(31)),
    ]);
    let options = VerificationOptions::new()
        .uri("https://example.com/v")
        .request_headers(headers(31));
    // 2 + 31 = 33: the budget runs out at cath, which is counted after catu
    malformed(token.verify_claims(&options), "cath");
    token.verify_claims(&options.max_regexes(33)).unwrap();
}

#[test]
fn only_claims_the_verification_reads_are_counted() {
    let token = sign(&[(cat_keys::CATH, cath_regexes(40))]);
    // cath can't apply to this recipient, so it isn't read or counted
    let options = VerificationOptions::new().not_relevant([cat_keys::CATH]);
    token.check_well_formed(&options).unwrap();
    token.verify_claims(&options).unwrap();
}

#[test]
fn a_limit_of_zero_refuses_any_regex() {
    let options = VerificationOptions::new()
        .request_headers(headers(1))
        .max_regexes(0);
    malformed(
        sign(&[(cat_keys::CATH, cath_regexes(1))]).verify_claims(&options),
        "cath",
    );
    // Other match types don't count
    let exact = cath::create([("x-0", catu::exact_match("v"))]).unwrap();
    sign(&[(cat_keys::CATH, exact)])
        .verify_claims(&options)
        .unwrap();
}

/// A catif claim whose action carries a token template with a cath claim of
/// `n` regexes
fn catif_with_template(n: usize) -> CborValue {
    catif::create([(
        cwt_keys::EXP,
        Action::new(307).header(
            "Location",
            vec![Part::token([(cat_keys::CATH, cath_regexes(n))])],
        ),
    )])
    .unwrap()
}

#[test]
fn catif_templates_count_when_catif_is_supported() {
    let token = sign(&[(cat_keys::CATIF, catif_with_template(3))]);
    let options = VerificationOptions::new().max_regexes(2);
    // Ignored, as is catif, unless it's supported
    token.verify_claims(&options).unwrap();
    let supported = options.supported_claims([cat_keys::CATIF]);
    assert_eq!(
        malformed(token.check_well_formed(&supported), "catif"),
        "the token holds at least 3 catu and cath regexes, more than the 2 this verification \
         accepts (VerificationOptions::max_regexes)"
    );
    token.verify_claims(&supported.max_regexes(3)).unwrap();
}

#[test]
fn validate_claims_refuses_more_than_the_default_limit() {
    let builder = || {
        TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATH, cath_regexes(33))
    };
    assert_eq!(
        malformed(builder().validate_claims().sign(KEY).map(drop), "cath"),
        "the token holds at least 33 catu and cath regexes, more than the 32 verifiers accept \
         by default (DEFAULT_MAX_REGEXES)"
    );
    // Signed as given without validate_claims, for negative tests
    builder().sign(KEY).unwrap();

    // Regexes in a catif template count too
    let result = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATH, cath_regexes(30))
        .custom_cbor(cat_keys::CATIF, catif_with_template(3))
        .validate_claims()
        .sign(KEY)
        .map(drop);
    malformed(result, "catif");
}

#[test]
fn validate_claims_counts_before_compiling() {
    // Built outside the count: cath::create compiles its regexes to check them
    let claim = cath_regexes(40);
    let compiles = regex_compiles(|| {
        let result = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(cat_keys::CATH, claim)
            .validate_claims()
            .sign(KEY);
        assert!(matches!(result, Err(Error::MalformedClaim { .. })));
    });
    assert_eq!(compiles, 0);
}

#[test]
fn only_template_claim_sets_are_counted_in_catif() {
    // A private claim in a template whose payload happens to use the cath key
    // and match type 4 holds no regex
    let lookalike = CborValue::map([(
        cat_keys::CATH,
        CborValue::map([("row", CborValue::map([(4, CborValue::Integer(0))]))]),
    )]);
    let claim = catif::create([(
        cwt_keys::EXP,
        Action::new(307).header("Location", vec![Part::token([(-70000, lookalike)])]),
    )])
    .unwrap();
    let t = sign(&[(cat_keys::CATIF, claim)]);
    let options = VerificationOptions::new()
        .supported_claims([cat_keys::CATIF])
        .max_regexes(0);
    t.check_well_formed(&options).unwrap();

    // Templates nested in a template's own catif claim are counted
    let inner = catif_with_template(2);
    let outer = catif::create([(
        cwt_keys::EXP,
        Action::new(307).header("Location", vec![Part::token([(cat_keys::CATIF, inner)])]),
    )])
    .unwrap();
    let t = sign(&[(cat_keys::CATIF, outer)]);
    malformed(t.check_well_formed(&options.max_regexes(1)), "catif");
}
