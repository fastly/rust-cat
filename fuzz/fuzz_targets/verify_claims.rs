//! Fuzz `Token::verify_claims` and `Token::check_well_formed` with
//! generated claim sets and request contexts.
//!
//! Run with `cargo +nightly fuzz run verify_claims`. Besides panics, it
//! checks the contract the two functions document between them:
//!
//! - `check_well_formed` fails only with `MalformedClaim`,
//!   `UnsupportedVersion` or `InvalidOptions`;
//! - when it fails, `verify_claims` with the same options fails too;
//! - when it passes, `verify_claims` doesn't fail with `MalformedClaim` or
//!   `UnsupportedVersion`: what's left is the request, the time, the
//!   recipient's identity or missing context.
//!
//! It also checks that `refuse_unchecked_claims` never accepts a token the
//! same options without it refuse, and that the contract above holds with
//! it set.
#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use common_access_token::{
    current_timestamp, Algorithm, Error, FingerprintType, MoqtAction, MoqtRequest,
    MoqtRevalidation, Token, TokenBuilder, VerificationOptions,
};
use common_access_token_fuzz::{claims, fingerprint, number, spki, CLAIM_KEYS};
use libfuzzer_sys::fuzz_target;
use std::net::IpAddr;

fn options(u: &mut Unstructured<'_>) -> Result<VerificationOptions> {
    let mut o = VerificationOptions::new()
        .verify_exp(bool::arbitrary(u)?)
        .skip_catv_check(bool::arbitrary(u)?)
        .skip_audience_check(bool::arbitrary(u)?);
    if bool::arbitrary(u)? {
        o = o.now(u64::arbitrary(u)?);
    }
    if bool::arbitrary(u)? {
        let uri: String = if bool::arbitrary(u)? {
            u.choose(&[
                "https://example.com/a/b.c?d=e",
                "https://user@example.com:8443/a/./b/../c.tar.gz?x#f",
                "http://[2001:db8::1]/%41%2f",
                "https://example.com",
            ])?
            .to_string()
        } else {
            String::arbitrary(u)?
        };
        o = o.uri(uri);
    }
    if bool::arbitrary(u)? {
        let headers: Vec<(String, String)> = Arbitrary::arbitrary(u)?;
        o = o.request_headers(headers);
    }
    if bool::arbitrary(u)? {
        o = o
            .verify_catm(true)
            .http_method(*u.choose(&["GET", "HEAD", "POST", "get"])?);
    }
    if bool::arbitrary(u)? {
        let ip: IpAddr = if bool::arbitrary(u)? {
            IpAddr::from(<[u8; 4]>::arbitrary(u)?)
        } else {
            IpAddr::from(<[u8; 16]>::arbitrary(u)?)
        };
        o = o.client_ip(ip);
    }
    if bool::arbitrary(u)? {
        o = o.client_asn(u32::arbitrary(u)?);
    }
    match u.int_in_range(0..=3)? {
        0 => o = o.tls_alpn(Vec::<u8>::arbitrary(u)?),
        1 => o = o.tls_alpn_unknown(),
        2 => o = o.not_over_tls(),
        _ => {}
    }
    if bool::arbitrary(u)? {
        o = o.client_country(*u.choose(&["US", "FR", "us", "U"])?);
        if bool::arbitrary(u)? {
            o = o.client_region(*u.choose(&["CA", "NY", "75"])?);
        }
    }
    if bool::arbitrary(u)? {
        let keys: Vec<Vec<u8>> = (0..u.int_in_range(0..=3)?)
            .map(|_| spki(u))
            .collect::<Result<_>>()?;
        o = o.client_certificate_keys(keys);
    }
    // Independently, so all four cases happen: neither, a geohash only, a
    // location only (the geohash derived from it) and both (the geohash
    // wins)
    let (geohash, location) = <(bool, bool)>::arbitrary(u)?;
    if geohash {
        o = o.client_geohash(*u.choose(&["9q8yyk", "9q8y", "u09t", "zzzz"])?);
    }
    if location {
        o = o.client_location(number(u)?, number(u)?);
    }
    if bool::arbitrary(u)? {
        o = o.client_altitude(number(u)?);
    }
    if bool::arbitrary(u)? {
        o = o.max_regexes(u.int_in_range(0..=4)?);
    }
    o = o
        .allow_unencrypted_precise_catnip(bool::arbitrary(u)?)
        .allow_unencrypted_precise_geohash(bool::arbitrary(u)?)
        .allow_unencrypted_catgeocoord(bool::arbitrary(u)?);
    if bool::arbitrary(u)? {
        o = o
            .verify_catreplay(true)
            .token_seen_before(bool::arbitrary(u)?);
    }
    if bool::arbitrary(u)? {
        o = o
            .verify_catnetprint(true)
            .fingerprint_type(*u.choose(&[FingerprintType::JA3, FingerprintType::JA4])?)
            .fingerprint_value(String::arbitrary(u)?);
    }
    if bool::arbitrary(u)? {
        // Sometimes with a type twice, or alongside the pair above, which
        // are InvalidOptions
        let fingerprints: Vec<(FingerprintType, String)> = (0..u.int_in_range(0..=3)?)
            .map(|_| fingerprint(u))
            .collect::<Result<_>>()?;
        o = o.client_fingerprints(fingerprints);
    }
    if bool::arbitrary(u)? {
        let keys: Vec<i32> = (0..u.int_in_range(0..=3)?)
            .map(|_| u.choose(CLAIM_KEYS).copied())
            .collect::<Result<_>>()?;
        o = o.not_relevant(keys);
    }
    if bool::arbitrary(u)? {
        let keys: Vec<i32> = (0..u.int_in_range(0..=3)?)
            .map(|_| u.choose(CLAIM_KEYS).copied())
            .collect::<Result<_>>()?;
        o = o.supported_claims(keys);
    }
    o = o.dpop_verified(bool::arbitrary(u)?);
    if bool::arbitrary(u)? {
        let action = MoqtAction::from_code(u.int_in_range(1..=9)?).expect("codes 1-9 exist");
        let namespace: Vec<Vec<u8>> = (0..u.int_in_range(0..=3)?)
            .map(|_| Vec::<u8>::arbitrary(u))
            .collect::<Result<_>>()?;
        let request = match u.int_in_range(0..=2)? {
            0 => MoqtRequest::session(action),
            1 => MoqtRequest::namespace(action, namespace),
            _ => MoqtRequest::track(action, namespace, Vec::<u8>::arbitrary(u)?),
        };
        o = o.verify_moqt(true).moqt_request(request);
        if bool::arbitrary(u)? {
            o = o.moqt_revalidation(MoqtRevalidation::MinInterval(u.int_in_range(0..=600)?));
        }
    }
    // Last, so the inputs already in the corpus still build the options
    // they did
    o = o.refuse_unchecked_claims(bool::arbitrary(u)?);
    Ok(o)
}

fn token(u: &mut Unstructured<'_>) -> Result<Option<Token>> {
    let builder = claims(u)?.into_iter().fold(
        TokenBuilder::new().algorithm(Algorithm::HmacSha256),
        |b, (key, value)| b.custom_cbor(key, value),
    );
    let Ok(signed) = builder.sign(b"fuzz-key-for-hmac-sha256-of-32-bytes") else {
        return Ok(None);
    };
    // Through the encoding, as a verifier receives it
    Ok(signed
        .to_bytes()
        .ok()
        .and_then(|b| Token::from_bytes(&b).ok()))
}

fn malformed(e: &Error) -> bool {
    matches!(
        e,
        Error::MalformedClaim { .. } | Error::UnsupportedVersion(_)
    )
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let (Ok(Some(token)), Ok(options)) = (token(&mut u), options(&mut u)) else {
        return;
    };
    let well_formed = token.check_well_formed(&options);
    let verified = token.verify_claims(&options);
    match &well_formed {
        Ok(()) => assert!(
            !verified.as_ref().is_err_and(malformed),
            "check_well_formed passed, but verify_claims found the token malformed: {verified:?}"
        ),
        Err(e) if malformed(e) || matches!(e, Error::InvalidOptions(_)) => assert!(
            verified.is_err(),
            "check_well_formed failed with {e:?}, but verify_claims passed"
        ),
        Err(e) => panic!("check_well_formed failed with an undocumented error: {e:?}"),
    }

    // Strict mode only adds rejections. Without it, not_relevant can't list
    // the claims it refuses, so those options are InvalidOptions instead.
    // Both at one time, so exp and nbf can't tell them apart.
    let at = options
        .clone()
        .now(options.now.unwrap_or_else(current_timestamp));
    let strict_options = at.clone().refuse_unchecked_claims(true);
    let strict = token.verify_claims(&strict_options);
    let lax = token.verify_claims(&at.refuse_unchecked_claims(false));
    if strict.is_ok() {
        assert!(
            matches!(lax, Ok(()) | Err(Error::InvalidOptions(_))),
            "refuse_unchecked_claims accepted a token the default refused: {lax:?}"
        );
    }
    // Strict mode checks the shape of each claim it would refuse, in
    // check_well_formed too, so a refusal after it passes isn't
    // MalformedClaim
    if token.check_well_formed(&strict_options).is_ok() {
        assert!(
            !strict.as_ref().is_err_and(malformed),
            "check_well_formed passed in strict mode, but verify_claims found the token \
             malformed: {strict:?}"
        );
    }
});
