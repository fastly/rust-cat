//! Checks the `js` feature on `wasm32-unknown-unknown`, where the clock and the
//! RSA-PSS salt randomness come from the JavaScript host.
//!
//! Runs under Node.js with `wasm-bindgen-test-runner` (installed with
//! `wasm-bindgen-cli`, at the same version as the `wasm-bindgen` crate):
//!
//! ```text
//! cargo test --target wasm32-unknown-unknown --features js --test wasm_js
//! ```
//!
//! On every other target this file compiles to nothing.
#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use common_access_token::{
    current_timestamp, Algorithm, Error, RegisteredClaims, Token, TokenBuilder,
    VerificationOptions, VerifyingKey,
};
use ct_codecs::{Base64, Decoder};
use wasm_bindgen_test::wasm_bindgen_test;

// Throwaway test keys, the same ones `src/tests.rs` uses (see the notes there).
const ES256_PRIVATE_KEY_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7BOlgwBOMKscTUCaG3RmlSCgUznDdxMn+9Pvoqp4pUOhRANCAARWMcvR3DnF1U15IvgcOyAxr3pJPfOHcF7ESuY+H+ya3LCH03PC1d99/XgN1ldF+wmMxVhY0w9iop10N6tNZDTg";
const ES256_PUBLIC_KEY_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVjHL0dw5xdVNeSL4HDsgMa96ST3zh3BexErmPh/smtywh9NzwtXfff14DdZXRfsJjMVYWNMPYqKddDerTWQ04A==";
const PS256_PRIVATE_KEY_B64: &str = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCHjA5iauwvo2sRB529iV1c+p+WuGFzk5EUGFFLYoIHxAwo/rSmZ2/D00epwb4WzOxA4c8+1QA+0rZIN35Fti9Wiunt0b1DgC0tuSglNzpEE5gjhTDcAWZOBPOCMt9pKEuuQC4eqBRxPoG5Y14dVi46/aQOQSqU5I0T3cbeLliTzjXkrvdqySFXMGpM9/I469SZRxZbDgB8wUcB2nTIuwOokjN/Vp+BpMM5QmR66J6aFNi8LqCmQv3grUI1kM1fqrC3az/YcyXcDvjinagyXsGYgW2ZpXIf2760UXv/bASAOO01sgI8zxbIDdG6Vd+7iPhr4b/v6QIj6rpuURFfns2LAgMBAAECggEAH9CdXbdYCZRzYHNnsGGqEtVWmQNdCEo2Lr/IcQfFmnoHGqYyE67Kmm2gb/VkHyjpOQ9nXAmVvakqlMfFsSoicU84uhPVNx9CO22uwRF18R2iQ5ATGEiR0TUzTLeRHbcSEGvLB3IPHkd8Hl327K7aOglntNrR2lHM1UFkWKkLLGHObPoLBSTQLjX5JkvtpUuBgnPVlfBUc5al9+CH+m/SiC4BvVWo4hiHEKCQgMIQ/Dh8UtS9Vk91FIizqKpqBXE6+PNmAnn9ZwRjZoRNBSLn0paAyiEXXdr5rV8zeYU0ktY40J9qWEFOJmTYII4pUK1U8tukrQ0w4LUm17f8zMkufQKBgQC7MGcSrbFWVjlEwA760sG6NKOZb5sL+2etIVAJyfSoGrwr8H4aQA1WFP+pmmlCWsLZj8qfTYSyocwfT/p9aY9Na7ftyks+q1QSsDF+D7frgxmITJeCSwiPa7jnOTrmReqAEOyPn8IlytHIhJbaPxzDxPf572QIAIBgsWhdygn21QKBgQC5X9agS0u2Joypz36ZIilbgbtgmSvFAE/22U0il+3GgXQbjmxPCip1UZm1cBgmLhq12bxU1xYxJpGVPWhEsmkIrOkEfNf/RYlSvVLzbuZLQxeB1g5FDrFb1EbaegrFznv/rFonyXMeRyJ7PHtDttfN5jxNTxTiV3BQ4uobgsai3wKBgFEiW6q26mSXnt7zuApzi1CgPEDnJPb+kyNxivWTOZ4baHBLHv1VwfILy/zBVtpR6J7QOmzt9pROmOEBk3sEY/6Ur/Y7dn3FWP14rRsMyRUlj82KFSl+SEmR0WU3YxYoO8oii8Z84nPrAx68iX4zWM5p82m7n0nwnbRLcQcl6Ue5AoGACjVN42viEnjS/DLx/MrVzjU5tVsZ/vJCdQyIY+RL8seENlREgKHFrso8lbJDki6tx9/isCVcEn7WO4qzKD1O7WxgNKAPYP5aTpUgcUllIzXhoIPCK2lguPbapANefoAdcfnyyQgd78fpDTJKc3MpNSx9m6BEPSalh77HN5afC68CgYBSHR2vz1GuUzHSgU+3xKqGSc+jlroetJ1dC5913Z+9eawW7QrRfmSod+JfEiJSw8eS+5/rGYjKihMtNPyqzadRvZtp0QGZrrm1k1/vqqeeH5Uq6AgH/2Djql4tUvC3gmgpHjY7RyPDv6v+u+L9C6MP0Nu5vVfQwpAmX9bsjn/Tjw==";
const PS256_PUBLIC_KEY_B64: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAh4wOYmrsL6NrEQedvYldXPqflrhhc5ORFBhRS2KCB8QMKP60pmdvw9NHqcG+FszsQOHPPtUAPtK2SDd+RbYvVorp7dG9Q4AtLbkoJTc6RBOYI4Uw3AFmTgTzgjLfaShLrkAuHqgUcT6BuWNeHVYuOv2kDkEqlOSNE93G3i5Yk8415K73askhVzBqTPfyOOvUmUcWWw4AfMFHAdp0yLsDqJIzf1afgaTDOUJkeuiemhTYvC6gpkL94K1CNZDNX6qwt2s/2HMl3A744p2oMl7BmIFtmaVyH9u+tFF7/2wEgDjtNbICPM8WyA3RulXfu4j4a+G/7+kCI+q6blERX57NiwIDAQAB";

const HMAC_KEY: &[u8] = b"wasm-js-test-key-at-least-32-bytes-long";

fn decode(b64: &str) -> Vec<u8> {
    Base64::decode_to_vec(b64, None).expect("valid base64 test key")
}

#[wasm_bindgen_test]
fn clock_reads_date_now() {
    let js_now = (js_sys::Date::now() / 1000.0) as u64;
    let now = current_timestamp();
    // Not SystemTime (which panics here), and not a stub returning 0.
    assert!(now > 1_700_000_000, "implausible timestamp {now}");
    assert!(now.abs_diff(js_now) <= 1, "{now} vs Date.now() {js_now}");
}

#[wasm_bindgen_test]
fn exp_and_nbf_use_the_host_clock() {
    let now = current_timestamp();
    let options = VerificationOptions::new();

    let valid = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_not_before(now))
        .expires_in_secs(3600)
        .sign(HMAC_KEY)
        .unwrap();
    // expires_in_secs reads the clock again, possibly a second later.
    let exp = valid.expiration().expect("exp");
    assert!(
        (now + 3600..=current_timestamp() + 3600).contains(&exp),
        "exp {exp} not within an hour of {now}"
    );
    valid.verify_claims(&options).unwrap();

    let expired = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_expiration(now - 60))
        .sign(HMAC_KEY)
        .unwrap();
    assert!(matches!(
        expired.verify_claims(&options),
        Err(Error::Expired)
    ));

    let not_yet = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .registered_claims(RegisteredClaims::new().with_not_before(now + 3600))
        .sign(HMAC_KEY)
        .unwrap();
    assert!(matches!(
        not_yet.verify_claims(&options),
        Err(Error::NotYetValid)
    ));
}

/// Signs with `alg`, round-trips through bytes, verifies with `key`, and returns
/// the signature.
fn sign_and_verify(alg: Algorithm, signing_key: &[u8], key: VerifyingKey<'_>) -> Vec<u8> {
    let bytes = TokenBuilder::new()
        .algorithm(alg)
        .registered_claims(RegisteredClaims::new().with_issuer("wasm"))
        .expires_in_secs(60)
        .sign(signing_key)
        .unwrap()
        .to_bytes()
        .unwrap();
    let token = Token::from_bytes(&bytes).unwrap();
    token.verify_with_key(key).unwrap();
    token.verify_claims(&VerificationOptions::new()).unwrap();
    token.signature
}

#[wasm_bindgen_test]
fn hs256_round_trip() {
    sign_and_verify(
        Algorithm::HmacSha256,
        HMAC_KEY,
        VerifyingKey::HmacSha256(HMAC_KEY),
    );
}

#[wasm_bindgen_test]
fn es256_round_trip() {
    let (private_key, public_key) = (decode(ES256_PRIVATE_KEY_B64), decode(ES256_PUBLIC_KEY_B64));
    sign_and_verify(
        Algorithm::Es256,
        &private_key,
        VerifyingKey::Es256(&public_key),
    );
}

#[wasm_bindgen_test]
fn ps256_round_trip_uses_host_randomness() {
    let (private_key, public_key) = (decode(PS256_PRIVATE_KEY_B64), decode(PS256_PUBLIC_KEY_B64));
    let first = sign_and_verify(
        Algorithm::Ps256,
        &private_key,
        VerifyingKey::Ps256(&public_key),
    );
    let second = sign_and_verify(
        Algorithm::Ps256,
        &private_key,
        VerifyingKey::Ps256(&public_key),
    );
    // The PSS salt comes from crypto.getRandomValues, so the signatures differ.
    assert_ne!(first, second);
}
