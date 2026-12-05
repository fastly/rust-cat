//! The encoded example tokens of CTA-5007-B (section 4.9.1.2 and Annex A),
//! checked against the Annex B example keys.
//!
//! Only the encoded tokens and the Annex B keys are taken from the
//! specification, as data, each cited by section. The claim values asserted
//! below were read back from those tokens. CTA-5007-B 3.1 notes that its
//! examples encode the proposed composite claims ("and", "or", ...) under an
//! invalid claim key; these tokens use key 0 for them.

use crate::{
    cat_keys, catr, cwt_keys, header::Algorithm, CborValue, Error, MapKey, Token,
    VerificationOptions, VerifyingKey,
};
use ct_codecs::{Base64, Base64UrlSafe, Base64UrlSafeNoPadding, Decoder, Hex};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Annex B keys
// ---------------------------------------------------------------------------

/// CTA-5007-B B.3: the HMAC-SHA256 key ("xyzzy"), base64
const ANNEX_B_HMAC_KEY_B64: &str = "i2p+my+r4Cne2k/1E/Isz6yP/RajEXBAtr+kMlbuZOc=";

/// CTA-5007-B B.2: the 3072-bit RSA public key ("def456"), SPKI DER, base64
const ANNEX_B_RSA_SPKI_B64: &str = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAkbPhQmOQgvp6FOfF5Awu83As7VE2PTbienLi7I82W6XUR4brJhEU5ZB7ihJsGzwVZpn+ZJxmWQmPkuGAmJPYClMXDvkkAxlziVAM8x7T17WUcqpuQYaHgBa8/7gy5bZafCQhfAy7sgE5bv7rEoCb+kwwnEt7fhq0XWd3cyj3xdhu1rpZ5/31ifKgEjgCJM3WRSi/6JmFV6IWLCsqNHc/pF+cAKMv2y3AP4/ql5iGxFiNsNmTqN+VVsuMxvidyXplsnJDD4L5ijICK05pK+5XwLeKFCHsDYwF0/K0VBsVXqzGdfomxGlVhThYt+zcdSbi6gjxSovpNRfB7nGuWxz1hH6E1J5U0VJvl0Z0OGCK1uUzwXAng4mEr09RAkukFRp6kFmUmDpxywByrtfNEBCkWtnlkSkm9IVDzlaH6byBIy434HSem5wwPBDvQ1qGeBPC44VtV1JmvQxDzJC7e7MQo6HL5XEHqaXWPhcYkoX4O5W2ToxlOduTEeimYxhCa/FfAgMBAAE=";

/// CTA-5007-B B.1: the "ES256" public key ("abc123") as published, SPKI DER,
/// base64. Kept only to pin down the erratum described on
/// [`DERIVED_P256_SPKI_B64`].
const ANNEX_B_EC_SPKI_B64: &str = "MFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAECwP++YTSZeYhCIOodY2U2fylTqd7b9jWptatWIXTe25VYGv8bRYv0Ojq2UkNlL/MeOz/DzAFDZ6VDD2JF8LzHA==";

/// Erratum in CTA-5007-B B.1: the key published for ES256 is on secp256k1
/// (curve OID 1.3.132.0.10), not P-256, so it can't verify an ES256
/// signature. The examples were in fact signed by using the same private
/// scalar on P-256. This is the P-256 public key for that scalar (scalar times
/// the P-256 generator), SPKI DER, base64. It was derived once, offline, from
/// the Annex B private key, which is deliberately not embedded here.
const DERIVED_P256_SPKI_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbg6feR1RyzBApHYf3SCYQlz00+9hNMFTO0w55NgvMqLcuMTM4fI3oJ4tjbLZI7ao6nvqmK7Tk18qr8c0gnOXHg==";

// ---------------------------------------------------------------------------
// Encoded tokens (base64url, as printed in the specification)
// ---------------------------------------------------------------------------

/// CTA-5007-B 4.9.1.2: the token carried in the example's redirect target
const S4_9_1_2: &str = "0oRLogEmBEZhYmMxMjOgWGOkAW9jZG4uZXhhbXBsZS5jb20GGmVT8QoZATiiAYIAcGF1dGguZXhhbXBsZS5uZXQCggBhLxkBQIF4KGh0dHBzOi8vY29udGVudC5leGFtcGxlLm5ldC9zb21lL2NvbnRlbnRYQKdEuQvf417HIXevB921vjz-TKIfbh0vjuWyZYyhM9LPR2s2S4xWbEXl_1crbWqfv5dTu2-mRI9ds1B8_hGHyGw";

/// CTA-5007-B A.2: the renewed token
const A2: &str = "0oRLogEmBEZhYmMxMjOgWQEDpgCBogQaZVP_EBkBQqEEghkBM6FoTG9jYXRpb26CeCZodHRwczovL2JyYW5kLmV4YW1wbGUuY29tL2F1dGg_cmV0dXJuPQABb2Nkbi5leGFtcGxlLm5ldAQaZVPyDxkBOKEDoQFxL3BhdGgvdG8vY29udGVudC8ZAUKhBIIZATOhaExvY2F0aW9ugngmaHR0cHM6Ly9icmFuZC5leGFtcGxlLmNvbS9hdXRoP3JldHVybj0AGQFDpQABARkBLAIYHgN3Q1RBLUNvbW1vbi1BY2Nlc3MtVG9rZW4Fg3ZQYXRoPS9wYXRoL3RvL2NvbnRlbnQvaEh0dHBPbmx5ZlNlY3VyZVhABX5b19mxcMlEdyB5xik90bJuiavGRQwFn2oJxDuanl46FzA7XXnX05u89l11Cvn1gcumjENKJDCZCd54_VBsmg";

/// CTA-5007-B A.3: the same claims signed three ways
const A3_ES256: &str = "0oRDoQEmoFghogQaZVPxABkBOKEDoQFyL2IwNGM4MGJmNzRmZjAyYjQvWEDVGGAUXf_umBNaCwvXTr6vu9zqIuK-N3Cn8AqMq7gJD9PE9V2NyR7Nswch-Y7tY6dDf6gCKGuUEoJXt1PfNudF";
const A3_PS256: &str = "0oREoQE4JKBYIaIEGmVT8QAZATihA6EBci9iMDRjODBiZjc0ZmYwMmI0L1kBgAHDw7K6jWc72GXVM9Y0qkShGYZsT7fD6dW3wRKfd7NGM7_ZLizUT3PWOkbpHIOUlKM8XzfFrMO1bfldedskhlb556s2mRNUMwUl-dGYf6yEpcgRsX4vyR1qBuZropgm34-uAot-cdJ2rYibprOITlgVIFskFv_6egRLnPjoEF0hgMBLVAnnP8vqAb_OLGL3FR8WdxLdCom3X1ZpAysYqBMceTC-jdvbx9rNP8mKihlfMQx8zS57tRZNAuLBznPlNEuJjS4kZoIe8URDUYkL9YxU-oU2TX4lj3XSjv7OUaUvAyDNMen2zKCIFzs1m8wE1h1kz2b7JM0E2oFNGy1pBufQI3yjXBjrbwsKhum9tiHbiHeg70abLqWw6PRAVX2agI-YmQ1Fx_c3VZ6GksuUZvd4wOaRYzKSQAhlL7M26mktza6PQxyA5p5ANZrzymK0b4CYWEmgv07reJB_ocEBQ4SU9zEWudcqZle4DUgMRpLU-a-mZ5BAX84do5PTqsBNlQ";
const A3_HMAC: &str = "0YRDoQEFoFghogQaZVPxABkBOKEDoQFyL2IwNGM4MGJmNzRmZjAyYjQvWCDrzYuMLoWS2FuuX2tHdGlm3EZczlfhU3_lNeALlWhE6Q";

/// CTA-5007-B A.6
const A6: &str = "0oRLogEmBEZhYmMxMjOgWEmlAXFicmFuZC5leGFtcGxlLmNvbQQaZVPxAAdQlLWLezhYtl_2VMlr2MhXXBkBNAEZATihA6EBcS9wYXRoL3RvL2NvbnRlbnQvWEC56L_dPH6a2E5ks2SrAsUZ8ISYzqTISyChjMUlDMiST_rfkc3Kl7RLwoYjs5vk-GAkvRNQEwv9oNMf36ib19x4";

/// CTA-5007-B A.7
const A7: &str = "0oRLogEmBEZhYmMxMjOgWDukAXFicmFuZC5leGFtcGxlLmNvbQQaZVPxABkBGmQ5dmMwGQE4oQOhAXEvcGF0aC90by9jb250ZW50L1hAq6lBYR95F2QEkbO0Dif4hbD4FfyCz0k81FPA9Y_05BRRkYlvPsQDiHw0dXfybXGlxJY1o0M2qR69Uzu7xBTyxA";

/// CTA-5007-B A.8
const A8: &str = "0oRLogEmBEZhYmMxMjOgWGSmAIKhGQE4oQihAGQubXBkoRkBOKEIoQBkLm1wNAFxYnJhbmQuZXhhbXBsZS5jb20EGmVT8QAHUDLOk758S5EsDHT5bG8fAZkZATihA6EBbS9GVTFCcEJ1c2d1TS8ZATyBYmZyWEAQL5_HdaYfO-0Nu1-OdlAJezk-jzzWiWpfZYtua7JBNzZ3IDGocXrrAw43PJxDXKD_nd4VaWj0FgPMbSYPdtFO";

/// CTA-5007-B A.10. In the printed token a line break falls right after
/// "JiSV-", so the "-" is easily mistaken for a line-break hyphen and dropped
/// when the token is unwrapped (as happened in an earlier copy). It's part of
/// the token ("JiSV-cyAo"); without it the bytes are corrupt.
const A10: &str = "0oRLogEmBEZhYmMxMjOgWDWkAXFicmFuZC5leGFtcGxlLmNvbQQaZVPxAAUaZVPv1BkBDqEDoQFtL0ZVMUJwQnVzZ3VNL1hAPFaS6qDgT4zGA1R8JiSV-cyAoDsq4fQBIobGYFvOck6ACSuZUFdsVY7EKC2te54Fw78r1-suLsL0hG6a07Wt1Q";

/// CTA-5007-B A.11
const A11: &str = "0oRLogEmBEZhYmMxMjOgWFGjAIKiBBplU_E8GQE4oQihAGQubXBkogQaZVP_EBkBOKEIoQBkLm1wNAFxYnJhbmQuZXhhbXBsZS5jb20ZATihA6EBbS9GVTFCcEJ1c2d1TS9YQC6kHctu3bCAN1KA1sk7of5AQ1KX_hn_pgiqBBau_53XosOruWuqSiRwvwpNMQ7jXE35GVtCsD07C_bMLZyUBd4";

/// CTA-5007-B A.12
const A12: &str = "0oRLogEmBEZhYmMxMjOgWImkAIKiBBplU_E8GQE4oQihAGQubXBkoRkBOKEIoQBkLm1wNAQaZVPxPBkBOKEDoQFtL0ZVMUJwQnVzZ3VNLxkBQ6UAAQEZASwCGDwDd0NUQS1Db21tb24tQWNjZXNzLVRva2VuBYNyUGF0aD0vRlUxQnBCdXNndU0vaEh0dHBPbmx5ZlNlY3VyZVhAIuma19ahcYvZ8Z6u1_7VxZ5P5pxj2y4HNgUJUR9KoPW4VOLL2G3J_pemhDh3RRSEdK5HdoncLFZoqpSSbhBg6Q";

/// CTA-5007-B A.13. Unlike the others, this one is padded base64url (the
/// specification percent-encodes the "=" padding in its example URI).
const A13_PADDED: &str = "0oRLogEmBEZhYmMxMjOgWDWmBBplU_EAGQEsARkBLRj1GQEuGCAZAS8aCgsMDRkBOKEDoQFwL2IwNGM4MGJmNzRmZjAyL1hA_OVBlXaB3pE0Ws6grw-RYONXzyERIy3BLGNQEDMVwNwqYX2Cad1YMBqVHHYBx40GY0j4wXT2hDOWEmK-5yREjg==";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Base64url without padding, as most Annex A tokens are printed
fn b64url(s: &str) -> Vec<u8> {
    Base64UrlSafeNoPadding::decode_to_vec(s, None).expect("base64url")
}

fn hmac_key() -> Vec<u8> {
    Base64::decode_to_vec(ANNEX_B_HMAC_KEY_B64, None).unwrap()
}

fn rsa_spki() -> Vec<u8> {
    Base64::decode_to_vec(ANNEX_B_RSA_SPKI_B64, None).unwrap()
}

fn p256_spki() -> Vec<u8> {
    Base64::decode_to_vec(DERIVED_P256_SPKI_B64, None).unwrap()
}

/// Decode a token and check its ES256 signature with the derived P-256 key
fn es256_token(bytes: &[u8]) -> Token {
    let token = Token::from_bytes(bytes).expect("decode");
    token
        .verify_with_key(VerifyingKey::Es256(&p256_spki()))
        .expect("ES256 signature verifies");
    token
}

fn text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

fn map(entries: Vec<(i32, CborValue)>) -> CborValue {
    CborValue::map(entries.into_iter().collect::<BTreeMap<_, _>>())
}

/// A catu claim value with a single `{component: {match_type: value}}`
fn catu1(component: i32, match_type: i32, value: &str) -> CborValue {
    map(vec![(component, map(vec![(match_type, text(value))]))])
}

/// The `kid` "abc123" that Annex A's ES256 tokens carry in the protected
/// header
fn assert_kid_abc123(token: &Token) {
    assert_eq!(
        token.header.key_id().map(|k| k.as_bytes().to_vec()),
        Some(b"abc123".to_vec())
    );
}

/// Unix times around the examples' expiry of 1700000000
const BEFORE_EXP: u64 = 1_699_999_800;
const AT_EXP: u64 = 1_700_000_000;

fn at(now: u64) -> VerificationOptions {
    VerificationOptions::new().now(now)
}

// ---------------------------------------------------------------------------
// Annex B
// ---------------------------------------------------------------------------

#[test]
fn annex_b_es256_key_is_not_a_p256_key() {
    // The erratum behind DERIVED_P256_SPKI_B64: the published key's
    // algorithm parameters name secp256k1 (OID 1.3.132.0.10, DER 06 05 2b 81
    // 04 00 0a), so it's rejected as an ES256 key. The derived key is a valid
    // P-256 key.
    let published = Base64::decode_to_vec(ANNEX_B_EC_SPKI_B64, None).unwrap();
    let secp256k1_oid = Hex::decode_to_vec("06052b8104000a", None).unwrap();
    assert!(published
        .windows(secp256k1_oid.len())
        .any(|w| w == secp256k1_oid.as_slice()));
    assert!(VerifyingKey::es256_spki(&published).is_err());

    let derived = p256_spki();
    assert!(VerifyingKey::es256_spki(&derived).is_ok());
    // Both keys have the same length (65-byte SEC1 point) but different
    // points: the derivation isn't a re-labelling of the published point.
    assert_ne!(
        published[published.len() - 64..],
        derived[derived.len() - 64..]
    );

    // An A.3 token verifies with the derived key, and not with the
    // published one.
    let token = Token::from_bytes(&b64url(A3_ES256)).unwrap();
    assert!(token.verify_with_key(VerifyingKey::Es256(&derived)).is_ok());
    assert!(token
        .verify_with_key(VerifyingKey::Es256(&published))
        .is_err());
}

#[test]
fn annex_b_hmac_and_rsa_keys_are_well_formed() {
    assert!(VerifyingKey::hmac_sha256(&hmac_key()).is_ok());
    assert!(VerifyingKey::ps256_spki(&rsa_spki()).is_ok());
}

// ---------------------------------------------------------------------------
// A.3: one claim set, three algorithms
// ---------------------------------------------------------------------------

const A3_URI: &str = "https://cdn.example.com/b04c80bf74ff02b4/manifest.m3u8";

/// The three A.3 tokens, each decoded and checked with its Annex B key
fn a3_tokens() -> [(&'static str, Token); 3] {
    let es256 = es256_token(&b64url(A3_ES256));

    let ps256 = Token::from_bytes(&b64url(A3_PS256)).expect("decode PS256");
    ps256
        .verify_with_key(VerifyingKey::Ps256(&rsa_spki()))
        .expect("PS256 signature verifies");

    let hmac = Token::from_bytes(&b64url(A3_HMAC)).expect("decode HMAC");
    hmac.verify_with_key(VerifyingKey::HmacSha256(&hmac_key()))
        .expect("HMAC verifies");

    [("ES256", es256), ("PS256", ps256), ("HMAC", hmac)]
}

#[test]
fn a3_trio_signatures_verify() {
    let [(_, es256), (_, ps256), (_, hmac)] = a3_tokens();
    assert_eq!(es256.header.algorithm(), Some(Algorithm::Es256));
    assert_eq!(ps256.header.algorithm(), Some(Algorithm::Ps256));
    assert_eq!(hmac.header.algorithm(), Some(Algorithm::HmacSha256));

    // These three tokens leave out the kid, so the key has to be known from
    // configuration. Each still fails under another algorithm's key.
    for token in [&es256, &ps256, &hmac] {
        assert!(token.header.key_id().is_none());
    }
    assert!(es256
        .verify_with_key(VerifyingKey::HmacSha256(&hmac_key()))
        .is_err());
    assert!(hmac
        .verify_with_key(VerifyingKey::Es256(&p256_spki()))
        .is_err());
}

#[test]
fn a3_trio_payloads_are_byte_identical() {
    let [(_, es256), (_, ps256), (_, hmac)] = a3_tokens();
    let payload = es256.get_payload_bytes().unwrap();
    assert_eq!(ps256.get_payload_bytes().unwrap(), payload);
    assert_eq!(hmac.get_payload_bytes().unwrap(), payload);
}

#[test]
fn a3_trio_claims() {
    for (name, token) in a3_tokens() {
        assert_eq!(token.expiration(), Some(AT_EXP), "{name}");
        assert_eq!(token.issuer(), None, "{name}");
        assert_eq!(
            token.get_custom_claim(cat_keys::CATU),
            Some(&catu1(3, 1, "/b04c80bf74ff02b4/")),
            "{name}"
        );
        assert_eq!(token.claims.custom.len(), 1, "{name}");

        let catu = |now| at(now).verify_catu(true).uri(A3_URI);
        assert!(token.verify_claims(&catu(BEFORE_EXP)).is_ok(), "{name}");
        assert!(
            matches!(token.verify_claims(&catu(AT_EXP)), Err(Error::Expired)),
            "{name}"
        );
        // A path outside the prefix is refused
        assert!(
            matches!(
                token.verify_claims(
                    &at(BEFORE_EXP)
                        .verify_catu(true)
                        .uri("https://cdn.example.com/other/manifest.m3u8")
                ),
                Err(Error::InvalidUriClaim(_))
            ),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------
// A.6, A.7, A.8, A.10, A.11, A.12, A.13 (ES256, kid "abc123")
// ---------------------------------------------------------------------------

#[test]
fn a6_cti_and_catreplay() {
    let token = es256_token(&b64url(A6));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("brand.example.com"));
    assert_eq!(token.expiration(), Some(AT_EXP));
    assert_eq!(
        token.claims.registered.cti.as_deref(),
        Some(
            Hex::decode_to_vec("94b58b7b3858b65ff654c96bd8c8575c", None)
                .unwrap()
                .as_slice()
        )
    );
    assert_eq!(token.get_custom_int(cat_keys::CATREPLAY), Some(1));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/path/to/content/"))
    );

    // catreplay 1: the first use is accepted and a reuse is refused
    let replay = |seen| {
        at(BEFORE_EXP)
            .verify_catu(true)
            .uri("http://brand.cdn.example.com/path/to/content/manifest.m3u8")
            .verify_catreplay(true)
            .token_seen_before(seen)
    };
    assert!(token.verify_claims(&replay(false)).is_ok());
    assert!(matches!(
        token.verify_claims(&replay(true)),
        Err(Error::ReplayViolation(_))
    ));
}

#[test]
fn a7_geohash() {
    let token = es256_token(&b64url(A7));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("brand.example.com"));
    assert_eq!(token.expiration(), Some(AT_EXP));
    assert_eq!(token.get_custom_string(cat_keys::GEOHASH), Some("9vc0"));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/path/to/content/"))
    );
    // geohash isn't evaluated by verify_claims: it's only decoded. The
    // token restricts the path (catu), so the request URI must be given.
    assert!(token
        .verify_claims(&at(BEFORE_EXP).uri("https://cdn.example.com/path/to/content/a.m3u8"))
        .is_ok());
    assert!(matches!(
        token.verify_claims(&at(BEFORE_EXP)),
        Err(Error::UnverifiedClaim(_))
    ));
}

/// The composite ("or") claim in A.8, A.11 and A.12: two alternative claim
/// sets restricting the extension to ".mpd" or ".mp4", with an optional exp in
/// each
fn or_by_extension(mpd_exp: Option<i64>, mp4_exp: Option<i64>) -> CborValue {
    let alternative = |ext: &str, exp: Option<i64>| {
        let mut entries = vec![(cat_keys::CATU, catu1(8, 0, ext))];
        if let Some(exp) = exp {
            entries.push((cwt_keys::EXP, CborValue::Integer(exp)));
        }
        map(entries)
    };
    CborValue::Array(vec![
        alternative(".mpd", mpd_exp),
        alternative(".mp4", mp4_exp),
    ])
}

#[test]
fn a8_geoiso3166_with_unknown_composite_claim() {
    let token = es256_token(&b64url(A8));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("brand.example.com"));
    assert_eq!(token.expiration(), Some(AT_EXP));
    assert_eq!(
        token.claims.registered.cti.as_deref(),
        Some(
            Hex::decode_to_vec("32ce93be7c4b912c0c74f96c6f1f0199", None)
                .unwrap()
                .as_slice()
        )
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATGEOISO3166),
        Some(&CborValue::Array(vec![text("fr")]))
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/FU1BpBusguM/"))
    );

    // The "or" at key 0 decodes as an ordinary unknown claim and isn't
    // evaluated (CTA-5007-B 4.5: claims a recipient doesn't understand are
    // ignored). So a ".ts" request, which the "or" would refuse, is accepted
    // on the base catu alone. If composite claims are ever given real keys,
    // ignoring one would be fail-open and this must become real evaluation.
    assert_eq!(
        token.get_custom_claim(0),
        Some(&or_by_extension(None, None))
    );
    assert!(token
        .verify_claims(
            &at(BEFORE_EXP)
                .verify_catu(true)
                .uri("https://edge.cdn.example.com/FU1BpBusguM/frag01.ts")
        )
        .is_ok());
}

#[test]
fn a10_time_window() {
    let token = es256_token(&b64url(A10));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("brand.example.com"));
    assert_eq!(token.not_before(), Some(1_699_999_700));
    assert_eq!(token.expiration(), Some(AT_EXP));

    assert!(token.verify_claims(&at(BEFORE_EXP)).is_ok());
    assert!(token.verify_claims(&at(1_699_999_700)).is_ok());
    assert!(matches!(
        token.verify_claims(&at(1_699_999_699)),
        Err(Error::NotYetValid)
    ));
    assert!(matches!(
        token.verify_claims(&at(AT_EXP)),
        Err(Error::Expired)
    ));
}

#[test]
fn a10_path_restriction_is_under_the_wrong_key() {
    // Spec erratum: A.10's token carries its path restriction under claim key
    // 270 rather than catu (312). 270 is an unknown claim here, so the
    // restriction isn't enforced: any path is accepted, even with catu
    // verification on.
    let token = es256_token(&b64url(A10));
    assert!(!token.has_custom_claim(cat_keys::CATU));
    assert_eq!(
        token.get_custom_claim(270),
        Some(&catu1(3, 1, "/FU1BpBusguM/"))
    );
    for uri in [
        "https://cdn.example.com/FU1BpBusguM/timed.m3u8",
        "https://cdn.example.com/elsewhere/timed.m3u8",
    ] {
        assert!(
            token
                .verify_claims(&at(BEFORE_EXP).verify_catu(true).uri(uri))
                .is_ok(),
            "{uri}"
        );
    }
}

#[test]
fn a11_expiry_only_inside_the_composite_claim() {
    let token = es256_token(&b64url(A11));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("brand.example.com"));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/FU1BpBusguM/"))
    );
    assert_eq!(
        token.get_custom_claim(0),
        Some(&or_by_extension(Some(1_700_000_060), Some(1_700_003_600)))
    );

    // The base claim set has no exp: both expiries are inside the "or" at key
    // 0, which is ignored as an unknown claim. So the token is accepted long
    // after both of them, unless the verifier requires an exp. If composite
    // claims get real keys, ignoring them would be fail-open here.
    assert_eq!(token.expiration(), None);
    let late = 1_700_003_600 + 86_400;
    let uri = "https://cdn.example.com/FU1BpBusguM/content.mpd";
    assert!(token
        .verify_claims(&at(late).verify_catu(true).uri(uri))
        .is_ok());
    assert!(matches!(
        token.verify_claims(&at(late).require_exp(true)),
        Err(Error::MissingClaim(_))
    ));
}

#[test]
fn a12_catr_and_composite_claim() {
    let token = es256_token(&b64url(A12));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), None);
    assert_eq!(token.expiration(), Some(1_700_000_060));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/FU1BpBusguM/"))
    );
    assert_eq!(
        token.get_custom_claim(0),
        Some(&or_by_extension(Some(1_700_000_060), None))
    );

    // catr: cookie renewal (type 1), adding 300 s to exp, a deadline of 60,
    // the cookie name, and three extra cookie attributes. The crate's own
    // cookie-renewal helper builds the same value.
    let expected = catr::create(catr::cookie_renewal(
        300,
        Some(60),
        Some("CTA-Common-Access-Token"),
        Some(vec!["Path=/FU1BpBusguM/", "HttpOnly", "Secure"]),
    ))
    .unwrap();
    assert_eq!(token.get_custom_claim(cat_keys::CATR), Some(&expected));
    let CborValue::Map(params) = token.get_custom_claim(cat_keys::CATR).unwrap() else {
        panic!("catr is a map");
    };
    assert_eq!(
        params.keys().cloned().collect::<Vec<_>>(),
        [0, 1, 2, 3, 5].map(MapKey::Int)
    );

    let uri = "https://cdn.example.com/FU1BpBusguM/content.mpd";
    assert!(token
        .verify_claims(&at(1_700_000_059).verify_catu(true).uri(uri))
        .is_ok());
    assert!(matches!(
        token.verify_claims(&at(1_700_000_060)),
        Err(Error::Expired)
    ));
}

#[test]
fn a13_cat_and_watermarking_claims() {
    // Padded base64url: the padded and unpadded decodings agree, and the
    // unpadded decoder rejects the padding.
    let bytes = Base64UrlSafe::decode_to_vec(A13_PADDED, None).expect("padded base64url");
    assert_eq!(bytes, b64url(A13_PADDED.trim_end_matches('=')));
    assert!(Base64UrlSafeNoPadding::decode_to_vec(A13_PADDED, None).is_err());

    let token = es256_token(&bytes);
    assert_kid_abc123(&token);
    assert_eq!(token.expiration(), Some(AT_EXP));
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&catu1(3, 1, "/b04c80bf74ff02/"))
    );
    // Watermarking token claims 300-303: version, vendor, pattern length,
    // pattern
    assert_eq!(token.get_custom_int(300), Some(1));
    assert_eq!(token.get_custom_int(301), Some(245));
    assert_eq!(token.get_custom_int(302), Some(32));
    assert_eq!(token.get_custom_int(303), Some(0x0a0b_0c0d));

    // They're unknown to CAT processing, so they don't affect verification
    let uri = "https://cdn.example.com/b04c80bf74ff02/content.m3u8";
    assert!(token
        .verify_claims(&at(BEFORE_EXP).verify_catu(true).uri(uri))
        .is_ok());
}

// ---------------------------------------------------------------------------
// 4.9.1.2 and A.2: tokens the crate can't fully process
// ---------------------------------------------------------------------------

#[test]
fn s4_9_1_2_malformed_catu_is_rejected() {
    // The signature is good, but the example's catu is malformed (a spec
    // erratum): each component holds a [match type, value] array where a
    // {match type: value} map belongs, and "/" sits under component 2 (port)
    // where a path (3) was presumably meant. verify_catu refuses it.
    let token = es256_token(&b64url(S4_9_1_2));
    assert_kid_abc123(&token);
    assert_eq!(token.issuer(), Some("cdn.example.com"));
    assert_eq!(token.issued_at(), Some(1_700_000_010));
    assert_eq!(token.expiration(), None);
    assert_eq!(
        token.get_custom_claim(cat_keys::CATU),
        Some(&map(vec![
            (
                1,
                CborValue::Array(vec![CborValue::Integer(0), text("auth.example.net")])
            ),
            (2, CborValue::Array(vec![CborValue::Integer(0), text("/")])),
        ]))
    );
    assert_eq!(
        token.get_custom_claim(cat_keys::CATIFDATA),
        Some(&CborValue::Array(vec![text(
            "https://content.example.net/some/content"
        )]))
    );

    match token.verify_claims(
        &at(1_700_000_010)
            .verify_catu(true)
            .uri("https://auth.example.net/"),
    ) {
        Err(Error::MalformedClaim { claim, reason: msg }) if claim == "catu" => {
            assert!(msg.contains("not a map"), "{msg}")
        }
        other => panic!("expected a malformed catu, got {other:?}"),
    }
    // Without a URI the token fails closed (it has no exp, so nothing else
    // would reject it), and the claim is still reported as malformed rather
    // than unverified.
    assert!(matches!(
        token.verify_claims(&at(1_700_000_010)),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catu"
    ));
}

#[test]
fn annex_a_catu_claims_are_typed_and_re_encode_byte_identically() {
    use crate::{CatuClaim, UriComponent, UriMatch};

    let path_prefix = |prefix: &str| {
        CatuClaim::new()
            .with(UriComponent::Path, UriMatch::Prefix(prefix.into()))
            .unwrap()
    };
    let extension = |ext: &str| {
        CatuClaim::new()
            .with(UriComponent::Extension, UriMatch::Exact(ext.into()))
            .unwrap()
    };
    let [(_, a3_es256), (_, a3_ps256), (_, a3_hmac)] = a3_tokens();
    let mut tokens = vec![
        ("A.3 ES256", a3_es256, path_prefix("/b04c80bf74ff02b4/")),
        ("A.3 PS256", a3_ps256, path_prefix("/b04c80bf74ff02b4/")),
        ("A.3 HMAC", a3_hmac, path_prefix("/b04c80bf74ff02b4/")),
    ];
    for (name, token, prefix) in [
        ("A.6", A6, "/path/to/content/"),
        ("A.7", A7, "/path/to/content/"),
        ("A.8", A8, "/FU1BpBusguM/"),
        ("A.11", A11, "/FU1BpBusguM/"),
        ("A.12", A12, "/FU1BpBusguM/"),
    ] {
        tokens.push((name, es256_token(&b64url(token)), path_prefix(prefix)));
    }
    let a13 = Base64UrlSafe::decode_to_vec(A13_PADDED, None).unwrap();
    tokens.push(("A.13", es256_token(&a13), path_prefix("/b04c80bf74ff02/")));

    for (name, token, expected) in tokens {
        let claim = token.catu_claim().unwrap().expect(name);
        assert_eq!(claim, expected, "{name}");

        // Replace every catu claim, including those in the composite claim's
        // alternatives (A.8, A.11, A.12), with its typed re-encoding: the
        // payload re-encodes to the signed bytes.
        let mut claims = token.claims.to_map();
        claims.insert(cat_keys::CATU.into(), claim.to_cbor());
        if let Some(CborValue::Array(alternatives)) = claims.get_mut(&MapKey::from(0)) {
            assert_eq!(alternatives.len(), 2, "{name}: two alternatives");
            for (alternative, ext) in alternatives.iter_mut().zip([".mpd", ".mp4"]) {
                let CborValue::Map(alternative) = alternative else {
                    panic!("{name}: an alternative is a map");
                };
                let catu =
                    CatuClaim::from_cbor(&alternative[&MapKey::from(cat_keys::CATU)]).unwrap();
                assert_eq!(catu, extension(ext), "{name}");
                alternative.insert(cat_keys::CATU.into(), catu.to_cbor());
            }
        }
        assert_eq!(
            crate::token::encode_map(&claims).unwrap(),
            token.get_payload_bytes().unwrap(),
            "{name}"
        );
    }

    // A.10's path restriction, under the wrong key (see
    // a10_path_restriction_is_under_the_wrong_key), is a well-formed claim.
    let a10 = es256_token(&b64url(A10));
    assert_eq!(
        CatuClaim::from_cbor(a10.get_custom_claim(270).unwrap()).unwrap(),
        path_prefix("/FU1BpBusguM/")
    );

    // 4.9.1.2's malformed claim is rejected as verification rejects it.
    let token = es256_token(&b64url(S4_9_1_2));
    assert!(matches!(
        token.catu_claim(),
        Err(Error::MalformedClaim { claim, reason: msg }) if claim == "catu" && msg == "Match conditions for host is not a map"
    ));
}

#[test]
fn a2_catif_with_text_header_names() {
    // A.2's catif claim (322), both at the top level and inside the
    // composite claim at key 0, maps exp to [status, {header name: value}].
    // The header names ("Location") are text map keys, as CTA-5007-B §4.9.1
    // specifies; before 0.7.0 the whole token was refused.
    //
    // Separately (spec erratum, not part of the token): the base64
    // "return=" value in A.2's example redirect decodes with a trailing
    // newline after the URL.
    let token = es256_token(&b64url(A2));
    assert_kid_abc123(&token);
    assert_eq!(
        token.claims.registered.iss.as_deref(),
        Some("cdn.example.net")
    );
    assert_eq!(token.expiration(), Some(1_700_000_271));

    let redirect = CborValue::map([(
        MapKey::from(cwt_keys::EXP),
        CborValue::Array(vec![
            CborValue::Integer(307),
            CborValue::map([(
                "Location",
                CborValue::Array(vec![
                    text("https://brand.example.com/auth?return="),
                    CborValue::Integer(0),
                ]),
            )]),
        ]),
    )]);
    let catif = token.get_custom_claim(cat_keys::CATIF).unwrap();
    assert_eq!(catif, &redirect);
    // The catif builder produces the same claim.
    let built = crate::catif::create([(
        cwt_keys::EXP,
        crate::catif::Action::new(307).header(
            "Location",
            vec![
                crate::catif::Part::text("https://brand.example.com/auth?return="),
                crate::catif::Part::Replace(crate::catif::URI),
            ],
        ),
    )])
    .unwrap();
    assert_eq!(&built, catif);
    let location = catif.get(cwt_keys::EXP).unwrap();
    let CborValue::Array(response) = location else {
        panic!("catif's exp entry is an array");
    };
    assert!(matches!(
        response[1].get("Location"),
        Some(CborValue::Array(parts)) if parts.len() == 2
    ));

    // The composite claim at key 0 holds the same catif beside its own exp
    let CborValue::Array(composite) = token.get_custom_claim(0).unwrap() else {
        panic!("key 0 is an array of claim sets");
    };
    assert_eq!(composite.len(), 1);
    assert_eq!(composite[0].get(cat_keys::CATIF), Some(&redirect));
    assert_eq!(
        composite[0].get(cwt_keys::EXP),
        Some(&CborValue::Integer(1_700_003_600))
    );

    // Re-encoding keeps the signed bytes: the text keys round-trip
    let payload = token.get_payload_bytes().unwrap();
    let reencoded = crate::token::encode_map(&token.claims_map().unwrap()).unwrap();
    assert_eq!(payload, reencoded);
}
