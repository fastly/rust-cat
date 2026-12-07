//! Fuzz CATU URI parsing, normalization and matching with arbitrary URIs.
//!
//! Run with `cargo +nightly fuzz run catu_uri`. The claims are fixed and
//! cover every URI component and match type, so the fuzzer spends its time
//! on the request URI, which is attacker-controlled at a CDN. Any panic is a
//! bug, and so is a result that changes between two identical checks.
#![no_main]

use common_access_token::{
    cat_keys, catu, uri_components, Algorithm, CborValue, Token, TokenBuilder, VerificationOptions,
};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const COMPONENTS: [i32; 9] = [
    uri_components::SCHEME,
    uri_components::HOST,
    uri_components::PORT,
    uri_components::PATH,
    uri_components::QUERY,
    uri_components::PARENT_PATH,
    uri_components::FILENAME,
    uri_components::STEM,
    uri_components::EXTENSION,
];

/// One token per component and match condition
fn tokens() -> &'static [Token] {
    static TOKENS: OnceLock<Vec<Token>> = OnceLock::new();
    TOKENS.get_or_init(|| {
        let conditions = || {
            [
                catu::exact_match("a"),
                catu::prefix_match("/a"),
                catu::suffix_match(".ts"),
                catu::contains_match("%2F"),
                catu::regex_match("^[[:alnum:]./-]*$", vec![]),
                catu::sha256_match(vec![0; 32]),
                catu::sha512_256_match(vec![0; 32]),
            ]
        };
        COMPONENTS
            .iter()
            .flat_map(|&component| {
                conditions().into_iter().map(move |condition| {
                    let mut claim = BTreeMap::new();
                    claim.insert(component, condition);
                    TokenBuilder::new()
                        .algorithm(Algorithm::HmacSha256)
                        .custom_cbor(cat_keys::CATU, catu::create(claim))
                        .sign(b"fuzz-key-for-hmac-sha256-of-32-bytes")
                        .expect("sign")
                })
            })
            .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(uri) = std::str::from_utf8(data) else {
        return;
    };
    let options = VerificationOptions::new().uri(uri);
    for token in tokens() {
        let first = token.verify_claims(&options).is_ok();
        assert_eq!(first, token.verify_claims(&options).is_ok(), "{uri:?}");
    }
    // And the URI as a cath header value, matched the same way
    let claim = CborValue::map([(
        "x-a",
        CborValue::map([(4, CborValue::Array(vec![CborValue::Text(".".into())]))]),
    )]);
    let cath = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(cat_keys::CATH, claim)
        .sign(b"fuzz-key-for-hmac-sha256-of-32-bytes")
        .expect("sign");
    let _ = cath.verify_claims(&VerificationOptions::new().request_headers([("x-a", uri)]));
});
