//! The `cath` (request header) claim (CTA-5007-B §4.6.13), keyed by header
//! name.
//!
//! A claim is a plain object from header names to one match or an array of
//! them, all of which must hold, using the matches `catu` takes (see
//! [`crate::catu`]). An empty array requires only that the header be present
//! and non-empty. Decoded claims list each header's matches in an array,
//! under the name as the claim gives it.
//!
//! A header value, and so a match on it, can be a credential
//! (`Authorization`, `Cookie`), so messages name the header and the spec's
//! path but never quote a match's value or pattern, as the core crate's
//! messages don't.

use std::collections::BTreeMap;

use common_access_token as cat;
use common_access_token::{CborValue, UriMatch};
use js_sys::Object;
use wasm_bindgen::JsValue;

use crate::catu::{matches_to_js, parse_matches};
use crate::cbor::{define, record_entries};
use crate::error::{cat_error, Result};

/// Reads a `cath` claim and builds it with `cath::create`, which refuses
/// what verifiers reject or CTA-5007-B §4.6.13 forbids issuing.
pub fn parse_claim(value: &JsValue, path: &str) -> Result<CborValue> {
    let mut headers = Vec::new();
    for (name, spec) in record_entries(value, path)? {
        let header_path = format!("{path}[{name:?}]");
        let mut conditions = BTreeMap::new();
        for m in parse_matches(&spec, &header_path, "header")? {
            conditions.extend(match_conditions(m)?);
        }
        headers.push((name, conditions));
    }
    cat::cath::create(headers).map_err(cat_error)
}

/// A match as the claim's `{ match type: value }` conditions, from the
/// core's `catu` helpers.
fn match_conditions(m: UriMatch) -> Result<BTreeMap<i32, CborValue>> {
    use common_access_token::catu;
    Ok(match m {
        UriMatch::Exact(text) => catu::exact_match(&text),
        UriMatch::Prefix(text) => catu::prefix_match(&text),
        UriMatch::Suffix(text) => catu::suffix_match(&text),
        UriMatch::Contains(text) => catu::contains_match(&text),
        UriMatch::Regex { pattern, groups } => catu::regex_match(&pattern, groups),
        UriMatch::Sha256(hash) => catu::sha256_match(hash),
        UriMatch::Sha512_256(hash) => catu::sha512_256_match(hash),
        // UriMatch is #[non_exhaustive]; parse_matches makes no other kind.
        other => {
            return Err(js_sys::Error::new(&format!(
                "unsupported CATH match type {}",
                other.type_name()
            ))
            .into())
        }
    })
}

pub fn claim_to_js(claim: &[(String, Vec<UriMatch>)]) -> Result<JsValue> {
    let object = Object::new();
    for (name, matches) in claim {
        define(&object, name, &matches_to_js(matches)?)?;
    }
    Ok(object.into())
}
