//! The `catif` claim (CTA-5007-B §4.9.1): how a recipient responds when it
//! rejects a request because of the token.
//!
//! A claim is a `Map`, or a plain object, from claim keys (or arrays of
//! them) to actions, `{ status, headers?, kid? }`; keys follow the `claims`
//! rules (see [`crate::cbor`]). A header value is text, or an array of parts
//! the recipient processes and concatenates: text, an integer it replaces
//! (`CatifReplace`, or a negative integer for private use), or
//! `{ token: claims }`, a claim set it signs into a token.
//!
//! Decoded claims are `Map`s keyed as `Token.claims()` is. An action has
//! `headers` and `kid` exactly when its CBOR array lists them, `headers`
//! given as `{}` is written even without a `kid`, and integral floats in a
//! token part's claims read back as `{ float: n }`, so a decoded claim signs
//! back to the same bytes.

use std::collections::{BTreeMap, BTreeSet};

use common_access_token as cat;
use common_access_token::catif::{Action, HeaderValue, Part};
use common_access_token::{CborValue, MapKey};
use js_sys::{Array, Map, Number, Object, Reflect};
use wasm_bindgen::{JsCast, JsValue};

use crate::cbor::{self, define, js_string, record_entries};
use crate::error::{cat_error, type_error, Result};
use crate::fields::Fields;

/// How deep a token part's claim map is below the token's claims map: the
/// catif map (1), an action array (2), its header map (3), a parts array (4).
const TOKEN_DEPTH: usize = 5;

/// Reads a `catif` claim and builds it with the core's `catif::create`,
/// which refuses what CTA-5007-B §4.9.1 doesn't allow.
pub fn parse_claim(value: &JsValue, path: &str) -> Result<CborValue> {
    let mut actions = Vec::new();
    // Actions given `headers: {}` and no kid, which the builder writes as
    // [status]: they're written [status, {}], as the spec says.
    let mut empty_headers = Vec::new();
    for (key, spec, action_path) in entries(value, path)? {
        let (action, explicit_empty) = parse_action(&spec, &action_path)?;
        if explicit_empty {
            empty_headers.push(key.clone());
        }
        actions.push((key, action));
    }
    let mut claim = cat::catif::create(actions).map_err(cat_error)?;
    if let CborValue::Map(map) = &mut claim {
        for key in empty_headers {
            if let Some(CborValue::Array(action)) = map.get_mut(&key) {
                if action.len() == 1 {
                    action.push(CborValue::Map(BTreeMap::new()));
                }
            }
        }
    }
    Ok(claim)
}

/// The claim's keys, actions and the actions' paths, from a `Map` or a plain
/// object.
fn entries(value: &JsValue, path: &str) -> Result<Vec<(MapKey, JsValue, String)>> {
    if let Some(map) = value.dyn_ref::<Map>() {
        let mut items = Vec::new();
        map.for_each(&mut |item, key| items.push((key, item)));
        let mut seen = BTreeSet::new();
        let mut entries = Vec::with_capacity(items.len());
        for (key, item) in items {
            let key = cbor::key_from_js(&key, path)?;
            // Distinct JS keys (1 and 1n) can name the same CBOR key.
            if !seen.insert(key.clone()) {
                return Err(type_error(&format!("{path}: duplicate map key {key}")));
            }
            let action_path = format!("{path}.get({key})");
            entries.push((key, item, action_path));
        }
        return Ok(entries);
    }
    if !cbor::is_plain_object(value) {
        return Err(type_error(&format!(
            "{path}: must be a Map or a plain object"
        )));
    }
    Ok(record_entries(value, path)?
        .into_iter()
        .map(|(name, item)| {
            let action_path = format!("{path}[{name}]");
            (cbor::object_key(name), item, action_path)
        })
        .collect())
}

/// An action, and whether it was given `headers: {}` without a kid.
fn parse_action(value: &JsValue, path: &str) -> Result<(Action, bool)> {
    let fields = Fields::required(value, path, &["status", "headers", "kid"])?;
    let status = fields.get("status")?;
    let status = match status.as_f64() {
        Some(n) if Number::is_integer(&status) && (0.0..=f64::from(u16::MAX)).contains(&n) => {
            n as u16
        }
        _ => {
            return Err(type_error(&format!(
                "{}: must be an HTTP status code, an integer from 100 to 599",
                fields.path("status")
            )))
        }
    };
    let mut action = Action::new(status);
    let headers = fields.get("headers")?;
    let mut header_count = 0;
    if !headers.is_undefined() {
        let headers_path = fields.path("headers");
        for (name, value) in record_entries(&headers, &headers_path)? {
            let value_path = format!("{headers_path}[{name:?}]");
            action = action.header(name, parse_header_value(&value, &value_path)?);
            header_count += 1;
        }
    }
    let kid = fields.string("kid")?;
    let explicit_empty = !headers.is_undefined() && header_count == 0 && kid.is_none();
    if let Some(kid) = kid {
        action = action.kid(kid);
    }
    Ok((action, explicit_empty))
}

fn parse_header_value(value: &JsValue, path: &str) -> Result<HeaderValue> {
    if let Some(text) = js_string(value, path)? {
        return Ok(HeaderValue::Text(text));
    }
    if !Array::is_array(value) {
        return Err(type_error(&format!(
            "{path}: must be a string or an array of parts"
        )));
    }
    let array: &Array = value.unchecked_ref();
    let mut parts = Vec::with_capacity(array.length() as usize);
    for (i, part) in array.iter().enumerate() {
        parts.push(parse_part(&part, &format!("{path}[{i}]"))?);
    }
    Ok(HeaderValue::Parts(parts))
}

/// A part: text, an integer to replace, or `{ token: claims }`.
fn parse_part(value: &JsValue, path: &str) -> Result<Part> {
    if let Some(text) = js_string(value, path)? {
        return Ok(Part::Text(text));
    }
    if value.as_f64().is_some() || value.is_bigint() {
        // from_js refuses an unsafe integer, and reads a bigint.
        return match cbor::from_js(value, path)? {
            CborValue::Integer(n) => Ok(Part::Replace(n)),
            _ => Err(type_error(&format!("{path}: must be an integer"))),
        };
    }
    if cbor::is_plain_object(value) {
        let fields = Fields::required(value, path, &["token"])?;
        let token_path = fields.path("token");
        let token = fields.get("token")?;
        if token.is_undefined() {
            return Err(type_error(&format!(
                "{token_path}: a claim map is required"
            )));
        }
        return match cbor::from_js_at(&token, &token_path, TOKEN_DEPTH)? {
            CborValue::Map(claims) => Ok(Part::Token(claims)),
            _ => Err(type_error(&format!(
                "{token_path}: must be a Map or a plain object"
            ))),
        };
    }
    Err(type_error(&format!(
        "{path}: a part is a string, an integer or {{ token }}"
    )))
}

/// Converts a claim `catif::validate` accepted.
pub fn claim_to_js(claim: &CborValue) -> Result<JsValue> {
    let CborValue::Map(actions) = claim else {
        return Err(unexpected());
    };
    let map = Map::new();
    for (key, action) in actions {
        map.set(&cbor::key_to_js(key), &action_to_js(action)?);
    }
    Ok(map.into())
}

fn action_to_js(action: &CborValue) -> Result<JsValue> {
    let CborValue::Array(items) = action else {
        return Err(unexpected());
    };
    let object = Object::new();
    let Some(CborValue::Integer(status)) = items.first() else {
        return Err(unexpected());
    };
    set(&object, "status", &JsValue::from_f64(*status as f64))?;
    if let Some(headers) = items.get(1) {
        let CborValue::Map(headers) = headers else {
            return Err(unexpected());
        };
        let headers_object = Object::new();
        for (name, value) in headers {
            let MapKey::Text(name) = name else {
                return Err(unexpected());
            };
            define(&headers_object, name, &header_value_to_js(value)?)?;
        }
        set(&object, "headers", &headers_object)?;
    }
    if let Some(kid) = items.get(2) {
        let CborValue::Text(kid) = kid else {
            return Err(unexpected());
        };
        set(&object, "kid", &JsValue::from_str(kid))?;
    }
    Ok(object.into())
}

fn header_value_to_js(value: &CborValue) -> Result<JsValue> {
    match value {
        CborValue::Text(text) => Ok(JsValue::from_str(text)),
        CborValue::Array(parts) => {
            let array = Array::new();
            for part in parts {
                array.push(&part_to_js(part)?);
            }
            Ok(array.into())
        }
        _ => Err(unexpected()),
    }
}

fn part_to_js(part: &CborValue) -> Result<JsValue> {
    match part {
        CborValue::Text(_) | CborValue::Integer(_) => cbor::to_js(part),
        CborValue::Map(claims) => {
            let object = Object::new();
            // Integral floats stay { float: n }, so the claim set signs
            // back to the same bytes.
            set(&object, "token", &cbor::map_to_js_exact(claims)?.into())?;
            Ok(object.into())
        }
        _ => Err(unexpected()),
    }
}

/// `catif::validate` guarantees the shape the readers expect.
fn unexpected() -> JsValue {
    js_sys::Error::new("catif: unexpected claim shape after validation").into()
}

fn set(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}
