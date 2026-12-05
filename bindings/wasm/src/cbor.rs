//! Conversion between JavaScript values and [`CborValue`].
//!
//! | CBOR                 | JavaScript                                         |
//! |----------------------|----------------------------------------------------|
//! | integer              | `number`, or `bigint` outside ±(2^53 − 1)          |
//! | float                | `number`, or `{ float: number }` to force a float  |
//! | text string          | `string`                                           |
//! | byte string          | `Uint8Array` (a Node.js `Buffer` is accepted)      |
//! | array                | `Array`                                            |
//! | map                  | `Map`, or a plain object                           |
//! | null                 | `null`                                             |
//! | boolean              | `boolean`                                          |
//! | undefined, other simple values | `{ simple: number }` (undefined is 23)   |
//! | tag                  | `{ tag: number \| bigint, value: … }`              |
//!
//! Map keys (`MapKey`) are integers, text, or arrays of those:
//!
//! - A `Map`'s `number` and `bigint` keys are integers, its `string` keys are
//!   text, and its array keys (of numbers, bigints and strings) are arrays.
//! - A plain object's keys are always strings. A canonical integer string
//!   (`/^(0|-?[1-9][0-9]*)$/`, within ±`Number.MAX_SAFE_INTEGER`) is an
//!   integer key, and any other string is a text key. A text key that looks
//!   like an integer needs a `Map`.
//! - An object with a key named `tag`, `float` or `simple` is one of the
//!   special forms above, never a map; a text-keyed map with those keys needs
//!   a `Map`.
//!
//! Decoded maps are always `Map`s. Their integer keys are numbers (bigints
//! beyond ±(2^53 − 1)), text keys strings, and array keys frozen arrays, which
//! `Map.get` only finds by identity, so look them up by iterating. Decoded
//! floats are plain numbers, so an integral float such as `2.0` reads back as
//! `2` and re-encodes as an integer unless wrapped in `{ float }`.

use common_access_token::{CborValue, MapKey};
use js_sys::{Array, BigInt, JsString, Map, Number, Object, Reflect, Uint8Array};
use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use wasm_bindgen::{JsCast, JsValue};

use crate::error::{type_error, Result};

/// The core decoder counts the claims map as depth 0 and rejects a container
/// (array or map) or tag at depth 32 or more, so a claim nested that deeply
/// would sign but never decode. Rejecting it here, by the same count, also
/// stops a cyclic JavaScript object from recursing forever. Scalars at depth
/// 32, inside a container at 31, are fine.
const MAX_DEPTH: usize = 32;

/// Fails if a container or tag at `depth` would exceed the core decoder's
/// nesting limit.
fn check_container_depth(depth: usize, path: &str) -> Result<()> {
    if depth >= MAX_DEPTH {
        return Err(type_error(&format!(
            "{path}: containers can be nested at most {} levels below the claims map",
            MAX_DEPTH - 1
        )));
    }
    Ok(())
}

/// How decoded floats are converted.
#[derive(Clone, Copy)]
enum Floats {
    /// As plain numbers, so an integral float reads back as an integer.
    Plain,
    /// Integral (and infinite) floats as `{ float: n }`, the form signing
    /// encodes as a float, so the value signs back as it was decoded; other
    /// floats as plain numbers, which encode as floats anyway.
    Preserved,
}

/// Converts a decoded CBOR value to JavaScript.
pub fn to_js(value: &CborValue) -> Result<JsValue> {
    convert(value, Floats::Plain)
}

fn convert(value: &CborValue, floats: Floats) -> Result<JsValue> {
    Ok(match value {
        CborValue::Integer(i) => int_to_js(*i),
        CborValue::Float(f) => match floats {
            // NaN and fractions encode as floats from a plain number;
            // integral values and infinities would not.
            Floats::Preserved if f.fract() == 0.0 || f.is_infinite() => {
                let object = Object::new();
                set(&object, "float", &JsValue::from_f64(*f))?;
                object.into()
            }
            _ => JsValue::from_f64(*f),
        },
        CborValue::Text(s) => JsValue::from_str(s),
        CborValue::Bytes(b) => Uint8Array::from(b.as_slice()).into(),
        CborValue::Null => JsValue::NULL,
        CborValue::Bool(b) => JsValue::from_bool(*b),
        CborValue::Array(items) => {
            let array = Array::new();
            for item in items {
                array.push(&convert(item, floats)?);
            }
            array.into()
        }
        CborValue::Map(entries) => convert_map(entries, floats)?.into(),
        CborValue::Undefined => simple_to_js(23)?,
        CborValue::Simple(n) => simple_to_js(*n)?,
        CborValue::Tag(tag, inner) => {
            let object = Object::new();
            set(&object, "tag", &uint_to_js(*tag))?;
            set(&object, "value", &convert(inner, floats)?)?;
            object.into()
        }
        other => return Err(type_error(&format!("unsupported CBOR value: {other:?}"))),
    })
}

fn simple_to_js(n: u8) -> Result<JsValue> {
    let object = Object::new();
    set(&object, "simple", &JsValue::from(n))?;
    Ok(object.into())
}

/// Converts a CBOR map to a JavaScript `Map`.
pub fn map_to_js(entries: &BTreeMap<MapKey, CborValue>) -> Result<Map> {
    convert_map(entries, Floats::Plain)
}

/// As [`map_to_js`], keeping integral floats, however deeply nested, as
/// `{ float: n }`, so the map converts back to the same CBOR.
pub fn map_to_js_exact(entries: &BTreeMap<MapKey, CborValue>) -> Result<Map> {
    convert_map(entries, Floats::Preserved)
}

fn convert_map(entries: &BTreeMap<MapKey, CborValue>, floats: Floats) -> Result<Map> {
    let map = Map::new();
    for (key, value) in entries {
        map.set(&key_to_js(key), &convert(value, floats)?);
    }
    Ok(map)
}

/// Converts a map key to JavaScript: a number (or bigint), a string, or a
/// frozen array of those.
pub fn key_to_js(key: &MapKey) -> JsValue {
    match key {
        MapKey::Int(i) => int_to_js(*i),
        MapKey::Text(s) => JsValue::from_str(s),
        MapKey::Array(keys) => {
            let array: Array = keys.iter().map(key_to_js).collect();
            Object::freeze(&array).into()
        }
        // MapKey is non_exhaustive; the core decoder produces nothing else.
        other => JsValue::from_str(&other.to_string()),
    }
}

/// Converts a JavaScript value to CBOR. `path` names the value in errors.
pub fn from_js(value: &JsValue, path: &str) -> Result<CborValue> {
    from_js_at(value, path, 0)
}

/// As [`from_js`], for a value nested `depth` levels below the claims map,
/// so the decoder's nesting limit is counted from there.
pub(crate) fn from_js_at(value: &JsValue, path: &str, depth: usize) -> Result<CborValue> {
    if value.is_null() {
        return Ok(CborValue::Null);
    }
    if let Some(b) = value.as_bool() {
        return Ok(CborValue::Bool(b));
    }
    if let Some(n) = value.as_f64() {
        return number_to_cbor(n, path);
    }
    if value.is_bigint() {
        return Ok(CborValue::Integer(bigint_to_i64(value, path)?));
    }
    if let Some(s) = js_string(value, path)? {
        return Ok(CborValue::Text(s));
    }
    if let Some(bytes) = value.dyn_ref::<Uint8Array>() {
        return Ok(CborValue::Bytes(bytes.to_vec()));
    }
    if Array::is_array(value) {
        check_container_depth(depth, path)?;
        let array: &Array = value.unchecked_ref();
        let mut items = Vec::with_capacity(array.length() as usize);
        for (i, item) in array.iter().enumerate() {
            items.push(from_js_at(&item, &format!("{path}[{i}]"), depth + 1)?);
        }
        return Ok(CborValue::Array(items));
    }
    if let Some(map) = value.dyn_ref::<Map>() {
        check_container_depth(depth, path)?;
        let mut entries = BTreeMap::new();
        let mut error = None;
        map.for_each(&mut |item, key| {
            if error.is_some() {
                return;
            }
            let converted = key_from_js_at(&key, path, depth).and_then(|k| {
                let item = from_js_at(&item, &format!("{path}.get({k})"), depth + 1)?;
                Ok((k, item))
            });
            match converted {
                // Distinct JS keys (1 and 1n, or two equal arrays) can name
                // the same CBOR key.
                Ok((k, item)) => match entries.entry(k) {
                    Entry::Vacant(slot) => {
                        slot.insert(item);
                    }
                    Entry::Occupied(slot) => {
                        let k = slot.key();
                        error = Some(type_error(&format!("{path}: duplicate map key {k}")));
                    }
                },
                Err(e) => error = Some(e),
            }
        });
        return match error {
            Some(e) => Err(e),
            None => Ok(CborValue::Map(entries)),
        };
    }
    if is_plain_object(value) {
        return object_to_cbor(value.unchecked_ref(), path, depth);
    }
    let kind = if value.is_undefined() {
        "undefined".to_string()
    } else {
        format!("a {}", value.js_typeof().as_string().unwrap_or_default())
    };
    Err(type_error(&format!(
        "{path}: can't encode {kind} as a CBOR claim value"
    )))
}

/// A plain object is a tag (`{ tag, value }`), a float (`{ float }`), a
/// simple value (`{ simple }`), or a map.
fn object_to_cbor(object: &Object, path: &str, depth: usize) -> Result<CborValue> {
    let keys = Object::keys(object)
        .iter()
        .map(|k| js_string(&k, &format!("{path} key")))
        .filter_map(Result::transpose)
        .collect::<Result<Vec<String>>>()?;
    let has = |name: &str| keys.iter().any(|k| k == name);

    if has("tag") {
        if keys.len() != 2 || !has("value") {
            return Err(type_error(&format!(
                "{path}: a tag must be exactly {{ tag, value }}"
            )));
        }
        check_container_depth(depth, path)?;
        let tag = get(object, "tag")?;
        let tag = if tag.is_bigint() {
            u64::try_from(BigInt::unchecked_from_js(tag))
                .map_err(|_| type_error(&format!("{path}.tag: must be a non-negative integer")))?
        } else {
            safe_uint(&tag, &format!("{path}.tag"))?
        };
        let inner = from_js_at(&get(object, "value")?, &format!("{path}.value"), depth + 1)?;
        return Ok(CborValue::Tag(tag, Box::new(inner)));
    }
    if has("float") {
        let f = get(object, "float")?;
        return match (keys.len(), f.as_f64()) {
            (1, Some(f)) => Ok(CborValue::Float(f)),
            _ => Err(type_error(&format!(
                "{path}: a float must be exactly {{ float: number }}"
            ))),
        };
    }

    if has("simple") {
        let n = get(object, "simple")?;
        return match (keys.len(), n.as_f64()) {
            (1, Some(n)) if Number::is_integer(&JsValue::from_f64(n)) => {
                simple_from_number(n, path)
            }
            _ => Err(type_error(&format!(
                "{path}: a simple value must be exactly {{ simple: number }}"
            ))),
        };
    }

    check_container_depth(depth, path)?;
    let mut entries = BTreeMap::new();
    for key in keys {
        let item = from_js_at(&get(object, &key)?, &format!("{path}[{key}]"), depth + 1)?;
        // Object keys are distinct strings, js_string refused any that
        // wouldn't convert to UTF-8 unchanged, and only the canonical form of
        // an integer reads as one, so two keys can't collide.
        entries.insert(object_key(key), item);
    }
    Ok(CborValue::Map(entries))
}

fn number_to_cbor(n: f64, path: &str) -> Result<CborValue> {
    if Number::is_safe_integer(&JsValue::from_f64(n)) {
        // Safe integers are exact in an f64, so the cast is lossless.
        Ok(CborValue::Integer(n as i64))
    } else if n.is_finite() && n.fract() == 0.0 {
        Err(type_error(&format!(
            "{path}: {n} is beyond ±(2^53 - 1) and may have lost precision; pass a bigint"
        )))
    } else {
        Ok(CborValue::Float(n))
    }
}

/// A CBOR simple value (RFC 8949 §3.3) from `{ simple: n }`. 20-23 are
/// false, true, null and undefined; 24-31 are reserved and can't be encoded.
fn simple_from_number(n: f64, path: &str) -> Result<CborValue> {
    match n {
        20.0 => Ok(CborValue::Bool(false)),
        21.0 => Ok(CborValue::Bool(true)),
        22.0 => Ok(CborValue::Null),
        23.0 => Ok(CborValue::Undefined),
        n if (0.0..=19.0).contains(&n) || (32.0..=255.0).contains(&n) => {
            Ok(CborValue::Simple(n as u8))
        }
        _ => Err(type_error(&format!(
            "{path}: simple value {n} must be 0-23 or 32-255 (24-31 are reserved)"
        ))),
    }
}

/// Reads a map key ([`MapKey`]) from JavaScript: a number or bigint
/// (integer), a string (text), or an array of those. `path` names the map in
/// errors.
pub fn key_from_js(key: &JsValue, path: &str) -> Result<MapKey> {
    key_from_js_at(key, path, 0)
}

/// As [`key_from_js`], for a key of a map at `depth`. An array key counts as
/// one more nesting level, as in the core encoder.
fn key_from_js_at(key: &JsValue, path: &str, depth: usize) -> Result<MapKey> {
    if Array::is_array(key) {
        check_container_depth(depth + 1, path)?;
        let array: &Array = key.unchecked_ref();
        let mut keys = Vec::with_capacity(array.length() as usize);
        for item in array.iter() {
            if Array::is_array(&item) {
                return Err(type_error(&format!(
                    "{path}: an array map key can't contain another array"
                )));
            }
            keys.push(key_from_js_at(&item, path, depth + 1)?);
        }
        return Ok(MapKey::Array(keys));
    }
    if let Some(text) = js_string(key, path)? {
        return Ok(MapKey::Text(text));
    }
    if key.as_f64().is_some() && Number::is_safe_integer(key) {
        // Safe integers are exact in an f64, so the cast is lossless.
        return Ok(MapKey::Int(key.as_f64().unwrap_or_default() as i64));
    }
    if key.is_bigint() {
        return Ok(MapKey::Int(bigint_to_i64(key, path)?));
    }
    Err(type_error(&format!(
        "{path}: map key {key:?} must be a safe integer, a bigint, a string, \
         or an array of those"
    )))
}

/// Reads a plain object's key: a canonical integer string within
/// ±`Number.MAX_SAFE_INTEGER` ("12", "-7") is an integer key, as a `number`
/// key would produce, and anything else ("+1", "01", "aud") is a text key.
pub(crate) fn object_key(key: String) -> MapKey {
    const MAX_SAFE: i64 = (1 << 53) - 1;
    match key.parse::<i64>() {
        Ok(i) if (-MAX_SAFE..=MAX_SAFE).contains(&i) && i.to_string() == key => MapKey::Int(i),
        _ => MapKey::Text(key),
    }
}

pub(crate) fn is_plain_object(value: &JsValue) -> bool {
    if !value.is_object() || value.is_function() {
        return false;
    }
    let proto = Object::get_prototype_of(value);
    proto.is_null() || proto == Object::get_prototype_of(&Object::new())
}

fn int_to_js(i: i64) -> JsValue {
    const MAX_SAFE: i64 = (1 << 53) - 1;
    if (-MAX_SAFE..=MAX_SAFE).contains(&i) {
        JsValue::from_f64(i as f64)
    } else {
        BigInt::from(i).into()
    }
}

fn uint_to_js(u: u64) -> JsValue {
    match i64::try_from(u) {
        Ok(i) => int_to_js(i),
        Err(_) => BigInt::from(u).into(),
    }
}

fn bigint_to_i64(value: &JsValue, path: &str) -> Result<i64> {
    i64::try_from(BigInt::unchecked_from_js(value.clone())).map_err(|_| {
        type_error(&format!(
            "{path}: integer is outside the signed 64-bit range"
        ))
    })
}

/// Reads a non-negative safe-integer `number`.
pub fn safe_uint(value: &JsValue, path: &str) -> Result<u64> {
    match value.as_f64() {
        Some(n) if Number::is_safe_integer(value) && n >= 0.0 => Ok(n as u64),
        _ => Err(type_error(&format!(
            "{path}: must be a non-negative integer number"
        ))),
    }
}

/// `value` as a Rust string, or `None` if it isn't a JavaScript string
///
/// Fails for a string holding a lone surrogate, which has no UTF-8 form.
/// Converting it would replace the surrogate with U+FFFD, so the token would
/// carry different text from what was given, and two distinct keys such as
/// `"\ud800"` and `"\ufffd"` would become one.
pub fn js_string(value: &JsValue, path: &str) -> Result<Option<String>> {
    match value.dyn_ref::<JsString>() {
        None => Ok(None),
        Some(s) if !s.is_valid_utf16() => Err(type_error(&format!(
            "{path}: a string with a lone surrogate has no UTF-8 form"
        ))),
        Some(s) => Ok(Some(String::from(s))),
    }
}

pub fn get(object: &Object, key: &str) -> Result<JsValue> {
    Reflect::get(object, &JsValue::from_str(key))
}

fn set(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}

/// Adds an own, enumerable data property, as an object literal would. Unlike
/// [`Reflect::set`], a key such as `__proto__` (a valid header name) becomes a
/// property rather than running `Object.prototype`'s setter.
pub(crate) fn define(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    let descriptor = Object::new();
    set(&descriptor, "value", value)?;
    set(&descriptor, "writable", &JsValue::TRUE)?;
    set(&descriptor, "enumerable", &JsValue::TRUE)?;
    set(&descriptor, "configurable", &JsValue::TRUE)?;
    Reflect::define_property(object, &JsValue::from_str(key), &descriptor).map(|_| ())
}

/// A plain object's own enumerable string keys and their values, each value
/// read once. Fails for anything but a plain object, and for a key with a
/// lone surrogate.
pub(crate) fn record_entries(value: &JsValue, path: &str) -> Result<Vec<(String, JsValue)>> {
    if !is_plain_object(value) {
        return Err(type_error(&format!("{path}: must be a plain object")));
    }
    let object: &Object = value.unchecked_ref();
    let mut entries = Vec::new();
    for key in Object::keys(object).iter() {
        let Some(name) = js_string(&key, &format!("{path} key"))? else {
            continue;
        };
        let item = Reflect::get(object, &key)?;
        entries.push((name, item));
    }
    Ok(entries)
}
