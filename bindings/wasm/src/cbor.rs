//! Conversion between JavaScript values and [`CborValue`].
//!
//! | CBOR                 | JavaScript                                         |
//! |----------------------|----------------------------------------------------|
//! | integer              | `number`, or `bigint` outside ±(2^53 − 1)          |
//! | float                | `number`, or `{ float: number }` to force a float  |
//! | text string          | `string`                                           |
//! | byte string          | `Uint8Array` (a Node.js `Buffer` is accepted)      |
//! | array                | `Array`                                            |
//! | map (integer keys)   | `Map<number, …>`, or a plain object with integer keys |
//!
//! A `Map`'s `number` and `bigint` keys are integer labels. Its `string` keys
//! are reserved for text keys, which aren't supported yet, so they're
//! rejected rather than read as labels. A plain object's keys are always
//! strings, so they're read as integer labels.
//! | null                 | `null`                                             |
//! | boolean              | `boolean`                                          |
//! | tag                  | `{ tag: number \| bigint, value: … }`              |
//!
//! Decoded maps are always `Map`s, and decoded floats are plain numbers, so an
//! integral float such as `2.0` reads back as `2` and re-encodes as an integer
//! unless wrapped in `{ float }`.

use common_access_token::CborValue;
use js_sys::{Array, BigInt, Map, Number, Object, Reflect, Uint8Array};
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

/// Converts a decoded CBOR value to JavaScript.
pub fn to_js(value: &CborValue) -> Result<JsValue> {
    Ok(match value {
        CborValue::Integer(i) => int_to_js(*i),
        CborValue::Float(f) => JsValue::from_f64(*f),
        CborValue::Text(s) => JsValue::from_str(s),
        CborValue::Bytes(b) => Uint8Array::from(b.as_slice()).into(),
        CborValue::Null => JsValue::NULL,
        CborValue::Bool(b) => JsValue::from_bool(*b),
        CborValue::Array(items) => {
            let array = Array::new();
            for item in items {
                array.push(&to_js(item)?);
            }
            array.into()
        }
        CborValue::Map(entries) => map_to_js(entries)?.into(),
        CborValue::Tag(tag, inner) => {
            let object = Object::new();
            set(&object, "tag", &uint_to_js(*tag))?;
            set(&object, "value", &to_js(inner)?)?;
            object.into()
        }
        other => return Err(type_error(&format!("unsupported CBOR value: {other:?}"))),
    })
}

/// Converts an integer-keyed CBOR map to a JavaScript `Map`.
pub fn map_to_js(entries: &BTreeMap<i32, CborValue>) -> Result<Map> {
    let map = Map::new();
    for (key, value) in entries {
        map.set(&JsValue::from(*key), &to_js(value)?);
    }
    Ok(map)
}

/// Converts a JavaScript value to CBOR. `path` names the value in errors.
pub fn from_js(value: &JsValue, path: &str) -> Result<CborValue> {
    from_js_at(value, path, 0)
}

fn from_js_at(value: &JsValue, path: &str, depth: usize) -> Result<CborValue> {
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
    if let Some(s) = value.as_string() {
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
            let converted = map_key(&key, path).and_then(|k| {
                let item = from_js_at(&item, &format!("{path}.get({k})"), depth + 1)?;
                Ok((k, item))
            });
            match converted {
                // Distinct JS keys (1 and 1n) can name the same label.
                Ok((k, item)) => {
                    if entries.insert(k, item).is_some() {
                        error = Some(type_error(&format!("{path}: duplicate map key {k}")));
                    }
                }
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

/// A plain object is a tag (`{ tag, value }`), a float (`{ float }`), or a map
/// whose keys are all integers.
fn object_to_cbor(object: &Object, path: &str, depth: usize) -> Result<CborValue> {
    let keys: Vec<String> = Object::keys(object)
        .iter()
        .filter_map(|k| k.as_string())
        .collect();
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

    check_container_depth(depth, path)?;
    let mut entries = BTreeMap::new();
    for key in keys {
        let label = parse_label(&key).ok_or_else(|| {
            type_error(&format!(
                "{path}: object key {key:?} isn't an integer claim label"
            ))
        })?;
        let item = from_js_at(&get(object, &key)?, &format!("{path}[{key}]"), depth + 1)?;
        entries.insert(label, item);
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

/// Reads a claim label (an `i32`) from a `Map` key: a number or bigint. A
/// string key is a text key, which isn't supported yet.
fn map_key(key: &JsValue, path: &str) -> Result<i32> {
    if let Some(text) = key.as_string() {
        return Err(type_error(&format!(
            "{path}: map key {text:?} is text; text map keys aren't supported yet \
             (use a number for an integer label)"
        )));
    }
    let label = if let Some(n) = key.as_f64() {
        (n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX))
            .then_some(n as i32)
    } else if key.is_bigint() {
        i64::try_from(BigInt::unchecked_from_js(key.clone()))
            .ok()
            .and_then(|i| i32::try_from(i).ok())
    } else {
        None
    };
    label.ok_or_else(|| {
        type_error(&format!(
            "{path}: map key {key:?} isn't an integer claim label in the 32-bit range"
        ))
    })
}

/// Parses a canonical integer string ("12", "-7"), as object keys arrive.
fn parse_label(key: &str) -> Option<i32> {
    let label: i32 = key.parse().ok()?;
    // Reject forms a number key wouldn't produce, such as "+1" or "01".
    (label.to_string() == key).then_some(label)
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

pub fn get(object: &Object, key: &str) -> Result<JsValue> {
    Reflect::get(object, &JsValue::from_str(key))
}

fn set(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}
