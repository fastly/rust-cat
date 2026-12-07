//! Reading options objects passed from JavaScript.

use common_access_token::KeyId;
use js_sys::{Object, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

use crate::cbor::{get, is_plain_object, js_string, safe_uint};
use crate::error::{type_error, Result};

/// A plain options object whose keys have been checked against a list.
pub(crate) struct Fields<'a> {
    object: Object,
    path: &'a str,
}

impl<'a> Fields<'a> {
    pub(crate) fn required(value: &JsValue, path: &'a str, allowed: &[&str]) -> Result<Self> {
        Self::optional(value, path, allowed)?
            .ok_or_else(|| type_error(&format!("{path}: an options object is required")))
    }

    /// `undefined` gives `None`.
    pub(crate) fn optional(
        value: &JsValue,
        path: &'a str,
        allowed: &[&str],
    ) -> Result<Option<Self>> {
        if value.is_undefined() {
            return Ok(None);
        }
        // Only plain objects: a Map or a class instance has no enumerable
        // own keys, so its entries would be silently ignored, skipping every
        // check they asked for.
        if !is_plain_object(value) {
            return Err(type_error(&format!("{path}: must be a plain object")));
        }
        let object: Object = value.clone().unchecked_into();
        for key in Object::keys(&object).iter() {
            let key = key.as_string().unwrap_or_default();
            if !allowed.contains(&key.as_str()) {
                return Err(type_error(&format!(
                    "{path}: unknown option {key:?} (expected one of {})",
                    allowed.join(", ")
                )));
            }
        }
        Ok(Some(Self { object, path }))
    }

    pub(crate) fn get(&self, key: &str) -> Result<JsValue> {
        get(&self.object, key)
    }

    pub(crate) fn path(&self, key: &str) -> String {
        format!("{}.{key}", self.path)
    }

    pub(crate) fn string(&self, key: &str) -> Result<Option<String>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        let path = self.path(key);
        js_string(&value, &path)?
            .map(Some)
            .ok_or_else(|| type_error(&format!("{path}: must be a string")))
    }

    pub(crate) fn boolean(&self, key: &str) -> Result<Option<bool>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        value
            .as_bool()
            .map(Some)
            .ok_or_else(|| type_error(&format!("{}: must be a boolean", self.path(key))))
    }

    /// A JavaScript number, any value (range checks are the caller's)
    pub(crate) fn number(&self, key: &str) -> Result<Option<f64>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        value
            .as_f64()
            .map(Some)
            .ok_or_else(|| type_error(&format!("{}: must be a number", self.path(key))))
    }

    pub(crate) fn uint(&self, key: &str) -> Result<Option<u64>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        safe_uint(&value, &self.path(key)).map(Some)
    }

    /// A claim label: an integer in the 32-bit signed range.
    pub(crate) fn label(&self, key: &str) -> Result<Option<i32>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        match value.as_f64() {
            Some(n) if n.fract() == 0.0 && n >= f64::from(i32::MIN) && n <= f64::from(i32::MAX) => {
                Ok(Some(n as i32))
            }
            _ => Err(type_error(&format!(
                "{}: must be an integer claim label in the 32-bit range",
                self.path(key)
            ))),
        }
    }

    pub(crate) fn bytes(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            return Ok(None);
        }
        value
            .dyn_ref::<Uint8Array>()
            .map(|b| Some(b.to_vec()))
            .ok_or_else(|| type_error(&format!("{}: must be a Uint8Array", self.path(key))))
    }

    pub(crate) fn key_id(&self, key: &str) -> Result<Option<KeyId>> {
        let value = self.get(key)?;
        if value.is_undefined() {
            Ok(None)
        } else if let Some(s) = js_string(&value, &self.path(key))? {
            // RFC 9052 3.1 makes kid a byte string, so a string is written
            // as its UTF-8 bytes (KeyId::String would encode a text string).
            Ok(Some(KeyId::binary(s.into_bytes())))
        } else if let Some(b) = value.dyn_ref::<Uint8Array>() {
            Ok(Some(KeyId::binary(b.to_vec())))
        } else {
            Err(type_error(&format!(
                "{}: must be a string or a Uint8Array",
                self.path(key)
            )))
        }
    }
}
