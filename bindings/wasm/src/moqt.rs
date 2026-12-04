//! Media over QUIC (draft-ietf-moq-c4m-02) claims and requests.
//!
//! Namespace fields and track names are bytes. JavaScript callers may pass a
//! `string` (encoded as UTF-8) or a `Uint8Array`; values read back are always
//! `Uint8Array`s.

use common_access_token::{
    cwt_keys, BinMatch, CborValue, MoqtAction, MoqtClaim, MoqtClaimLabels, MoqtRequest,
    MoqtRevalidation, MoqtScope,
};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

use crate::error::{cat_error, type_error, Result};
use crate::fields::Fields;

/// Reads a `moqt` claim from an array of scope specs, and checks it encodes to
/// a claim verifiers accept (no empty action lists, for example).
pub fn parse_claim(value: &JsValue, path: &str) -> Result<MoqtClaim> {
    let scopes = as_array(value, path)?;
    let mut parsed = Vec::with_capacity(scopes.length() as usize);
    for (i, scope) in scopes.iter().enumerate() {
        parsed.push(parse_scope(&scope, &format!("{path}[{i}]"))?);
    }
    let claim = MoqtClaim::new(parsed);
    MoqtClaim::from_cbor(&claim.to_cbor()).map_err(cat_error)
}

fn parse_scope(value: &JsValue, path: &str) -> Result<MoqtScope> {
    let fields = Fields::required(
        value,
        path,
        &["actions", "namespace", "namespaceEnd", "track"],
    )?;

    let actions = as_array(&fields.get("actions")?, &fields.path("actions"))?;
    let mut codes = Vec::with_capacity(actions.length() as usize);
    for (i, action) in actions.iter().enumerate() {
        codes.push(action_code(&action, &format!("{path}.actions[{i}]"))?);
    }
    let mut scope = MoqtScope::from_action_codes(codes);

    let namespace = fields.get("namespace")?;
    if !namespace.is_undefined() {
        let matches = as_array(&namespace, &fields.path("namespace"))?;
        for (i, m) in matches.iter().enumerate() {
            scope = scope.namespace_match(parse_match(&m, &format!("{path}.namespace[{i}]"))?);
        }
    }
    if fields.boolean("namespaceEnd")?.unwrap_or(false) {
        scope = scope.namespace_end();
    }
    let track = fields.get("track")?;
    if !track.is_undefined() {
        scope = scope.track_match(parse_match(&track, &fields.path("track"))?);
    }
    Ok(scope)
}

/// A match is a name (exact), or `{ exact | prefix | suffix: name }`.
fn parse_match(value: &JsValue, path: &str) -> Result<BinMatch> {
    if value.as_string().is_some() || value.is_instance_of::<Uint8Array>() {
        return Ok(BinMatch::Exact(name(value, path)?));
    }
    let fields = Fields::required(value, path, &["exact", "prefix", "suffix"])?;
    let kinds: Vec<_> = ["exact", "prefix", "suffix"]
        .into_iter()
        .filter(|k| fields.get(k).is_ok_and(|v| !v.is_undefined()))
        .collect();
    let [kind] = kinds[..] else {
        return Err(type_error(&format!(
            "{path}: a match is a name, or exactly one of {{ exact }}, {{ prefix }} or {{ suffix }}"
        )));
    };
    let bytes = name(&fields.get(kind)?, &fields.path(kind))?;
    Ok(match kind {
        "exact" => BinMatch::Exact(bytes),
        "prefix" => BinMatch::Prefix(bytes),
        _ => BinMatch::Suffix(bytes),
    })
}

/// Reads a request to verify: `{ action, namespace?, track? }`.
pub fn parse_request(value: &JsValue, path: &str) -> Result<MoqtRequest> {
    let fields = Fields::required(value, path, &["action", "namespace", "track"])?;
    let action_path = fields.path("action");
    let code = action_code(&fields.get("action")?, &action_path)?;
    let action = MoqtAction::from_code(code)
        .ok_or_else(|| type_error(&format!("{action_path}: unknown MoQ action {code}")))?;
    let namespace = fields.get("namespace")?;
    let namespace = if namespace.is_undefined() {
        Vec::new()
    } else {
        names(&namespace, &fields.path("namespace"))?
    };
    let track = fields.get("track")?;
    let track = if track.is_undefined() {
        None
    } else {
        Some(name(&track, &fields.path("track"))?)
    };
    Ok(MoqtRequest {
        action,
        namespace,
        track,
    })
}

/// Reads `{ moqt?, reval? }` claim labels; omitted ones keep their defaults.
/// The two must differ, defaults included: under one label, the claims
/// would overwrite each other when signing and be misread when verifying.
pub fn parse_labels(value: &JsValue, path: &str) -> Result<MoqtClaimLabels> {
    let mut labels = MoqtClaimLabels::default();
    if let Some(fields) = Fields::optional(value, path, &["moqt", "reval"])? {
        let mut set = [false; 2];
        for (i, (key, slot)) in [("moqt", &mut labels.moqt), ("reval", &mut labels.reval)]
            .into_iter()
            .enumerate()
        {
            if let Some(label) = fields.label(key)? {
                // The core reads labels 1-7 as registered claims, so a MoQ
                // claim there would overwrite one (reval: 4 replaces exp) and
                // never be found again.
                if (cwt_keys::ISS..=cwt_keys::CTI).contains(&label) {
                    return Err(type_error(&format!(
                        "{}: label {label} is a registered claim",
                        fields.path(key)
                    )));
                }
                *slot = label;
                set[i] = true;
            }
        }
        if labels.moqt == labels.reval {
            let label = labels.moqt;
            let defaulted = match set {
                [true, false] => format!("; omitted reval defaults to {label}"),
                [false, true] => format!("; omitted moqt defaults to {label}"),
                _ => String::new(),
            };
            return Err(type_error(&format!(
                "{path}: moqt and reval must be different labels (both {label}{defaulted})"
            )));
        }
    }
    Ok(labels)
}

/// Reads a `moqt-reval` interval: a non-negative finite number of seconds.
/// Whole numbers are written as CBOR integers, others as floats, which the
/// draft allows and `Token.moqtReval` reads back.
pub fn reval_seconds(value: &JsValue, path: &str) -> Result<Option<CborValue>> {
    if value.is_undefined() {
        return Ok(None);
    }
    match value.as_f64() {
        Some(n) if js_sys::Number::is_safe_integer(value) && n >= 0.0 => {
            Ok(Some(CborValue::Integer(n as i64)))
        }
        Some(n) if n.is_finite() && n > 0.0 && n.fract() != 0.0 => Ok(Some(CborValue::Float(n))),
        _ => Err(type_error(&format!(
            "{path}: must be a non-negative number of seconds"
        ))),
    }
}

pub fn revalidation(min_interval: Option<u64>) -> MoqtRevalidation {
    match min_interval {
        Some(secs) => MoqtRevalidation::MinInterval(secs),
        None => MoqtRevalidation::Unsupported,
    }
}

/// Whether any scope listing `action` matches the name (see
/// `Token.moqtMatchesName`).
pub fn matches_name(
    claim: &MoqtClaim,
    action: i64,
    namespace: &[Vec<u8>],
    track: Option<&[u8]>,
) -> bool {
    claim
        .scopes()
        .iter()
        .filter(|scope| scope.action_codes().contains(&action))
        .any(|scope| scope.matches_name(namespace, track))
}

pub fn claim_to_js(claim: &MoqtClaim) -> Result<JsValue> {
    let scopes = Array::new();
    for scope in claim.scopes() {
        let object = Object::new();
        let actions: Array = scope
            .action_codes()
            .iter()
            .map(|&code| JsValue::from_f64(code as f64))
            .collect();
        set(&object, "actions", &actions)?;
        let namespace: Array = scope.namespace_matches().iter().map(match_to_js).collect();
        set(&object, "namespace", &namespace)?;
        set(
            &object,
            "namespaceEnd",
            &scope.namespace_is_exact_length().into(),
        )?;
        if let Some(track) = scope.track() {
            set(&object, "track", &match_to_js(track))?;
        }
        scopes.push(&object);
    }
    Ok(scopes.into())
}

fn match_to_js(m: &BinMatch) -> JsValue {
    let (kind, bytes) = match m {
        BinMatch::Exact(b) => ("exact", b),
        BinMatch::Prefix(b) => ("prefix", b),
        BinMatch::Suffix(b) => ("suffix", b),
    };
    let object = Object::new();
    // Setting a property on a fresh object can't fail.
    let _ = set(&object, kind, &Uint8Array::from(bytes.as_slice()));
    object.into()
}

/// An action code: a `MoqtAction` value. Unknown codes are kept in scopes
/// (they never match), as the core crate does.
fn action_code(value: &JsValue, path: &str) -> Result<i64> {
    match value.as_f64() {
        Some(n) if js_sys::Number::is_safe_integer(value) => Ok(n as i64),
        _ => Err(type_error(&format!(
            "{path}: must be a MoqtAction value (an integer)"
        ))),
    }
}

/// A namespace field or track name: a string (UTF-8) or a `Uint8Array`.
fn name(value: &JsValue, path: &str) -> Result<Vec<u8>> {
    if let Some(s) = crate::cbor::js_string(value, path)? {
        Ok(s.into_bytes())
    } else if let Some(bytes) = value.dyn_ref::<Uint8Array>() {
        Ok(bytes.to_vec())
    } else {
        Err(type_error(&format!(
            "{path}: must be a string or a Uint8Array"
        )))
    }
}

pub fn names(value: &JsValue, path: &str) -> Result<Vec<Vec<u8>>> {
    as_array(value, path)?
        .iter()
        .enumerate()
        .map(|(i, field)| name(&field, &format!("{path}[{i}]")))
        .collect()
}

pub fn name_opt(value: &JsValue, path: &str) -> Result<Option<Vec<u8>>> {
    if value.is_undefined() {
        Ok(None)
    } else {
        name(value, path).map(Some)
    }
}

fn as_array(value: &JsValue, path: &str) -> Result<Array> {
    if Array::is_array(value) {
        Ok(value.clone().unchecked_into())
    } else {
        Err(type_error(&format!("{path}: must be an array")))
    }
}

fn set(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}
