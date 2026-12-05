//! The `catu` (URI) claim (CTA-5007-B §4.6.10), keyed by component name.
//!
//! A claim is an object from component names (`scheme`, `host`, `port`,
//! `path`, `query`, `parent_path`, `filename`, `stem`, `extension`) to one
//! match or an array of them, all of which must hold; an empty array lists
//! the component with no match (an empty match map, which restricts
//! nothing), as a decoded claim can. A match is exactly one
//! of `{ exact | prefix | suffix | contains: string }`,
//! `{ regex: string, groups?: (string | null)[] }` or
//! `{ sha256 | sha512_256: Uint8Array }`. Decoded claims always list a
//! component's matches in an array, and a regex's `groups` even when empty.

use common_access_token::{CatuClaim, UriComponent, UriMatch};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

use crate::cbor::js_string;
use crate::error::{cat_error, type_error, Result};
use crate::fields::Fields;

/// The match kinds, by the names `UriMatch::type_name` gives them.
const KINDS: [&str; 7] = [
    "exact",
    "prefix",
    "suffix",
    "contains",
    "regex",
    "sha256",
    "sha512_256",
];

/// Reads a `catu` claim, and checks it encodes to a claim verifiers parse.
pub fn parse_claim(value: &JsValue, path: &str) -> Result<CatuClaim> {
    let names: Vec<&str> = UriComponent::ALL.iter().map(|c| c.as_str()).collect();
    let fields = Fields::required(value, path, &names)?;
    let mut claim = CatuClaim::new();
    for &component in UriComponent::ALL {
        let name = component.as_str();
        let spec = fields.get(name)?;
        if spec.is_undefined() {
            continue;
        }
        let matches = parse_matches(&spec, &fields.path(name), "component")?;
        if matches.is_empty() {
            // An empty match map, kept so catuClaim() output signs back to
            // the same bytes
            claim = claim.with_unrestricted(component);
        }
        for m in matches {
            claim = claim.with(component, m).map_err(cat_error)?;
        }
    }
    CatuClaim::from_cbor(&claim.to_cbor()).map_err(cat_error)
}

/// Reads one match, or an array of matches of different kinds, for a URI
/// component or (in `cath`) a header; an empty array gives none. `holder`
/// names what holds them, for the message about a repeated kind.
pub(crate) fn parse_matches(spec: &JsValue, path: &str, holder: &str) -> Result<Vec<UriMatch>> {
    let specs: Vec<(JsValue, String)> = if Array::is_array(spec) {
        let array: &Array = spec.unchecked_ref();
        array
            .iter()
            .enumerate()
            .map(|(i, m)| (m, format!("{path}[{i}]")))
            .collect()
    } else {
        vec![(spec.clone(), path.to_string())]
    };
    let mut matches: Vec<UriMatch> = Vec::with_capacity(specs.len());
    for (spec, match_path) in specs {
        let m = parse_match(&spec, &match_path)?;
        // CatuClaim::with and cath::create refuse it too, but with a
        // CatError; this is a TypeError naming the spec's path.
        if matches
            .iter()
            .any(|existing| existing.match_type() == m.match_type())
        {
            return Err(type_error(&format!(
                "{path}: more than one {} match; a {holder} holds at most one of each kind",
                m.type_name()
            )));
        }
        matches.push(m);
    }
    Ok(matches)
}

fn parse_match(value: &JsValue, path: &str) -> Result<UriMatch> {
    let mut allowed = KINDS.to_vec();
    allowed.push("groups");
    let fields = Fields::required(value, path, &allowed)?;
    // Read each kind once, and use the value read: a getter can't make the
    // check and the conversion see different values, and its errors
    // propagate rather than counting as "not set".
    let mut kinds = Vec::new();
    for kind in KINDS {
        let value = fields.get(kind)?;
        if !value.is_undefined() {
            kinds.push((kind, value));
        }
    }
    let Some((kind, value)) = kinds.pop().filter(|_| kinds.is_empty()) else {
        return Err(type_error(&format!(
            "{path}: a match is exactly one of {{ exact }}, {{ prefix }}, {{ suffix }}, \
             {{ contains }}, {{ regex }}, {{ sha256 }} or {{ sha512_256 }}"
        )));
    };
    let groups = fields.get("groups")?;
    if kind != "regex" && !groups.is_undefined() {
        return Err(type_error(&format!(
            "{}: only a regex match has groups",
            fields.path("groups")
        )));
    }
    let kind_path = fields.path(kind);
    // js_string refuses a lone surrogate rather than signing U+FFFD in its
    // place.
    let text = || {
        js_string(&value, &kind_path)?
            .ok_or_else(|| type_error(&format!("{kind_path}: must be a string")))
    };
    let bytes = || {
        value
            .dyn_ref::<Uint8Array>()
            .map(Uint8Array::to_vec)
            .ok_or_else(|| type_error(&format!("{kind_path}: must be a Uint8Array")))
    };
    Ok(match kind {
        "exact" => UriMatch::Exact(text()?),
        "prefix" => UriMatch::Prefix(text()?),
        "suffix" => UriMatch::Suffix(text()?),
        "contains" => UriMatch::Contains(text()?),
        "regex" => UriMatch::Regex {
            pattern: text()?,
            groups: parse_groups(&groups, &fields.path("groups"))?,
        },
        "sha256" => UriMatch::Sha256(bytes()?),
        _ => UriMatch::Sha512_256(bytes()?),
    })
}

/// A regex's group values: an array of strings and nulls.
fn parse_groups(value: &JsValue, path: &str) -> Result<Vec<Option<String>>> {
    if value.is_undefined() {
        return Ok(Vec::new());
    }
    if !Array::is_array(value) {
        return Err(type_error(&format!(
            "{path}: must be an array of strings and nulls"
        )));
    }
    let array: &Array = value.unchecked_ref();
    array
        .iter()
        .enumerate()
        .map(|(i, group)| {
            if group.is_null() {
                Ok(None)
            } else {
                let group_path = format!("{path}[{i}]");
                js_string(&group, &group_path)?
                    .map(Some)
                    .ok_or_else(|| type_error(&format!("{group_path}: must be a string or null")))
            }
        })
        .collect()
}

pub fn claim_to_js(claim: &CatuClaim) -> Result<JsValue> {
    let object = Object::new();
    for (component, matches) in claim.components() {
        set(&object, component.as_str(), &matches_to_js(matches)?)?;
    }
    Ok(object.into())
}

/// Matches as an array of `{ kind: value }` objects
pub(crate) fn matches_to_js(matches: &[UriMatch]) -> Result<JsValue> {
    let array = Array::new();
    for m in matches {
        array.push(&match_to_js(m)?);
    }
    Ok(array.into())
}

fn match_to_js(m: &UriMatch) -> Result<JsValue> {
    let object = Object::new();
    let kind = m.type_name();
    match m {
        UriMatch::Exact(text)
        | UriMatch::Prefix(text)
        | UriMatch::Suffix(text)
        | UriMatch::Contains(text) => set(&object, kind, &JsValue::from_str(text))?,
        UriMatch::Regex { pattern, groups } => {
            set(&object, kind, &JsValue::from_str(pattern))?;
            let groups: Array = groups
                .iter()
                .map(|group| group.as_deref().map_or(JsValue::NULL, JsValue::from_str))
                .collect();
            set(&object, "groups", &groups)?;
        }
        UriMatch::Sha256(hash) | UriMatch::Sha512_256(hash) => {
            set(&object, kind, &Uint8Array::from(hash.as_slice()))?
        }
        // UriMatch is #[non_exhaustive]; the core crate parses no other kind.
        _ => return Err(js_sys::Error::new(&format!("unsupported CATU match type {kind}")).into()),
    }
    Ok(object.into())
}

fn set(object: &Object, key: &str, value: &JsValue) -> Result<()> {
    Reflect::set(object, &JsValue::from_str(key), value).map(|_| ())
}
