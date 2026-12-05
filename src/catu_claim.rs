//! # The CATU (URI) claim (CTA-5007-B §4.6.10)
//!
//! A `catu` claim restricts the request URI. It maps URI components to the
//! matches each must satisfy:
//!
//! ```text
//! catu-value = { + uri-component => { + match-type => match-value } }
//! ```
//!
//! [`CatuClaim`] is the typed form. Every match on a component must hold
//! (they're ANDed), and so must every component. A component holds at most
//! one match of each type, because match types are the keys of a CBOR map.
//!
//! [`CatuClaim::from_cbor`] checks the claim's shape, with the same rules and
//! messages as [`Token::verify_claims`](crate::Token::verify_claims): unknown
//! components and match types, and match values of the wrong type, are
//! rejected rather than skipped. Whether a regular expression is usable is
//! checked only when verifying (see [`UriMatch::Regex`]), so a claim that
//! verification would reject for its pattern still parses and can be
//! inspected.
//!
//! ## Example
//!
//! ```rust
//! use common_access_token::{
//!     Algorithm, CatuClaim, TokenBuilder, UriComponent, UriMatch, VerificationOptions,
//! };
//!
//! let claim = CatuClaim::new()
//!     .with(UriComponent::Scheme, UriMatch::Exact("https".into()))?
//!     .with(UriComponent::Host, UriMatch::Suffix(".example.com".into()))?
//!     .with(UriComponent::Path, UriMatch::Prefix("/videos/".into()))?
//!     .with(UriComponent::Extension, UriMatch::Exact(".m3u8".into()))?;
//!
//! let key = b"my-secret-key-for-hmac-sha256-algorithm";
//! let token = TokenBuilder::new()
//!     .algorithm(Algorithm::HmacSha256)
//!     .catu(claim.clone())
//!     .sign(key)
//!     .unwrap();
//! assert_eq!(token.catu_claim().unwrap(), Some(claim));
//!
//! let options = |uri| VerificationOptions::new().uri(uri);
//! assert!(token
//!     .verify_claims(&options("https://cdn.example.com/videos/a.m3u8"))
//!     .is_ok());
//! assert!(token
//!     .verify_claims(&options("https://cdn.example.com/videos/a.ts"))
//!     .is_err());
//! # Ok::<(), common_access_token::Error>(())
//! ```

use crate::constants::{match_types, uri_components};
use crate::error::Error;
use crate::header::{CborValue, MapKey};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// A URI component a `catu` claim can restrict (CTA-5007-B §4.6.10)
///
/// Components order by their code, the order they're encoded and checked
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UriComponent {
    /// The scheme (0), lowercased by normalization
    Scheme,
    /// The host (1), lowercased by normalization
    Host,
    /// The port (2), empty when the URI gives none or the scheme's default
    Port,
    /// The path (3)
    Path,
    /// The query (4), without the `?`
    Query,
    /// The path up to, not including, the last `/` (5)
    ParentPath,
    /// The path after the last `/` (6)
    Filename,
    /// The filename up to, not including, its last `.` (7)
    Stem,
    /// The filename from its last `.`, included (8); empty without one
    Extension,
}

impl UriComponent {
    /// Every component, in code order
    pub const ALL: &'static [UriComponent] = &[
        UriComponent::Scheme,
        UriComponent::Host,
        UriComponent::Port,
        UriComponent::Path,
        UriComponent::Query,
        UriComponent::ParentPath,
        UriComponent::Filename,
        UriComponent::Stem,
        UriComponent::Extension,
    ];

    /// The component's code, its key in the claim (see [`uri_components`])
    pub fn code(self) -> i32 {
        match self {
            UriComponent::Scheme => uri_components::SCHEME,
            UriComponent::Host => uri_components::HOST,
            UriComponent::Port => uri_components::PORT,
            UriComponent::Path => uri_components::PATH,
            UriComponent::Query => uri_components::QUERY,
            UriComponent::ParentPath => uri_components::PARENT_PATH,
            UriComponent::Filename => uri_components::FILENAME,
            UriComponent::Stem => uri_components::STEM,
            UriComponent::Extension => uri_components::EXTENSION,
        }
    }

    /// The component with this code, if CTA-5007-B defines one
    pub fn from_code(code: i32) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.code() == code)
    }

    /// The component's name: `scheme`, `host`, `port`, `path`, `query`,
    /// `parent_path`, `filename`, `stem` or `extension`
    pub fn as_str(self) -> &'static str {
        match self {
            UriComponent::Scheme => "scheme",
            UriComponent::Host => "host",
            UriComponent::Port => "port",
            UriComponent::Path => "path",
            UriComponent::Query => "query",
            UriComponent::ParentPath => "parent_path",
            UriComponent::Filename => "filename",
            UriComponent::Stem => "stem",
            UriComponent::Extension => "extension",
        }
    }
}

impl PartialOrd for UriComponent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for UriComponent {
    fn cmp(&self, other: &Self) -> Ordering {
        self.code().cmp(&other.code())
    }
}

impl fmt::Display for UriComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses a component from its exact name, as [`UriComponent::as_str`]
/// gives it
impl FromStr for UriComponent {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        Self::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == name)
            .ok_or_else(|| invalid(format!("Unsupported CATU URI component {name:?}")))
    }
}

/// A match on a URI component (CTA-5007-B §4.6.10)
///
/// Text matches compare the normalized component exactly (case-sensitively,
/// except that normalization lowercases the scheme and host). Hash matches
/// compare a digest of the component's text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UriMatch {
    /// The component is exactly this text (match type 0)
    Exact(String),
    /// The component starts with this text (1)
    Prefix(String),
    /// The component ends with this text (2)
    Suffix(String),
    /// The component contains this text (3)
    Contains(String),
    /// The component matches a POSIX extended regular expression (4)
    ///
    /// The pattern is unanchored and case-sensitive. Each entry in `groups`
    /// stands for a capture group, in order: `None` matches anything, and
    /// `Some(text)` requires the group to capture exactly `text`.
    ///
    /// These are checked when verifying, not by [`CatuClaim::from_cbor`].
    /// Verification rejects the claim when the pattern uses syntax that POSIX
    /// and the Rust regex engine read differently, when `groups` lists more
    /// entries than the pattern has groups, and when any entry is
    /// `Some(text)`: comparing captures needs POSIX leftmost-longest
    /// semantics, which this crate doesn't implement.
    Regex {
        /// The pattern
        pattern: String,
        /// One entry per capture group, in order
        groups: Vec<Option<String>>,
    },
    /// The SHA-256 digest of the component is these bytes (-1)
    Sha256(Vec<u8>),
    /// The SHA-512/256 digest of the component is these bytes (-2)
    Sha512_256(Vec<u8>),
}

impl UriMatch {
    /// The match type's code, its key in the claim (see [`match_types`])
    pub fn match_type(&self) -> i32 {
        match self {
            UriMatch::Exact(_) => match_types::EXACT,
            UriMatch::Prefix(_) => match_types::PREFIX,
            UriMatch::Suffix(_) => match_types::SUFFIX,
            UriMatch::Contains(_) => match_types::CONTAINS,
            UriMatch::Regex { .. } => match_types::REGEX,
            UriMatch::Sha256(_) => match_types::SHA256,
            UriMatch::Sha512_256(_) => match_types::SHA512_256,
        }
    }

    /// The match type's name: `exact`, `prefix`, `suffix`, `contains`,
    /// `regex`, `sha256` or `sha512_256`
    pub fn type_name(&self) -> &'static str {
        match self {
            UriMatch::Exact(_) => "exact",
            UriMatch::Prefix(_) => "prefix",
            UriMatch::Suffix(_) => "suffix",
            UriMatch::Contains(_) => "contains",
            UriMatch::Regex { .. } => "regex",
            UriMatch::Sha256(_) => "sha256",
            UriMatch::Sha512_256(_) => "sha512_256",
        }
    }

    /// The match value, as encoded in the claim
    fn value_to_cbor(&self) -> CborValue {
        match self {
            UriMatch::Exact(text)
            | UriMatch::Prefix(text)
            | UriMatch::Suffix(text)
            | UriMatch::Contains(text) => CborValue::Text(text.clone()),
            UriMatch::Regex { pattern, groups } => CborValue::Array(
                std::iter::once(CborValue::Text(pattern.clone()))
                    .chain(groups.iter().map(|group| match group {
                        Some(text) => CborValue::Text(text.clone()),
                        None => CborValue::Null,
                    }))
                    .collect(),
            ),
            UriMatch::Sha256(hash) | UriMatch::Sha512_256(hash) => CborValue::Bytes(hash.clone()),
        }
    }

    /// Reads the match under `key` in the match conditions for `target`
    fn from_cbor<K: fmt::Display>(
        key: &K,
        code: Option<i32>,
        value: &CborValue,
        target: &MatchTarget<'_>,
    ) -> Result<Self, Error> {
        let MatchTarget {
            claim,
            name,
            redact,
        } = *target;
        let invalid = |message: String| target.malformed(message);
        let malformed = || invalid(format!("Malformed {claim} match type {key} for {name}"));
        let text = || match value {
            CborValue::Text(text) => Ok(text.clone()),
            _ => Err(malformed()),
        };
        let bytes = || match value {
            CborValue::Bytes(bytes) => Ok(bytes.clone()),
            _ => Err(malformed()),
        };
        Ok(match code {
            Some(match_types::EXACT) => UriMatch::Exact(text()?),
            Some(match_types::PREFIX) => UriMatch::Prefix(text()?),
            Some(match_types::SUFFIX) => UriMatch::Suffix(text()?),
            Some(match_types::CONTAINS) => UriMatch::Contains(text()?),
            Some(match_types::REGEX) => {
                let Some((CborValue::Text(pattern), groups)) = (match value {
                    CborValue::Array(array) => array.split_first(),
                    _ => None,
                }) else {
                    return Err(malformed());
                };
                let groups = groups
                    .iter()
                    .map(|group| match group {
                        CborValue::Null => Ok(None),
                        CborValue::Text(text) => Ok(Some(text.clone())),
                        bad => {
                            // A cath group value can hold a credential, so
                            // only its kind is named.
                            let got = if redact {
                                kind(bad).to_string()
                            } else {
                                format!("{bad:?}")
                            };
                            Err(invalid(format!(
                                "Malformed {claim} regex group value for {name}: expected text or null, got {got}"
                            )))
                        }
                    })
                    .collect::<Result<_, _>>()?;
                UriMatch::Regex {
                    pattern: pattern.clone(),
                    groups,
                }
            }
            Some(match_types::SHA256) => UriMatch::Sha256(bytes()?),
            Some(match_types::SHA512_256) => UriMatch::Sha512_256(bytes()?),
            // A key that isn't a match type code could be text from anywhere
            // in a hand-built cath claim, so it isn't quoted there.
            None if redact => {
                return Err(invalid(format!(
                    "Unsupported {claim} match type for {name}: the key isn't a match type code"
                )))
            }
            _ => {
                return Err(invalid(format!(
                    "Unsupported {claim} match type {key} for {name}"
                )))
            }
        })
    }
}

/// What kind of CBOR value `value` is, without its contents
fn kind(value: &CborValue) -> &'static str {
    match value {
        CborValue::Integer(_) => "an integer",
        CborValue::Bytes(_) => "a byte string",
        CborValue::Text(_) => "text",
        CborValue::Map(_) => "a map",
        CborValue::Array(_) => "an array",
        CborValue::Null => "null",
        CborValue::Bool(_) => "a boolean",
        CborValue::Float(_) => "a float",
        CborValue::Tag(..) => "a tag",
        CborValue::Undefined | CborValue::Simple(_) => "a simple value",
    }
}

/// The `catu` claim: the matches each URI component must satisfy
///
/// Build one with [`CatuClaim::new`] and [`CatuClaim::with`], and add it to a
/// token with [`TokenBuilder::catu`](crate::TokenBuilder::catu). Read one
/// with [`Token::catu_claim`](crate::Token::catu_claim). An empty claim
/// restricts nothing, but a token carrying it still needs a request URI to
/// verify.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CatuClaim {
    /// Each component's matches, sorted by match type code
    components: BTreeMap<UriComponent, Vec<UriMatch>>,
}

impl CatuClaim {
    /// An empty claim
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a match on `component`
    ///
    /// The component must satisfy every match added to it. It holds at most
    /// one match of each type, since match types are CBOR map keys, so adding
    /// a second match of a type the component already has fails with
    /// [`Error::MalformedClaim`]. Replacing the first would silently drop a
    /// restriction the caller wrote, and the token would allow more than
    /// intended.
    pub fn with(mut self, component: UriComponent, m: UriMatch) -> Result<Self, Error> {
        let matches = self.components.entry(component).or_default();
        match matches.binary_search_by_key(&m.match_type(), UriMatch::match_type) {
            Ok(_) => Err(invalid(format!(
                "CATU component {component} already has a {} match; it can hold one of each type",
                m.type_name()
            ))),
            Err(i) => {
                matches.insert(i, m);
                Ok(self)
            }
        }
    }

    /// Lists `component` with no match of its own: an empty match map, which
    /// restricts nothing (CTA-5007-B §4.6.10 makes every match type
    /// optional)
    ///
    /// Matches added with [`CatuClaim::with`] still apply. This is for
    /// re-encoding a claim read with [`CatuClaim::from_cbor`] as it was
    /// signed.
    pub fn with_unrestricted(mut self, component: UriComponent) -> Self {
        self.components.entry(component).or_default();
        self
    }

    /// The restricted components and their matches, in code order
    ///
    /// Each component's matches are in match type code order. A claim read
    /// with [`CatuClaim::from_cbor`] can list a component with no matches,
    /// which restricts nothing.
    pub fn components(&self) -> impl Iterator<Item = (UriComponent, &[UriMatch])> + '_ {
        self.components
            .iter()
            .map(|(component, matches)| (*component, matches.as_slice()))
    }

    /// The matches on `component`, in match type code order; empty if the
    /// claim doesn't restrict it
    pub fn matches(&self, component: UriComponent) -> &[UriMatch] {
        self.components
            .get(&component)
            .map_or(&[][..], Vec::as_slice)
    }

    /// Encode the claim as a CBOR value
    pub fn to_cbor(&self) -> CborValue {
        int_map(self.components.iter().map(|(component, matches)| {
            (
                component.code(),
                int_map(matches.iter().map(|m| (m.match_type(), m.value_to_cbor()))),
            )
        }))
    }

    /// Parse a claim from a CBOR value
    ///
    /// Returns [`Error::MalformedClaim`], with the verifier's message, if the
    /// claim isn't a map of components to maps of matches, names a component
    /// or match type CTA-5007-B doesn't define, or holds a match value of the
    /// wrong type (text for the text and regex matches, bytes for the hash
    /// matches, text or null for regex groups). Regular expressions aren't
    /// checked here; see [`UriMatch::Regex`].
    pub fn from_cbor(value: &CborValue) -> Result<Self, Error> {
        let CborValue::Map(map) = value else {
            return Err(invalid("CATU claim is not a map".to_string()));
        };
        let mut components = BTreeMap::new();
        for (key, conditions) in map {
            // CTA-5007-B 4.6.10 defines components 0-8 only. Skipping an
            // unknown one would accept a URI the issuer meant to restrict.
            let component = int_key(key)
                .and_then(UriComponent::from_code)
                .ok_or_else(|| invalid(format!("Unsupported CATU URI component {key}")))?;
            let CborValue::Map(conditions) = conditions else {
                return Err(invalid(format!(
                    "Match conditions for {component} is not a map"
                )));
            };
            let name = component.to_string();
            let target = MatchTarget {
                claim: "CATU",
                name: &name,
                redact: false,
            };
            components.insert(component, parse_matches(conditions, &target)?);
        }
        Ok(Self { components })
    }
}

/// Which claim's match conditions are being read, for error messages
#[derive(Clone, Copy)]
pub(crate) struct MatchTarget<'a> {
    /// The claim, as messages name it: `"CATU"` or `"CATH"`
    pub claim: &'static str,
    /// What the matches apply to: a URI component (`"path"`) or a header
    /// (`"header user-agent"`)
    pub name: &'a str,
    /// Leave the claim's values out of messages, naming only their kind: a
    /// cath match, regex group value or match key can hold a credential
    /// (`Authorization`, `Cookie`). The match type code and the name are
    /// still given.
    pub redact: bool,
}

impl MatchTarget<'_> {
    /// The error for a malformed claim: an `Error::MalformedClaim` naming
    /// the claim (`catu` or `cath`)
    fn malformed(&self, message: String) -> Error {
        Error::malformed(&self.claim.to_ascii_lowercase(), message)
    }
}

/// Reads a map of match conditions (CTA-5007-B 4.6.10's `match`, used by
/// both `catu` and `cath`), sorted by match type code
pub(crate) fn parse_matches(
    conditions: &BTreeMap<MapKey, CborValue>,
    target: &MatchTarget<'_>,
) -> Result<Vec<UriMatch>, Error> {
    let mut matches = conditions
        .iter()
        .map(|(key, value)| UriMatch::from_cbor(key, int_key(key), value, target))
        .collect::<Result<Vec<_>, _>>()?;
    matches.sort_by_key(UriMatch::match_type);
    Ok(matches)
}

/// The integer a CATU map key holds, if it holds one. This and [`int_map`]
/// are the only places that depend on the map key type.
fn int_key(key: &MapKey) -> Option<i32> {
    // try_from, not `as`: a key like 2^32 + 3 mustn't read as path (3).
    key.as_int().and_then(|i| i32::try_from(i).ok())
}

/// A CBOR map with integer keys
fn int_map(entries: impl IntoIterator<Item = (i32, CborValue)>) -> CborValue {
    CborValue::map(entries)
}

fn invalid(message: String) -> Error {
    Error::malformed("catu", message)
}
