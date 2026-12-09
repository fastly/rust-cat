//! # CAT-specific Claims
//!
//! This module provides helper functions and structures for working with
//! Common Access Token (CAT) specific claims as defined in the CAT specification.
//!
//! ## Available CAT Claims
//!
//! - **CATU** (Common Access Token URI) - limits the URI to which the token can provide access
//! - **CATR** (Common Access Token Renewal) - instructions for token renewal
//! - **CATM** (Common Access Token Methods) - limits HTTP methods
//! - **CATREPLAY** - controls token replay behavior
//! - **CATV** (Common Access Token Version) - CAT specification version
//! - **CATNIP** (Common Access Token Network IP) - IP address restrictions
//! - **CATGEOISO3166** - geographic country/region restrictions
//! - **CATDPOP** (Common Access Token DPoP Settings) - DPoP configuration
//! - **CATNETPRINT** (Common Access Token Network Fingerprint) - network fingerprint restrictions
//! - **CATH** (Common Access Token Header) - request header restrictions
//! - **CATIF** (Common Access Token If) - how to respond to a request whose
//!   token is unacceptable
//!
//! The other CAT claims have claim keys in [`keys`] and [`crate::cat_keys`],
//! but no builder. catpor, catalpn, catgeocoord, catgeoalt, cattpk and
//! catifdata can be built by hand with `custom_cbor` and [`CborValue::map`],
//! following CTA-5007-B.
//!
//! ## CATU Claim (URI Validation)
//!
//! The CATU claim allows you to specify URI component restrictions. For example:
//!
//! ```rust
//! use common_access_token::{catu, uri_components, cat_keys};
//! use std::collections::BTreeMap;
//!
//! // Create a CATU claim for URI validation
//! let mut catu_components = BTreeMap::new();
//!
//! // Restrict to https scheme
//! catu_components.insert(uri_components::SCHEME, catu::exact_match("https"));
//!
//! // Restrict to example.com host
//! catu_components.insert(uri_components::HOST, catu::suffix_match(".example.com"));
//!
//! // Restrict to paths starting with /api
//! catu_components.insert(uri_components::PATH, catu::prefix_match("/api"));
//!
//! // Create the CATU claim
//! let catu_claim = catu::create(catu_components);
//! ```
//!
//! ## CATM Claim (HTTP Methods)
//!
//! The CATM claim restricts which HTTP methods are allowed:
//!
//! ```rust
//! use common_access_token::{catm, cat_keys};
//!
//! // Create a CATM claim allowing only GET and HEAD methods
//! let allowed_methods = vec!["GET", "HEAD"];
//! let catm_claim = catm::create(allowed_methods).unwrap();
//! ```
//!
//! ## CATREPLAY Claim (Replay Protection)
//!
//! The CATREPLAY claim controls token replay behavior:
//!
//! ```rust
//! use common_access_token::{catreplay, cat_keys};
//!
//! // Create a CATREPLAY claim that prohibits token reuse
//! let catreplay_claim = catreplay::prohibited();
//!
//! // Or allow token reuse
//! let catreplay_permitted = catreplay::permitted();
//!
//! // Or enable reuse detection
//! let catreplay_detect = catreplay::reuse_detection();
//! ```
//!
//! ## CATR Claim (Token Renewal)
//!
//! The CATR claim provides instructions for token renewal:
//!
//! ```rust
//! use common_access_token::{catr, cat_keys};
//! use common_access_token::current_timestamp;
//!
//! let now = current_timestamp();
//!
//! // Create an automatic renewal claim
//! // This extends expiration by 3600 seconds with a deadline 3000 seconds from now
//! let renewal_params = catr::automatic_renewal(3600, Some((now + 3000) as i64));
//! let catr_claim = catr::create(renewal_params).unwrap();
//!
//! // Or create a cookie-based renewal claim
//! let cookie_renewal = catr::cookie_renewal(
//!     3600,
//!     Some((now + 3000) as i64),
//!     Some("session"),
//!     Some(vec!["Secure", "HttpOnly"])
//! );
//! ```
//!
//! ## CATNETPRINT Claim (Network Fingerprint)
//!
//! The CATNETPRINT claim provides instructions for validating a Network Fingerprint:
//!
//! ```rust
//! use common_access_token::{catnetprint, FingerprintType};
//!
//! // Create a network fingerprint claim
//! // Possible fingerprint-type values: JA3, JA4, JA4S, JA4H, JA4L, JA4X, JA4SSH, JA4T, JA4TS, JA4TScan
//! // Example JA4 value: t13d1516h2_8daaf6152771_b186095e22b6
//! let catnetprint_claim = catnetprint::create(FingerprintType::JA4, "t13d1516h2_8daaf6152771_b186095e22b6");
//! ```

use crate::header::{CborValue, MapKey};
use std::collections::BTreeMap;

/// CAT-specific claim keys
pub mod keys {
    use crate::constants::cat_keys;

    /// Common Access Token Replay (catreplay) claim key
    pub const CATREPLAY: i32 = cat_keys::CATREPLAY;
    /// Common Access Token Probability of Rejection (catpor) claim key
    pub const CATPOR: i32 = cat_keys::CATPOR;
    /// Common Access Token Version (catv) claim key
    pub const CATV: i32 = cat_keys::CATV;
    /// Common Access Token Network IP (catnip) claim key
    pub const CATNIP: i32 = cat_keys::CATNIP;
    /// Common Access Token URI (catu) claim key
    pub const CATU: i32 = cat_keys::CATU;
    /// Common Access Token Methods (catm) claim key
    pub const CATM: i32 = cat_keys::CATM;
    /// Common Access Token ALPN (catalpn) claim key
    pub const CATALPN: i32 = cat_keys::CATALPN;
    /// Common Access Token Header (cath) claim key
    pub const CATH: i32 = cat_keys::CATH;
    /// Common Access Token Geographic ISO3166 (catgeoiso3166) claim key
    pub const CATGEOISO3166: i32 = cat_keys::CATGEOISO3166;
    /// Common Access Token Geographic Coordinate (catgeocoord) claim key
    pub const CATGEOCOORD: i32 = cat_keys::CATGEOCOORD;
    /// Common Access Token Altitude (catgeoalt) claim key
    pub const CATGEOALT: i32 = cat_keys::CATGEOALT;
    /// Common Access Token TLS Public Key (cattpk) claim key
    pub const CATTPK: i32 = cat_keys::CATTPK;
    /// Common Access Token If Data (catifdata) claim key
    pub const CATIFDATA: i32 = cat_keys::CATIFDATA;
    /// Common Access Token DPoP Settings (catdpop) claim key
    pub const CATDPOP: i32 = cat_keys::CATDPOP;
    /// Common Access Token If (catif) claim key
    pub const CATIF: i32 = cat_keys::CATIF;
    /// Common Access Token Renewal (catr) claim key
    pub const CATR: i32 = cat_keys::CATR;
    /// Common Access Token Network Fingerprint (catnetprint) claim key
    /// (provisional; see [`cat_keys::CATNETPRINT`])
    pub const CATNETPRINT: i32 = cat_keys::CATNETPRINT;
}

/// Helper functions for creating CATNETPRINT (Common Access Token Network Fingerprint) claims
pub mod catnetprint {
    use super::*;
    use crate::{constants::netprint_params, Error, FingerprintType};

    /// Checks a CATNETPRINT claim's shape as `Token::verify_claims` reads
    /// it: a map with an integer fingerprint type and a text fingerprint
    /// value. Fails with `Error::MalformedClaim`.
    pub(crate) fn check(value: &CborValue) -> Result<(), Error> {
        let invalid = |why: &str| Error::malformed("catnetprint", why);
        let CborValue::Map(map) = value else {
            return Err(invalid("CATNETPRINT claim is not a map"));
        };
        if !matches!(
            map.get(&MapKey::from(netprint_params::FINGERPRINT_TYPE)),
            Some(CborValue::Integer(_))
        ) {
            return Err(invalid(
                "Missing or invalid Fingerprint Type in CATNETPRINT claim",
            ));
        }
        if !matches!(
            map.get(&MapKey::from(netprint_params::FINGERPRINT_VALUE)),
            Some(CborValue::Text(_))
        ) {
            return Err(invalid(
                "Missing or invalid Fingerprint Value in CATNETPRINT claim",
            ));
        }
        Ok(())
    }

    /// Creates a CATNETPRINT claim requiring the given fingerprint
    pub fn create(fingerprint_type: FingerprintType, fingerprint_value: &str) -> CborValue {
        let mut params = BTreeMap::new();
        params.insert(
            netprint_params::FINGERPRINT_TYPE,
            CborValue::Integer(fingerprint_type as i64),
        );
        params.insert(
            netprint_params::FINGERPRINT_VALUE,
            CborValue::Text(fingerprint_value.to_string()),
        );
        CborValue::map(params)
    }
}

/// Helper functions for creating CATU (Common Access Token URI) claims
///
/// These build the raw CBOR value. [`CatuClaim`](crate::CatuClaim) is a
/// typed alternative that also reads claims back: build one with
/// [`CatuClaim::with`](crate::CatuClaim::with), add it with
/// [`TokenBuilder::catu`](crate::TokenBuilder::catu), and parse one with
/// [`Token::catu_claim`](crate::Token::catu_claim).
pub mod catu {
    use super::*;
    use crate::constants::match_types;

    /// Creates a CATU claim with the specified URI component restrictions
    pub fn create(components: BTreeMap<i32, BTreeMap<i32, CborValue>>) -> CborValue {
        CborValue::map(
            components
                .into_iter()
                .map(|(component_key, match_map)| (component_key, CborValue::map(match_map))),
        )
    }

    /// Creates a match condition for exact text matching
    pub fn exact_match(text: &str) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::EXACT, CborValue::Text(text.to_string()));
        map
    }

    /// Creates a match condition for prefix matching
    pub fn prefix_match(prefix: &str) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::PREFIX, CborValue::Text(prefix.to_string()));
        map
    }

    /// Creates a match condition for suffix matching
    pub fn suffix_match(suffix: &str) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::SUFFIX, CborValue::Text(suffix.to_string()));
        map
    }

    /// Creates a match condition for contains matching
    pub fn contains_match(text: &str) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::CONTAINS, CborValue::Text(text.to_string()));
        map
    }

    /// Creates a match condition for regex matching
    ///
    /// `pattern` is unanchored and case-sensitive. Each entry in `groups`
    /// stands for a capture group, in order; listing more entries than the
    /// pattern has groups makes the claim reject every URI (CTA-5007-B
    /// 4.6.10). `None` matches anything. `Some(text)` would require the group
    /// to capture exactly `text` under POSIX rules, which this library doesn't
    /// implement, so verification rejects claims that use it.
    pub fn regex_match(pattern: &str, groups: Vec<Option<String>>) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();

        let mut array = vec![CborValue::Text(pattern.to_string())];
        for group in groups {
            match group {
                Some(text) => array.push(CborValue::Text(text)),
                None => array.push(CborValue::Null),
            }
        }

        map.insert(match_types::REGEX, CborValue::Array(array));
        map
    }

    /// Creates a match condition for SHA-256 matching
    pub fn sha256_match(hash: Vec<u8>) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::SHA256, CborValue::Bytes(hash));
        map
    }

    /// Creates a match condition for SHA-512/256 matching
    pub fn sha512_256_match(hash: Vec<u8>) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(match_types::SHA512_256, CborValue::Bytes(hash));
        map
    }
}

/// Helper functions for creating CATR (Common Access Token Renewal) claims
pub mod catr {
    use super::*;
    use crate::constants::{renewal_params, renewal_types};

    /// Creates a CATR claim with the specified renewal parameters
    ///
    /// The parameters are checked against CTA-5007-B 4.9.2, so a recipient
    /// following the spec doesn't refuse to renew the token. Fails with
    /// `Error::MalformedClaim` when:
    /// - the renewal type (0) or expiration extension (1) is missing, or
    ///   either is of the wrong type; the extension and the renewal deadline
    ///   (2) must be non-negative numbers;
    /// - a parameter isn't appropriate for the renewal type: automatic
    ///   renewal can't have additional parameters (5, 6); cookie renewal
    ///   allows only a cookie name (3) and cookie parameters (5); header
    ///   renewal only a header name (4) and header parameters (6); redirect
    ///   renewal only a status code (7);
    /// - a cookie name isn't an RFC 6265 token, or a cookie parameter
    ///   contains a control character or `;` (RFC 6265 5.2);
    /// - a header name isn't an RFC 9110 field-name token, or a header
    ///   parameter isn't an RFC 8941 parameter (`key` or `key=bare-item`);
    /// - a redirect status code isn't between 300 and 399.
    ///
    /// Under an unknown renewal type, no parameter is refused as
    /// inappropriate, but parameters 1-7 are still checked as above, since
    /// their formats don't depend on the type. Negative and unknown
    /// parameter labels are left alone: the spec reserves them. A renewal
    /// deadline requires the token to have an `exp` claim, which this can't
    /// check.
    pub fn create(params: BTreeMap<i32, CborValue>) -> Result<CborValue, crate::error::Error> {
        let claim = CborValue::map(params);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a `catr` claim's format, as CTA-5007-B 4.9.2's CDDL gives it,
    /// for a recipient
    ///
    /// The claim is a map with integer keys: a renewal type (0, an integer)
    /// and an expiration extension (1, a number) are required; a deadline
    /// (2) is a number, cookie and header names (3, 4) text, their
    /// parameters (5, 6) arrays of text, and the status code (7) an
    /// integer. Unlike [`validate`], it doesn't check that the parameters
    /// suit the renewal type, or that names and parameters are safe to
    /// send: 4.9.2 has a recipient not renew such a token, but doesn't make
    /// it invalid, and 4.9.2.5 says an unknown renewal type "is not a reason
    /// for rejection by itself".
    pub(crate) fn check(value: &CborValue) -> Result<(), crate::error::Error> {
        let invalid = |why: String| crate::error::Error::malformed("catr", why);
        let CborValue::Map(params) = value else {
            return Err(invalid(format!("expected a renewal map, got {value:?}")));
        };
        if let Some(key) = params.keys().find(|k| k.as_int().is_none()) {
            return Err(invalid(format!(
                "renewal parameter keys are integers, got {key:?}"
            )));
        }
        let get = |label: i32| params.get(&MapKey::from(label));
        let is_number = |v: &CborValue| matches!(v, CborValue::Integer(_) | CborValue::Float(_));
        let is_text = |v: &CborValue| matches!(v, CborValue::Text(_));
        let is_texts =
            |v: &CborValue| matches!(v, CborValue::Array(items) if items.iter().all(is_text));
        // (label, what it is, whether it's required, its type check)
        type Check<'a> = (i32, &'a str, bool, &'a dyn Fn(&CborValue) -> bool);
        let checks: [Check; 8] = [
            (
                renewal_params::TYPE,
                "the renewal type, an integer,",
                true,
                &|v| matches!(v, CborValue::Integer(_)),
            ),
            (
                renewal_params::EXPADD,
                "the expiration extension, a number,",
                true,
                &is_number,
            ),
            (
                renewal_params::DEADLINE,
                "the renewal deadline, a number,",
                false,
                &is_number,
            ),
            (
                renewal_params::COOKIE_NAME,
                "the cookie name, text,",
                false,
                &is_text,
            ),
            (
                renewal_params::HEADER_NAME,
                "the header name, text,",
                false,
                &is_text,
            ),
            (
                renewal_params::COOKIE_PARAMS,
                "the cookie parameters, an array of text,",
                false,
                &is_texts,
            ),
            (
                renewal_params::HEADER_PARAMS,
                "the header parameters, an array of text,",
                false,
                &is_texts,
            ),
            (
                renewal_params::STATUS_CODE,
                "the status code, an integer,",
                false,
                &|v| matches!(v, CborValue::Integer(_)),
            ),
        ];
        for (label, name, required, ok) in checks {
            match get(label) {
                None if required => return Err(invalid(format!("{name} ({label}) is required"))),
                None => {}
                Some(v) if ok(v) => {}
                Some(other) => {
                    return Err(invalid(format!(
                        "{name} ({label}) has the wrong type: {other:?}"
                    )))
                }
            }
        }
        Ok(())
    }

    /// Checks a CATR claim as [`create`] does, failing with
    /// `Error::MalformedClaim`; a value that isn't a map fails too
    pub(crate) fn validate(value: &CborValue) -> Result<(), crate::error::Error> {
        let invalid = |why: String| crate::error::Error::malformed("catr", why);
        let CborValue::Map(params) = value else {
            return Err(invalid(format!(
                "expected a map of renewal parameters, got {value:?}"
            )));
        };
        let get = |label: i32| params.get(&crate::header::MapKey::from(label));
        let non_negative = |label: i32, name: &str| -> Result<(), crate::error::Error> {
            match get(label) {
                None => Ok(()),
                Some(CborValue::Integer(v)) if *v >= 0 => Ok(()),
                Some(CborValue::Float(v)) if *v >= 0.0 && v.is_finite() => Ok(()),
                Some(other) => Err(invalid(format!(
                    "{name} must be a non-negative number, got {other:?}"
                ))),
            }
        };
        let renewal_type = match get(renewal_params::TYPE) {
            Some(CborValue::Integer(t)) => *t,
            Some(other) => {
                return Err(invalid(format!(
                    "renewal type must be an integer, got {other:?}"
                )))
            }
            None => return Err(invalid("the renewal type (0) is required".to_string())),
        };
        if get(renewal_params::EXPADD).is_none() {
            return Err(invalid(
                "the expiration extension (1) is required".to_string(),
            ));
        }
        non_negative(renewal_params::EXPADD, "the expiration extension")?;
        non_negative(renewal_params::DEADLINE, "the renewal deadline")?;

        // Parameters appropriate to each defined type (4.9.2.1-4.9.2.4).
        let allowed: Option<&[i32]> = match renewal_type {
            t if t == renewal_types::AUTOMATIC as i64 => Some(&[
                renewal_params::COOKIE_NAME,
                renewal_params::HEADER_NAME,
                renewal_params::STATUS_CODE,
            ]),
            t if t == renewal_types::COOKIE as i64 => {
                Some(&[renewal_params::COOKIE_NAME, renewal_params::COOKIE_PARAMS])
            }
            t if t == renewal_types::HEADER as i64 => {
                Some(&[renewal_params::HEADER_NAME, renewal_params::HEADER_PARAMS])
            }
            t if t == renewal_types::REDIRECT as i64 => Some(&[renewal_params::STATUS_CODE]),
            _ => None,
        };
        if let Some(allowed) = allowed {
            // Text, array and out-of-range keys aren't parameters this
            // checks, like negative and unknown labels.
            for label in params
                .keys()
                .filter_map(|key| key.as_int().and_then(|l| i32::try_from(l).ok()))
            {
                let typed =
                    (renewal_params::COOKIE_NAME..=renewal_params::STATUS_CODE).contains(&label);
                if typed && !allowed.contains(&label) {
                    return Err(invalid(format!(
                        "parameter {label} isn't appropriate for renewal type {renewal_type}"
                    )));
                }
            }
        }

        let text = |label: i32, name: &str| -> Result<Option<&str>, crate::error::Error> {
            match get(label) {
                None => Ok(None),
                Some(CborValue::Text(s)) => Ok(Some(s.as_str())),
                Some(other) => Err(invalid(format!("{name} must be text, got {other:?}"))),
            }
        };
        let texts = |label: i32, name: &str| -> Result<Vec<&str>, crate::error::Error> {
            match get(label) {
                None => Ok(Vec::new()),
                Some(CborValue::Array(items)) => items
                    .iter()
                    .map(|i| match i {
                        CborValue::Text(s) => Ok(s.as_str()),
                        other => Err(invalid(format!("{name} must be text, got {other:?}"))),
                    })
                    .collect(),
                Some(other) => Err(invalid(format!("{name} must be an array, got {other:?}"))),
            }
        };
        for name in text(renewal_params::COOKIE_NAME, "the cookie name")?
            .into_iter()
            .chain(text(renewal_params::HEADER_NAME, "the header name")?)
        {
            if !is_token(name) {
                return Err(invalid(format!(
                    "{name:?} isn't a valid cookie or header name"
                )));
            }
        }
        for param in texts(renewal_params::COOKIE_PARAMS, "a cookie parameter")? {
            if param.is_empty()
                || param
                    .chars()
                    .any(|c| c.is_ascii_control() || c == ';' || !c.is_ascii())
            {
                return Err(invalid(format!(
                    "cookie parameter {param:?} has characters RFC 6265 doesn't allow"
                )));
            }
        }
        for param in texts(renewal_params::HEADER_PARAMS, "a header parameter")? {
            if !is_sf_parameter(param) {
                return Err(invalid(format!(
                    "header parameter {param:?} isn't an RFC 8941 parameter"
                )));
            }
        }
        match get(renewal_params::STATUS_CODE) {
            None => {}
            Some(CborValue::Integer(code)) if (300..=399).contains(code) => {}
            Some(other) => {
                return Err(invalid(format!(
                    "the redirect status code must be between 300 and 399, got {other:?}"
                )))
            }
        }
        Ok(())
    }

    /// An RFC 9110 token (also RFC 6265's cookie-name)
    pub(super) fn is_token(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(is_tchar)
    }

    /// An RFC 9110 5.6.2 `tchar`, a byte a token may contain
    pub(super) fn is_tchar(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    }

    /// An RFC 8941 3.1.2 parameter: `key` or `key=bare-item`
    fn is_sf_parameter(s: &str) -> bool {
        let (key, value) = match s.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (s, None),
        };
        let mut key_bytes = key.bytes();
        let key_ok = matches!(key_bytes.next(), Some(b) if b.is_ascii_lowercase() || b == b'*')
            && key_bytes
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b));
        key_ok && value.is_none_or(is_sf_bare_item)
    }

    /// Padded base64 (RFC 4648 4) that decodes, as RFC 8941 4.1.8 serialises
    /// a byte sequence: a multiple of four characters, with `=` only as up to
    /// two final padding characters
    fn is_base64(s: &[u8]) -> bool {
        if !s.len().is_multiple_of(4) {
            return false;
        }
        let padding = s.iter().rev().take_while(|c| **c == b'=').count();
        padding <= 2
            && s[..s.len() - padding]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
    }

    /// An RFC 8941 3.3 bare item: integer, decimal, string, token, byte
    /// sequence or boolean
    fn is_sf_bare_item(v: &str) -> bool {
        let b = v.as_bytes();
        match b.first() {
            None => false,
            Some(b'"') => {
                // sf-string: printable ASCII, with only \" and \\ escaped
                if b.len() < 2 || b[b.len() - 1] != b'"' {
                    return false;
                }
                let inner = &b[1..b.len() - 1];
                let mut i = 0;
                while i < inner.len() {
                    match inner[i] {
                        b'\\' => match inner.get(i + 1) {
                            Some(b'"') | Some(b'\\') => i += 2,
                            _ => return false,
                        },
                        b'"' => return false,
                        c if (0x20..=0x7e).contains(&c) => i += 1,
                        _ => return false,
                    }
                }
                true
            }
            Some(b':') => b.len() >= 2 && b[b.len() - 1] == b':' && is_base64(&b[1..b.len() - 1]),
            Some(b'?') => v == "?0" || v == "?1",
            Some(c) if c.is_ascii_alphabetic() || *c == b'*' => b[1..]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(c)),
            Some(c) if c.is_ascii_digit() || *c == b'-' => {
                // sf-integer (up to 15 digits) or sf-decimal (12.3 digits)
                let digits = v.strip_prefix('-').unwrap_or(v);
                match digits.split_once('.') {
                    None => {
                        (1..=15).contains(&digits.len())
                            && digits.bytes().all(|c| c.is_ascii_digit())
                    }
                    Some((int, frac)) => {
                        (1..=12).contains(&int.len())
                            && (1..=3).contains(&frac.len())
                            && int.bytes().chain(frac.bytes()).all(|c| c.is_ascii_digit())
                    }
                }
            }
            _ => false,
        }
    }

    /// Creates an automatic renewal claim
    pub fn automatic_renewal(exp_add: i64, deadline: Option<i64>) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(
            renewal_params::TYPE,
            CborValue::Integer(renewal_types::AUTOMATIC as i64),
        );
        map.insert(renewal_params::EXPADD, CborValue::Integer(exp_add));

        if let Some(deadline_value) = deadline {
            map.insert(renewal_params::DEADLINE, CborValue::Integer(deadline_value));
        }

        map
    }

    /// Creates an automatic renewal claim with its optional parameters
    ///
    /// Automatic renewal (CTA-5007-B 4.9.2.1) sends the renewed token back
    /// the way the token arrived, so each parameter applies only to one
    /// way:
    ///
    /// - `cookie_name` (parameter 3): for a token received in a cookie, the
    ///   cookie to renew it in. Without it, the cookie it was found in.
    /// - `header_name` (parameter 4): for a token received in a header, the
    ///   header to renew it in. Without it, the header it was found in, or
    ///   `CTA-Common-Access-Token` if that was `Authorization`.
    /// - `status_code` (parameter 7): for a token received in the URI, the
    ///   redirect status code, from 300 to 399.
    ///
    /// The spec allows these together, and a recipient ignores the ones that
    /// don't apply. Automatic renewal takes no additional cookie or header
    /// parameters. Pass the result to [`create`], which checks it.
    ///
    /// ```
    /// use common_access_token::catr;
    ///
    /// let claim = catr::create(catr::automatic_renewal_with(
    ///     3600,
    ///     None,
    ///     Some("session"),
    ///     Some("CTA-Common-Access-Token"),
    ///     Some(307),
    /// ))
    /// .unwrap();
    /// ```
    pub fn automatic_renewal_with(
        exp_add: i64,
        deadline: Option<i64>,
        cookie_name: Option<&str>,
        header_name: Option<&str>,
        status_code: Option<i64>,
    ) -> BTreeMap<i32, CborValue> {
        let mut map = automatic_renewal(exp_add, deadline);
        if let Some(name) = cookie_name {
            map.insert(
                renewal_params::COOKIE_NAME,
                CborValue::Text(name.to_string()),
            );
        }
        if let Some(name) = header_name {
            map.insert(
                renewal_params::HEADER_NAME,
                CborValue::Text(name.to_string()),
            );
        }
        if let Some(code) = status_code {
            map.insert(renewal_params::STATUS_CODE, CborValue::Integer(code));
        }
        map
    }

    /// Creates a cookie renewal claim
    pub fn cookie_renewal(
        exp_add: i64,
        deadline: Option<i64>,
        cookie_name: Option<&str>,
        additional_params: Option<Vec<&str>>,
    ) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(
            renewal_params::TYPE,
            CborValue::Integer(renewal_types::COOKIE as i64),
        );
        map.insert(renewal_params::EXPADD, CborValue::Integer(exp_add));

        if let Some(deadline_value) = deadline {
            map.insert(renewal_params::DEADLINE, CborValue::Integer(deadline_value));
        }

        if let Some(name) = cookie_name {
            map.insert(
                renewal_params::COOKIE_NAME,
                CborValue::Text(name.to_string()),
            );
        }

        if let Some(params) = additional_params {
            let params_array: Vec<CborValue> = params
                .into_iter()
                .map(|s| CborValue::Text(s.to_string()))
                .collect();
            map.insert(
                renewal_params::COOKIE_PARAMS,
                CborValue::Array(params_array),
            );
        }

        map
    }

    /// Creates a header renewal claim
    pub fn header_renewal(
        exp_add: i64,
        deadline: Option<i64>,
        header_name: Option<&str>,
        additional_params: Option<Vec<&str>>,
    ) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(
            renewal_params::TYPE,
            CborValue::Integer(renewal_types::HEADER as i64),
        );
        map.insert(renewal_params::EXPADD, CborValue::Integer(exp_add));

        if let Some(deadline_value) = deadline {
            map.insert(renewal_params::DEADLINE, CborValue::Integer(deadline_value));
        }

        if let Some(name) = header_name {
            map.insert(
                renewal_params::HEADER_NAME,
                CborValue::Text(name.to_string()),
            );
        }

        if let Some(params) = additional_params {
            let params_array: Vec<CborValue> = params
                .into_iter()
                .map(|s| CborValue::Text(s.to_string()))
                .collect();
            map.insert(
                renewal_params::HEADER_PARAMS,
                CborValue::Array(params_array),
            );
        }

        map
    }

    /// Creates a redirect renewal claim
    pub fn redirect_renewal(
        exp_add: i64,
        deadline: Option<i64>,
        status_code: Option<i64>,
    ) -> BTreeMap<i32, CborValue> {
        let mut map = BTreeMap::new();
        map.insert(
            renewal_params::TYPE,
            CborValue::Integer(renewal_types::REDIRECT as i64),
        );
        map.insert(renewal_params::EXPADD, CborValue::Integer(exp_add));

        if let Some(deadline_value) = deadline {
            map.insert(renewal_params::DEADLINE, CborValue::Integer(deadline_value));
        }

        if let Some(code) = status_code {
            map.insert(renewal_params::STATUS_CODE, CborValue::Integer(code));
        }

        map
    }
}

/// Helper functions for creating CATM (Common Access Token Methods) claims
pub mod catm {
    use super::*;

    /// Creates a CATM claim with the specified HTTP methods
    ///
    /// Methods are compared case-sensitively, so list them as clients send
    /// them (standard methods are uppercase). Fails with
    /// `Error::MalformedClaim` for an empty list (CTA-5007-B 4.6.11 is
    /// `[ + tstr ]`) or more than [`MAX_CATM_METHODS`] methods, which
    /// verifiers reject.
    ///
    /// [`MAX_CATM_METHODS`]: crate::token::MAX_CATM_METHODS
    pub fn create(methods: Vec<&str>) -> Result<Vec<CborValue>, crate::error::Error> {
        // Check the count before converting, so an oversized list fails
        // without a string allocated for each method.
        check_count(methods.len())?;
        let methods: Vec<CborValue> = methods
            .into_iter()
            .map(|s| CborValue::Text(s.to_string()))
            .collect();
        validate_methods(&methods)?;
        Ok(methods)
    }

    /// Checks a CATM claim's shape as verifiers do (CTA-5007-B 4.6.11,
    /// `[ + tstr ]`), returning the listed methods
    ///
    /// Fails with `Error::MalformedClaim` for a value that isn't an
    /// array, an empty array, more than [`MAX_CATM_METHODS`] members, or a
    /// member that isn't text.
    ///
    /// [`MAX_CATM_METHODS`]: crate::token::MAX_CATM_METHODS
    pub(crate) fn validate(value: &CborValue) -> Result<&[CborValue], crate::error::Error> {
        let CborValue::Array(methods) = value else {
            return Err(crate::error::Error::malformed(
                "catm",
                "CATM claim is not an array",
            ));
        };
        validate_methods(methods)?;
        Ok(methods)
    }

    /// The checks of [`validate`] on the claim's members
    fn validate_methods(methods: &[CborValue]) -> Result<(), crate::error::Error> {
        use crate::error::Error;
        check_count(methods.len())?;
        if let Some(bad) = methods.iter().find(|m| !matches!(m, CborValue::Text(_))) {
            return Err(Error::malformed(
                "catm",
                format!("CATM members must be text, got {bad:?}"),
            ));
        }
        Ok(())
    }

    /// Fails unless a CATM claim with `count` members lists one to
    /// [`MAX_CATM_METHODS`]
    ///
    /// [`MAX_CATM_METHODS`]: crate::token::MAX_CATM_METHODS
    fn check_count(count: usize) -> Result<(), crate::error::Error> {
        use crate::{error::Error, token::MAX_CATM_METHODS};
        if count == 0 {
            return Err(Error::malformed("catm", "CATM claim lists no methods"));
        }
        if count > MAX_CATM_METHODS {
            return Err(Error::malformed(
                "catm",
                format!(
                    "CATM claim lists {count} methods; at most {MAX_CATM_METHODS} are processed"
                ),
            ));
        }
        Ok(())
    }
}

/// Helper functions for creating CATREPLAY claims
pub mod catreplay {
    use super::*;
    use crate::constants::replay_values;

    /// Creates a CATREPLAY claim with the specified value
    ///
    /// Fails with `Error::MalformedClaim` for a value CTA-5007-B 4.6.6
    /// doesn't define: only 0 (permitted), 1 (prohibited) and 2 (reuse
    /// detection) are.
    pub fn create(value: i32) -> Result<CborValue, crate::error::Error> {
        let claim = CborValue::Integer(value.into());
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATREPLAY claim as verifiers do, returning its value
    ///
    /// Fails with `Error::MalformedClaim` for a value that isn't an
    /// integer, or isn't one of the values CTA-5007-B 4.6.6 defines (0, 1
    /// and 2).
    pub(crate) fn validate(value: &CborValue) -> Result<i32, crate::error::Error> {
        let CborValue::Integer(v) = value else {
            return Err(crate::error::Error::malformed(
                "catreplay",
                format!("catreplay must be an integer, got {value:?}"),
            ));
        };
        match i32::try_from(*v) {
            Ok(
                v @ (replay_values::PERMITTED
                | replay_values::PROHIBITED
                | replay_values::REUSE_DETECTION),
            ) => Ok(v),
            _ => Err(crate::error::Error::malformed(
                "catreplay",
                format!("catreplay {v} isn't defined; use 0, 1 or 2"),
            )),
        }
    }

    /// Creates a CATREPLAY claim with "permitted" value
    pub fn permitted() -> CborValue {
        CborValue::Integer(replay_values::PERMITTED as i64)
    }

    /// Creates a CATREPLAY claim with "prohibited" value
    pub fn prohibited() -> CborValue {
        CborValue::Integer(replay_values::PROHIBITED as i64)
    }

    /// Creates a CATREPLAY claim with "reuse detection" value
    pub fn reuse_detection() -> CborValue {
        CborValue::Integer(replay_values::REUSE_DETECTION as i64)
    }
}

/// Helper functions for creating CATV (Common Access Token Version) claims
pub mod catv {
    use super::*;

    /// Creates a CATV claim with version 1, the only version CTA-5007-B
    /// defines. A token without `catv` is also version 1.
    pub fn create() -> CborValue {
        CborValue::Integer(1)
    }
}

/// Helper functions for creating and reading CATNIP (Common Access Token
/// Network IP) claims
///
/// CATNIP restricts the networks from which the token can be used. The claim
/// is an array of network identifiers:
///
/// - **IP prefixes** use the RFC 9164 tags: 52 for IPv4 and 54 for IPv6. A
///   prefix is a tagged `[prefix-length, address]` array whose address has
///   trailing zero bytes removed, such as `52([8, h'0a'])` for `10.0.0.0/8`.
///   In an unencrypted token, CTA-5007-B 4.6.9 allows IPv4 prefixes up to /24
///   and IPv6 prefixes up to /56, and no full addresses (a tagged byte
///   string, such as `52(h'c0a80164')` for `192.168.1.100`).
/// - **Autonomous system numbers** are plain unsigned integers.
///
/// # Example
///
/// ```
/// use common_access_token::{catnip, CborValue};
///
/// let claim = catnip::create(vec!["192.168.1.0/24", "10.0.0.0/8", "64512"]).unwrap();
/// assert_eq!(
///     claim[1],
///     CborValue::Tag(52, Box::new(CborValue::Array(vec![
///         CborValue::Integer(8),
///         CborValue::Bytes(vec![10]),
///     ])))
/// );
///
/// let parsed = catnip::parse(&CborValue::Array(claim)).unwrap();
/// assert_eq!(parsed[2], catnip::NetworkIdentifier::Asn(64512));
/// ```
pub mod catnip {
    use super::*;
    use crate::error::Error;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// RFC 9164 tag for IPv4 addresses and prefixes
    pub const TAG_IPV4: u64 = 52;
    /// RFC 9164 tag for IPv6 addresses and prefixes
    pub const TAG_IPV6: u64 = 54;

    /// One entry of a CATNIP claim
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NetworkIdentifier {
        /// A single IP address
        Address(IpAddr),
        /// An IP prefix: the network address and the prefix length in bits.
        /// Host bits are always zero.
        Prefix(IpAddr, u8),
        /// An autonomous system number
        Asn(u32),
        /// An inclusive range of autonomous system numbers, encoded as
        /// `[first, last]`. It appears in the CAT test vectors of
        /// draft-ietf-moq-c4m-02, Appendix A.2.
        AsnRange(u32, u32),
    }

    impl NetworkIdentifier {
        /// Parse an address (`192.0.2.1`, `2001:db8::1`), a prefix
        /// (`10.0.0.0/8`, `2001:db8::/32`), or an ASN (`64512`)
        ///
        /// A prefix's host bits are cleared, so `10.1.2.3/8` becomes
        /// `10.0.0.0/8`.
        pub fn parse(s: &str) -> Result<Self, Error> {
            let invalid = || Error::malformed("catnip", format!("invalid catnip entry: {s:?}"));
            if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                return s.parse().map(Self::Asn).map_err(|_| invalid());
            }
            match s.split_once('/') {
                None => s.parse().map(Self::Address).map_err(|_| invalid()),
                Some((addr, len)) => {
                    let addr: IpAddr = addr.parse().map_err(|_| invalid())?;
                    let len: u8 = len.parse().map_err(|_| invalid())?;
                    Self::prefix(addr, len)
                }
            }
        }

        /// Build a prefix, clearing host bits
        pub fn prefix(addr: IpAddr, len: u8) -> Result<Self, Error> {
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if len > max {
                return Err(Error::malformed(
                    "catnip",
                    format!("catnip prefix length {len} exceeds {max}"),
                ));
            }
            let mut bytes = ip_bytes(addr);
            mask(&mut bytes, len);
            Ok(Self::Prefix(ip_from_bytes(addr.is_ipv4(), &bytes), len))
        }

        /// Encode this entry as a CBOR value
        ///
        /// Fails for entries [`NetworkIdentifier::from_cbor`] would reject: a
        /// `Prefix` longer than its address or with host bits set, or a
        /// reversed `AsnRange`. Build prefixes with [`NetworkIdentifier::prefix`],
        /// which clears host bits.
        pub fn to_cbor(&self) -> Result<CborValue, Error> {
            self.validate()?;
            Ok(match *self {
                Self::Address(addr) => {
                    CborValue::Tag(ip_tag(addr), Box::new(CborValue::Bytes(ip_bytes(addr))))
                }
                Self::Prefix(addr, len) => {
                    let mut bytes = ip_bytes(addr);
                    while bytes.last() == Some(&0) {
                        bytes.pop();
                    }
                    CborValue::Tag(
                        ip_tag(addr),
                        Box::new(CborValue::Array(vec![
                            CborValue::Integer(i64::from(len)),
                            CborValue::Bytes(bytes),
                        ])),
                    )
                }
                Self::Asn(asn) => CborValue::Integer(i64::from(asn)),
                Self::AsnRange(first, last) => CborValue::Array(vec![
                    CborValue::Integer(i64::from(first)),
                    CborValue::Integer(i64::from(last)),
                ]),
            })
        }

        fn validate(&self) -> Result<(), Error> {
            let invalid =
                |why: &str| Error::malformed("catnip", format!("invalid catnip entry: {why}"));
            match *self {
                Self::Prefix(addr, len) => {
                    let max = if addr.is_ipv4() { 32 } else { 128 };
                    if len > max {
                        return Err(invalid("prefix length out of range"));
                    }
                    let bytes = ip_bytes(addr);
                    let mut masked = bytes.clone();
                    mask(&mut masked, len);
                    if masked != bytes {
                        return Err(invalid("prefix has host bits set"));
                    }
                }
                Self::AsnRange(first, last) if first > last => {
                    return Err(invalid("ASN range is reversed"));
                }
                _ => {}
            }
            Ok(())
        }

        /// Decode one CATNIP entry
        ///
        /// The RFC 9164 interface form (`[address, prefix-length]`, with the
        /// address first) is rejected, because it isn't a network identifier.
        /// So are prefixes with host bits set (any one bit past the prefix
        /// length) and prefixes whose address bytes are longer than the
        /// address. Trailing zero bytes, which RFC 9164 4.2 has encoders omit,
        /// are accepted for interoperability: CTA-5007-B's own example (A.5)
        /// includes one. [`NetworkIdentifier::to_cbor`] never writes them.
        pub fn from_cbor(value: &CborValue) -> Result<Self, Error> {
            let invalid =
                |why: &str| Error::malformed("catnip", format!("invalid catnip entry: {why}"));
            match value {
                CborValue::Integer(asn) => u32::try_from(*asn)
                    .map(Self::Asn)
                    .map_err(|_| invalid("ASN out of range")),
                CborValue::Array(range) => match range.as_slice() {
                    [CborValue::Integer(a), CborValue::Integer(b)] => {
                        let (a, b) = (
                            u32::try_from(*a).map_err(|_| invalid("ASN out of range"))?,
                            u32::try_from(*b).map_err(|_| invalid("ASN out of range"))?,
                        );
                        if a > b {
                            return Err(invalid("ASN range is reversed"));
                        }
                        Ok(Self::AsnRange(a, b))
                    }
                    _ => Err(invalid("expected an ASN range [first, last]")),
                },
                CborValue::Tag(tag @ (TAG_IPV4 | TAG_IPV6), inner) => {
                    let v4 = *tag == TAG_IPV4;
                    let size = if v4 { 4 } else { 16 };
                    match inner.as_ref() {
                        CborValue::Bytes(b) if b.len() == size => {
                            Ok(Self::Address(ip_from_bytes(v4, b)))
                        }
                        CborValue::Array(parts) => match parts.as_slice() {
                            [CborValue::Integer(len), CborValue::Bytes(b)] => {
                                let len = u8::try_from(*len)
                                    .ok()
                                    .filter(|l| usize::from(*l) <= size * 8)
                                    .ok_or_else(|| invalid("prefix length out of range"))?;
                                if b.len() > size {
                                    return Err(invalid("prefix address too long"));
                                }
                                // RFC 9164 4.2 has encoders omit trailing
                                // zero bytes, and 4.3 has decoders check for
                                // them. They're accepted here, deliberately:
                                // CTA-5007-B's own catnip example (A.5)
                                // includes one, and a zero byte past the
                                // prefix changes nothing, since the host-bit
                                // check below still rejects any one bit
                                // past the prefix length.
                                let mut bytes = b.clone();
                                bytes.resize(size, 0);
                                let mut masked = bytes.clone();
                                mask(&mut masked, len);
                                if masked != bytes {
                                    return Err(invalid("prefix has host bits set"));
                                }
                                Ok(Self::Prefix(ip_from_bytes(v4, &bytes), len))
                            }
                            [CborValue::Bytes(_), CborValue::Integer(_)] => {
                                Err(invalid("RFC 9164 interface form is not supported"))
                            }
                            _ => Err(invalid("malformed IP prefix")),
                        },
                        _ => Err(invalid("malformed IP address")),
                    }
                }
                _ => Err(invalid("unsupported value")),
            }
        }
    }

    fn ip_tag(addr: IpAddr) -> u64 {
        if addr.is_ipv4() {
            TAG_IPV4
        } else {
            TAG_IPV6
        }
    }

    fn ip_bytes(addr: IpAddr) -> Vec<u8> {
        match addr {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        }
    }

    /// Build an address from full-length bytes
    fn ip_from_bytes(v4: bool, b: &[u8]) -> IpAddr {
        if v4 {
            let o: [u8; 4] = b.try_into().expect("4 bytes");
            IpAddr::V4(Ipv4Addr::from(o))
        } else {
            let o: [u8; 16] = b.try_into().expect("16 bytes");
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }

    /// Clear every bit after the first `len`
    fn mask(bytes: &mut [u8], len: u8) {
        for (i, byte) in bytes.iter_mut().enumerate() {
            let keep = (usize::from(len)).saturating_sub(i * 8).min(8);
            *byte &= !(0xffu8.checked_shr(keep as u32).unwrap_or(0));
        }
    }

    /// Creates a CATNIP claim from addresses, prefixes, and ASNs
    ///
    /// Each entry is parsed with [`NetworkIdentifier::parse`]. In a token
    /// that isn't encrypted (this crate doesn't encrypt), CTA-5007-B 4.6.9
    /// allows only IPv4 prefixes up to /24, IPv6 prefixes up to /56 and
    /// positive ASNs: verifiers reject a full address or a longer prefix
    /// unless they opt out with
    /// [`VerificationOptions::allow_unencrypted_precise_catnip`](crate::VerificationOptions::allow_unencrypted_precise_catnip).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catnip;
    ///
    /// let catnip_claim = catnip::create(vec!["192.168.1.0/24", "10.0.0.0/8", "64512"]).unwrap();
    /// ```
    ///
    /// The claim is checked with [`parse_strict`], the same check verifiers
    /// apply by default, so it fails (with `Error::MalformedClaim`) for
    /// a full address, a longer prefix, an ASN range or ASN 0. For an
    /// encrypted token, or a deployment that deliberately binds tokens to an
    /// exact address, use [`create_allowing_precise`].
    pub fn create(entries: Vec<&str>) -> Result<Vec<CborValue>, Error> {
        checked(parse_entries(entries)?, false)
    }

    /// Creates a CATNIP claim like [`create`], but also allowing full
    /// addresses and prefixes longer than /24 (IPv4) or /56 (IPv6)
    ///
    /// **Not CTA-5007-B conformant** in an unencrypted token: verifiers
    /// reject these entries unless they set
    /// [`VerificationOptions::allow_unencrypted_precise_catnip`](crate::VerificationOptions::allow_unencrypted_precise_catnip).
    /// ASN ranges and ASN 0 are still refused.
    pub fn create_allowing_precise(entries: Vec<&str>) -> Result<Vec<CborValue>, Error> {
        checked(parse_entries(entries)?, true)
    }

    /// Creates a CATNIP claim with a single prefix or ASN, checked like
    /// [`create`]
    pub fn single(entry: &str) -> Result<Vec<CborValue>, Error> {
        create(vec![entry])
    }

    /// Creates a CATNIP claim from typed network identifiers, checked like
    /// [`create`]
    pub fn from_identifiers(ids: &[NetworkIdentifier]) -> Result<Vec<CborValue>, Error> {
        checked(encode(ids)?, false)
    }

    /// Creates a CATNIP claim from typed network identifiers, checked like
    /// [`create_allowing_precise`]
    pub fn from_identifiers_allowing_precise(
        ids: &[NetworkIdentifier],
    ) -> Result<Vec<CborValue>, Error> {
        checked(encode(ids)?, true)
    }

    fn parse_entries(entries: Vec<&str>) -> Result<Vec<CborValue>, Error> {
        entries
            .into_iter()
            .map(|e| NetworkIdentifier::parse(e).and_then(|id| id.to_cbor()))
            .collect()
    }

    fn encode(ids: &[NetworkIdentifier]) -> Result<Vec<CborValue>, Error> {
        ids.iter().map(NetworkIdentifier::to_cbor).collect()
    }

    /// Rejects anything the verifier would, by running its own parser
    fn checked(entries: Vec<CborValue>, allow_precise: bool) -> Result<Vec<CborValue>, Error> {
        let claim = CborValue::Array(entries);
        parse_cta(&claim, allow_precise)?;
        match claim {
            CborValue::Array(entries) => Ok(entries),
            _ => unreachable!(),
        }
    }

    /// Parses a CATNIP claim value (an array of network identifiers)
    pub fn parse(value: &CborValue) -> Result<Vec<NetworkIdentifier>, Error> {
        match value {
            CborValue::Array(entries) => entries.iter().map(NetworkIdentifier::from_cbor).collect(),
            _ => Err(Error::malformed("catnip", "catnip claim must be an array")),
        }
    }

    /// The longest IPv4 prefix an unencrypted token may carry (CTA-5007-B 4.6.9)
    pub const MAX_IPV4_PREFIX: u8 = 24;
    /// The longest IPv6 prefix an unencrypted token may carry (CTA-5007-B 4.6.9)
    pub const MAX_IPV6_PREFIX: u8 = 56;

    /// Parses a CATNIP claim as CTA-5007-B 4.6.9 defines it, for verification
    ///
    /// Each entry must be an RFC 9164 tagged IP prefix (tag 52 or 54) or a
    /// positive ASN. Unlike [`parse`], this rejects:
    /// - a full IP address, and an IPv4 prefix longer than /24 or an IPv6
    ///   prefix longer than /56, which the spec says make the request invalid
    ///   in an unencrypted token (this crate has no encrypted CWTs);
    /// - an ASN range, which draft-ietf-moq-c4m-02's test vectors use but
    ///   CTA-5007-B doesn't define;
    /// - ASN 0, which isn't positive.
    ///
    /// All errors are `Error::MalformedClaim`. See
    /// [`parse_allowing_precise`] for the non-conformant form that accepts
    /// full addresses and longer prefixes.
    pub fn parse_strict(value: &CborValue) -> Result<Vec<NetworkIdentifier>, Error> {
        parse_cta(value, false)
    }

    /// Checks a CATNIP claim as verifiers do: with [`parse_strict`] by
    /// default, so full addresses and over-long prefixes are refused, since
    /// this crate's tokens are unencrypted, or with
    /// [`parse_allowing_precise`] when `allow_precise` is set
    pub(crate) fn validate(value: &CborValue, allow_precise: bool) -> Result<(), Error> {
        parse_cta(value, allow_precise).map(|_| ())
    }

    /// Parses a CATNIP claim like [`parse_strict`], but also accepts full IP
    /// addresses and prefixes longer than /24 (IPv4) or /56 (IPv6)
    ///
    /// **Not CTA-5007-B conformant** for an unencrypted token: 4.6.9 says
    /// such entries make the request invalid, to keep precise client
    /// addresses out of tokens that are often visible in URLs and logs. They
    /// only narrow which clients the token allows, so accepting them doesn't
    /// widen access. ASN ranges and ASN 0 are still rejected.
    pub fn parse_allowing_precise(value: &CborValue) -> Result<Vec<NetworkIdentifier>, Error> {
        parse_cta(value, true)
    }

    fn parse_cta(value: &CborValue, allow_precise: bool) -> Result<Vec<NetworkIdentifier>, Error> {
        let invalid = |why: String| Error::malformed("catnip", why);
        let CborValue::Array(entries) = value else {
            return Err(invalid("catnip claim must be an array".to_string()));
        };
        // CTA-5007-B 4.6.9: [ + catnip-object ]
        if entries.is_empty() {
            return Err(invalid("catnip claim lists no networks".to_string()));
        }
        entries
            .iter()
            .map(|entry| {
                let id = NetworkIdentifier::from_cbor(entry)?;
                match id {
                    NetworkIdentifier::Prefix(..) | NetworkIdentifier::Address(_)
                        if allow_precise => {}
                    NetworkIdentifier::Prefix(addr, len) => {
                        let max = if addr.is_ipv4() {
                            MAX_IPV4_PREFIX
                        } else {
                            MAX_IPV6_PREFIX
                        };
                        if len > max {
                            return Err(invalid(format!(
                                "catnip prefix {addr}/{len} is longer than /{max}, which an \
                                 unencrypted token may not carry"
                            )));
                        }
                    }
                    NetworkIdentifier::Address(addr) => {
                        return Err(invalid(format!(
                            "catnip lists the full address {addr}, which an unencrypted \
                             token may not carry"
                        )))
                    }
                    NetworkIdentifier::Asn(0) => {
                        return Err(invalid("catnip ASN 0 isn't a positive ASN".to_string()))
                    }
                    NetworkIdentifier::Asn(_) => {}
                    NetworkIdentifier::AsnRange(first, last) => {
                        return Err(invalid(format!(
                            "catnip ASN range [{first}, {last}] isn't defined by CTA-5007-B"
                        )))
                    }
                }
                Ok(id)
            })
            .collect()
    }

    impl NetworkIdentifier {
        /// Whether a client at `ip` in autonomous system `asn` is in this
        /// network
        ///
        /// An IPv4-mapped IPv6 client (`::ffff:192.0.2.1`) matches IPv4
        /// prefixes as its IPv4 address, and IPv6 prefixes as itself. A plain
        /// IPv4 client doesn't match IPv6 prefixes.
        pub fn contains(&self, ip: Option<IpAddr>, asn: Option<u32>) -> bool {
            match *self {
                Self::Address(addr) => {
                    ip.is_some_and(|ip| ip.to_canonical() == addr.to_canonical())
                }
                Self::Prefix(net, len) => ip.is_some_and(|ip| {
                    let ip = if net.is_ipv4() { ip.to_canonical() } else { ip };
                    if ip.is_ipv4() != net.is_ipv4() {
                        return false;
                    }
                    let mut bytes = ip_bytes(ip);
                    mask(&mut bytes, len);
                    bytes == ip_bytes(net)
                }),
                Self::Asn(a) => asn == Some(a),
                Self::AsnRange(first, last) => asn.is_some_and(|a| (first..=last).contains(&a)),
            }
        }
    }
}

/// Helper functions for creating CATGEOISO3166 (Common Access Token Geographic ISO3166) claims
///
/// CATGEOISO3166 restricts token usage to specific countries or regions.
pub mod catgeoiso3166 {
    use super::*;

    /// Creates a CATGEOISO3166 claim with ISO 3166 country codes
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catgeoiso3166;
    ///
    /// // Allow usage in US and Canada
    /// let catgeoiso3166_claim = catgeoiso3166::create(vec!["US", "CA"]).unwrap();
    /// ```
    ///
    /// Each code is an ISO 3166-1 alpha-2 country code, optionally followed
    /// by `-` and an ISO 3166-2 region code for that country, such as `US`
    /// or `US-CA` (CTA-5007-B 4.6.14). Codes are matched case-insensitively,
    /// as the spec's own examples use lowercase (`fr`), and kept exactly as
    /// given. Fails with `Error::MalformedClaim` for an empty list (the
    /// claim is `[ + tstr ]`), a country code that isn't one of the
    /// officially assigned ISO 3166-1 codes (or `XK`, Kosovo; see
    /// [`ISO_3166_1_ALPHA_2`]), or a region that isn't 1 to 3
    /// letters or digits. Regions are checked for their format, not their
    /// existence: the ISO 3166-2 list changes often. A token with an invalid
    /// code "MUST be considered invalid".
    pub fn create(country_codes: Vec<&str>) -> Result<Vec<CborValue>, crate::error::Error> {
        let claim: Vec<CborValue> = country_codes
            .into_iter()
            .map(|code| CborValue::Text(code.to_string()))
            .collect();
        parse(&CborValue::Array(claim.clone())).map_err(malformed)?;
        Ok(claim)
    }

    /// A parsed code: the country, uppercase, and the region, if any,
    /// uppercase
    pub(crate) struct Code {
        pub country: String,
        pub region: Option<String>,
    }

    /// Parses one code, `CC` or `CC-RRR`, with [`create`]'s rules
    pub(crate) fn parse_code(code: &str) -> Result<Code, String> {
        let (country, region) = match code.split_once('-') {
            Some((country, region)) => (country, Some(region)),
            None => (code, None),
        };
        let country = country.to_ascii_uppercase();
        if ISO_3166_1_ALPHA_2.binary_search(&country.as_str()).is_err() {
            return Err(format!(
                "{code:?}: {:?} isn't an assigned ISO 3166-1 alpha-2 country code",
                code.split('-').next().unwrap_or_default()
            ));
        }
        let region = match region {
            Some(region) => {
                if !(1..=3).contains(&region.len())
                    || !region.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(format!(
                        "{code:?}: the region must be 1 to 3 letters or digits"
                    ));
                }
                Some(region.to_ascii_uppercase())
            }
            None => None,
        };
        Ok(Code { country, region })
    }

    /// Parses a CATGEOISO3166 claim, `[ + tstr ]`, with [`create`]'s rules
    pub(crate) fn parse(value: &CborValue) -> Result<Vec<Code>, String> {
        let CborValue::Array(codes) = value else {
            return Err(format!("expected an array of codes, got {value:?}"));
        };
        if codes.is_empty() {
            return Err("the claim must list at least one code".to_string());
        }
        codes
            .iter()
            .map(|code| match code {
                CborValue::Text(code) => parse_code(code),
                other => Err(format!("codes are text, got {other:?}")),
            })
            .collect()
    }

    /// Checks a CATGEOISO3166 claim as [`create`] and [`verify`] do,
    /// failing with `Error::MalformedClaim`
    pub(crate) fn validate(value: &CborValue) -> Result<(), crate::error::Error> {
        parse(value).map(drop).map_err(malformed)
    }

    fn malformed(why: String) -> crate::error::Error {
        crate::error::Error::malformed("catgeoiso3166", why)
    }

    /// Checks a CATGEOISO3166 claim (CTA-5007-B 4.6.14) against the
    /// client's country and, if known, region
    ///
    /// A country code matches a client in that country, whatever its
    /// region; a code with a region needs the client to be known to be in
    /// that region. Codes compare case-insensitively. A claim with an
    /// invalid code makes the token invalid (`Error::MalformedClaim`). A
    /// client the claim doesn't list fails with `Error::InvalidGeoClaim`.
    pub(crate) fn verify(
        value: &CborValue,
        country: &str,
        region: Option<&str>,
    ) -> Result<(), crate::error::Error> {
        let codes = parse(value).map_err(malformed)?;
        let matches = codes.iter().any(|code| {
            code.country.eq_ignore_ascii_case(country)
                && match (&code.region, region) {
                    (None, _) => true,
                    (Some(wanted), Some(region)) => wanted.eq_ignore_ascii_case(region),
                    (Some(_), None) => false,
                }
        });
        if matches {
            Ok(())
        } else {
            Err(crate::error::Error::InvalidGeoClaim(format!(
                "catgeoiso3166: the client's location ({}) isn't one the token lists",
                match region {
                    Some(region) => format!("{country}-{region}"),
                    None => format!("{country}, region unknown"),
                }
            )))
        }
    }

    /// The officially assigned ISO 3166-1 alpha-2 country codes (249), plus
    /// the user-assigned `XK` (Kosovo); uppercase and sorted. Other
    /// user-assigned and reserved codes aren't included.
    ///
    /// The reference for the assigned codes is the IANA time zone
    /// database's `iso3166.tab`, which tracks ISO 3166-1; update this when it
    /// changes. `XK` is added here on its own account.
    pub const ISO_3166_1_ALPHA_2: [&str; 250] = [
        "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX",
        "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ",
        "BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK",
        "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM",
        "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR",
        "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS",
        "GT", "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN",
        "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN",
        "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV",
        "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ",
        "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI",
        "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM",
        "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC",
        "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV",
        "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR",
        "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE",
        // XK (Kosovo) is a user-assigned code, not an officially assigned one;
        // it's included because the EU and IP geolocation databases use it.
        "VG", "VI", "VN", "VU", "WF", "WS", "XK", "YE", "YT", "ZA", "ZM", "ZW",
    ];
}

/// Helper functions for creating CATDPOP (Common Access Token DPoP Settings) claims
///
/// CATDPOP provides settings for Demonstrating Proof-of-Possession.
pub mod catdpop {
    use super::*;
    use crate::error::Error;

    /// Creates a CATDPOP claim with DPoP configuration
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catdpop;
    /// use std::collections::BTreeMap;
    ///
    /// let mut dpop_config = BTreeMap::new();
    /// dpop_config.insert(catdpop::WINDOW, common_access_token::CborValue::Integer(30)); // seconds
    /// dpop_config.insert(catdpop::JTI, common_access_token::CborValue::Integer(1)); // may honor jti
    /// let catdpop_claim = catdpop::create(dpop_config).unwrap();
    /// ```
    ///
    /// The settings are checked with [`parse`], the same check verifiers
    /// apply, so a claim this builds is never rejected for its shape: `crit`
    /// must be an array of integers that a recipient understands (this
    /// crate understands no settings beyond `window` and `jti`, which `crit`
    /// must not list), and `window` and `jti` must be unsigned integers. An
    /// issuer marking a private setting critical for a recipient that does
    /// understand it has to build the map by hand, with `custom_cbor`.
    pub fn create(config: BTreeMap<i32, CborValue>) -> Result<CborValue, Error> {
        let claim = CborValue::map(config);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATDPOP claim with [`parse`], the verifier's own check
    pub(crate) fn validate(value: &CborValue) -> Result<(), Error> {
        parse(value).map(|_| ())
    }

    /// The `crit` setting (CTA-5007-B 4.8.2.1): settings a recipient must
    /// understand
    pub const CRIT: i32 = -1;
    /// The `window` setting (CTA-5007-B 4.8.2.2): the DPoP proof time window,
    /// in seconds
    pub const WINDOW: i32 = 0;
    /// The `jti` setting (CTA-5007-B 4.8.2.3): how to treat the DPoP proof's
    /// `jti`
    pub const JTI: i32 = 1;

    /// How a recipient treats the DPoP proof's `jti` (CTA-5007-B 4.8.2.3)
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum JtiMode {
        /// The proof's `jti` must be ignored. Also the mode when the setting is
        /// absent or has a value this crate doesn't understand.
        Ignore,
        /// The proof's `jti` may be used to detect replay, but a proof with an
        /// unused `jti` must not be rejected within the window.
        MayDetectReplay,
    }

    /// The DPoP settings in a `catdpop` claim, for the caller that verifies the
    /// DPoP proof to apply
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct DpopSettings {
        /// The proof time window in seconds. A recipient "MUST use this value
        /// to define the window if it is provided", and may choose its own
        /// when it's `None`.
        pub window: Option<u64>,
        /// How to treat the proof's `jti`
        pub jti: JtiMode,
    }

    /// Parses and checks a `catdpop` claim (CTA-5007-B 4.8.2)
    ///
    /// Rejected with `Error::MalformedClaim`: a claim that isn't a map; a
    /// `crit` that isn't an array of integers, lists -1, 0 or 1 (which are
    /// always understood), or lists any other setting, since this crate
    /// understands only `window` and `jti`; and a `window` or `jti` that isn't
    /// an unsigned integer (a CDDL type error). Their values are never a
    /// reason to reject, as the spec requires: a `jti` value other than 0 or 1
    /// is treated as 0. Other settings are ignored unless listed in `crit`.
    pub fn parse(value: &CborValue) -> Result<DpopSettings, Error> {
        let invalid = |why: String| Error::malformed("catdpop", why);
        let CborValue::Map(settings) = value else {
            return Err(invalid("expected a map of settings".to_string()));
        };
        if let Some(crit) = settings.get(&MapKey::from(CRIT)) {
            let CborValue::Array(keys) = crit else {
                return Err(invalid("crit must be an array of setting keys".to_string()));
            };
            // This crate understands only window and jti, which crit must not
            // list, so any entry is a reason to reject.
            if let Some(key) = keys.first() {
                return Err(match key {
                    CborValue::Integer(k) if [-1, 0, 1].contains(k) => invalid(format!(
                        "crit must not list {k}, which is always understood"
                    )),
                    CborValue::Integer(k) => invalid(format!(
                        "crit lists setting {k}, which this recipient doesn't understand"
                    )),
                    other => invalid(format!(
                        "crit must list integer setting keys, got {other:?}"
                    )),
                });
            }
        }
        let uint = |key: i32, name: &str| -> Result<Option<u64>, Error> {
            match settings.get(&MapKey::from(key)) {
                None => Ok(None),
                Some(CborValue::Integer(v)) if *v >= 0 => Ok(Some(*v as u64)),
                Some(other) => Err(invalid(format!(
                    "{name} must be an unsigned integer, got {other:?}"
                ))),
            }
        };
        let window = uint(WINDOW, "window")?;
        let jti = match uint(JTI, "jti")? {
            Some(1) => JtiMode::MayDetectReplay,
            _ => JtiMode::Ignore,
        };
        Ok(DpopSettings { window, jti })
    }
}

/// Helpers for creating CATIF (Common Access Token If) claims
///
/// A `catif` claim (CTA-5007-B 4.9.1) tells a recipient how to respond when
/// it rejects a request because of the token: for each claim, or set of
/// claims, whose failure can cause the rejection, a status code, response
/// headers, and optionally the ID of a key to sign tokens embedded in those
/// headers with.
///
/// # Example
///
/// CTA-5007-B 4.9.1.2's example: when `exp` has passed, redirect to an
/// authentication service, with a new token for it in the URL. The recipient
/// fills in `iss` and `iat` and signs the embedded token with key `abc123`.
///
/// ```
/// use common_access_token::{cat_keys, catif, cwt_keys, CborValue, TokenBuilder};
///
/// let renewal_token = catif::Part::token([
///     (cwt_keys::ISS, CborValue::Null), // the recipient's own issuer name
///     (cwt_keys::IAT, CborValue::Null), // the time it signs the token
///     (cat_keys::CATIFDATA, CborValue::Array(vec![CborValue::Integer(1)])),
/// ]);
/// let claim = catif::create([(
///     cwt_keys::EXP,
///     catif::Action::new(307)
///         .header(
///             "Location",
///             vec![catif::Part::text("https://auth.example.net/?CAT="), renewal_token],
///         )
///         .kid("abc123"),
/// )])
/// .unwrap();
///
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATIF, claim);
/// ```
pub mod catif {
    use super::*;
    use crate::constants::cwt_keys;
    use crate::error::Error;

    /// The integer that a recipient replaces with the requested URI,
    /// base64url-encoded without padding
    pub const URI: i64 = 0;
    /// The integer that a recipient replaces with the requested URI with this
    /// token removed (as for `catu`), base64url-encoded without padding
    pub const URI_WITHOUT_TOKEN: i64 = 1;
    /// The integer that a recipient replaces with the labels of the rejected
    /// claims, as a CBOR array, base64url-encoded without padding. Clients
    /// see this, so it can disclose why the token was rejected.
    pub const REJECTED_LABELS: i64 = 2;

    /// The most array elements a claim action's headers can hold, added
    /// together across every array in them: the part arrays, and any arrays
    /// inside [`Part::Token`] claim sets
    ///
    /// CTA-5007-B 4.9.1 requires recipients to process actions with "fewer
    /// than 50 elements in all Arrays within the header map, added together",
    /// so an issuer that stays within this is processed by every recipient.
    pub const MAX_HEADER_VALUE_ELEMENTS: usize = 49;

    /// One element of a header value built from parts
    #[derive(Debug, Clone, PartialEq)]
    #[non_exhaustive]
    pub enum Part {
        /// Text, used as it is
        Text(String),
        /// An integer the recipient replaces: [`URI`], [`URI_WITHOUT_TOKEN`],
        /// [`REJECTED_LABELS`], or a negative integer for private use. The
        /// recipient replaces integers it doesn't know with nothing.
        Replace(i64),
        /// A claim set the recipient turns into a signed token, encoded in
        /// base64url. A null `iss` or `iat` is replaced with the recipient's
        /// issuer name or the time it signs the token. The recipient uses an
        /// empty string instead if it can't or won't sign.
        Token(BTreeMap<MapKey, CborValue>),
    }

    impl Part {
        /// Text, used as it is
        pub fn text(text: impl Into<String>) -> Self {
            Part::Text(text.into())
        }

        /// A claim set for the recipient to sign: see [`Part::Token`]. Use
        /// [`CborValue::Null`] for `iss` and `iat` to have the recipient fill
        /// them in.
        pub fn token<K: Into<MapKey>>(claims: impl IntoIterator<Item = (K, CborValue)>) -> Self {
            Part::Token(claims.into_iter().map(|(k, v)| (k.into(), v)).collect())
        }

        pub(crate) fn to_cbor(&self) -> CborValue {
            match self {
                Part::Text(text) => CborValue::Text(text.clone()),
                Part::Replace(n) => CborValue::Integer(*n),
                Part::Token(claims) => CborValue::Map(claims.clone()),
            }
        }
    }

    /// A response header's value: text, or parts the recipient processes and
    /// concatenates
    #[derive(Debug, Clone, PartialEq)]
    #[non_exhaustive]
    pub enum HeaderValue {
        /// Text, used as it is
        Text(String),
        /// Parts, processed in order and concatenated
        Parts(Vec<Part>),
    }

    impl From<&str> for HeaderValue {
        fn from(text: &str) -> Self {
            HeaderValue::Text(text.to_string())
        }
    }

    impl From<String> for HeaderValue {
        fn from(text: String) -> Self {
            HeaderValue::Text(text)
        }
    }

    impl From<Vec<Part>> for HeaderValue {
        fn from(parts: Vec<Part>) -> Self {
            HeaderValue::Parts(parts)
        }
    }

    /// How to respond: a status code, headers to add, and a key ID
    #[derive(Debug, Clone, PartialEq)]
    pub struct Action {
        status: u16,
        headers: Vec<(String, HeaderValue)>,
        kid: Option<String>,
    }

    impl Action {
        /// Respond with `status`, an HTTP status code from 100 to 599
        pub fn new(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                kid: None,
            }
        }

        /// Add a response header. A recipient adds it unless the response
        /// already has a header of that name, or it's configured not to send
        /// one.
        pub fn header(mut self, name: impl Into<String>, value: impl Into<HeaderValue>) -> Self {
            self.headers.push((name.into(), value.into()));
            self
        }

        /// The ID of the key the recipient signs [`Part::Token`]s with
        pub fn kid(mut self, kid: impl Into<String>) -> Self {
            self.kid = Some(kid.into());
            self
        }

        /// `[status, ? headers, ? kid]`. A kid needs the headers before it,
        /// so they're written, empty if need be, whenever there's a kid.
        fn to_cbor(&self) -> CborValue {
            let mut action = vec![CborValue::Integer(i64::from(self.status))];
            if !self.headers.is_empty() || self.kid.is_some() {
                action.push(CborValue::map(self.headers.iter().map(|(name, value)| {
                    let value = match value {
                        HeaderValue::Text(text) => CborValue::Text(text.clone()),
                        HeaderValue::Parts(parts) => {
                            CborValue::Array(parts.iter().map(Part::to_cbor).collect())
                        }
                    };
                    (name.as_str(), value)
                })));
            }
            if let Some(kid) = &self.kid {
                action.push(CborValue::Text(kid.clone()));
            }
            CborValue::Array(action)
        }
    }

    /// Creates a CATIF claim from actions, each keyed by the claim key, or
    /// array of claim keys, whose failure it responds to
    ///
    /// Fails with `Error::MalformedClaim` for what CTA-5007-B 4.9.1
    /// doesn't allow, or recipients needn't process:
    ///
    /// - a key that's an empty array or holds another array, or a key given
    ///   twice;
    /// - a status code outside 100-599 (RFC 9110 15);
    /// - a header name that isn't an RFC 9110 token, or two that are equal
    ///   ignoring case (a recipient could send only one);
    /// - text with a control character other than tab, which a header field
    ///   value can't hold;
    /// - a header value with no parts;
    /// - more than [`MAX_HEADER_VALUE_ELEMENTS`] array elements in one
    ///   action's headers, added together, counting arrays inside token
    ///   claim sets;
    /// - a [`Part::Token`] with a null claim other than `iss` or `iat`, the
    ///   only ones a recipient fills in (`CborValue::Simple(22)` is a null
    ///   too), or with claims that
    ///   [`TokenBuilder::validate_claims`](crate::TokenBuilder::validate_claims)
    ///   would refuse. Precise `catnip` entries are refused there whatever the
    ///   outer token's builder allows: the recipient signs the embedded
    ///   token, and
    ///   [`TokenBuilder::allow_unencrypted_precise_catnip`](crate::TokenBuilder::allow_unencrypted_precise_catnip)
    ///   doesn't carry over to it;
    /// - a kid with a control character.
    pub fn create<K: Into<MapKey>>(
        actions: impl IntoIterator<Item = (K, Action)>,
    ) -> Result<CborValue, Error> {
        let mut map = BTreeMap::new();
        for (key, action) in actions {
            let key = key.into();
            if map.contains_key(&key) {
                return Err(invalid(format!("key {key} is given twice")));
            }
            // Checked here, as the map built from them keeps only one of
            // two equal names.
            for (i, (name, _)) in action.headers.iter().enumerate() {
                if action.headers[..i]
                    .iter()
                    .any(|(seen, _)| seen.eq_ignore_ascii_case(name))
                {
                    return Err(invalid(format!(
                        "the action for {key}: header {name} is given twice (names are \
                         case-insensitive)"
                    )));
                }
            }
            map.insert(key, action.to_cbor());
        }
        let claim = CborValue::Map(map);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATIF claim as [`create`] does, such as one read from a
    /// token
    ///
    /// Fails with `Error::MalformedClaim` for anything [`create`] refuses,
    /// and for a value that isn't a map of keys to `[status, ? headers,
    /// ? kid]` actions. On success, the claim has that shape: each status is
    /// an integer from 100 to 599, the headers (when present) a map of text
    /// names to text or arrays of parts, each part text, an integer or a
    /// claim map, and the kid (when present) text.
    pub fn validate(value: &CborValue) -> Result<(), Error> {
        let CborValue::Map(actions) = value else {
            return Err(invalid(format!("expected a map of actions, got {value:?}")));
        };
        for (key, action) in actions {
            // label-or-labelset: a claim key, or an array of them
            if let MapKey::Array(labels) = key {
                if labels.is_empty() {
                    return Err(invalid("a key is an empty array of claim keys".to_string()));
                }
                // Not a claim key, and the encoder refuses it
                if labels.iter().any(|l| matches!(l, MapKey::Array(_))) {
                    return Err(invalid(format!(
                        "key {key} nests an array; a key array holds only claim keys"
                    )));
                }
            }
            let at = |why: String| invalid(format!("the action for {key}: {why}"));
            let CborValue::Array(action) = action else {
                return Err(at(format!(
                    "expected [status, ? headers, ? kid], got {action:?}"
                )));
            };
            let (status, headers, kid) = match action.as_slice() {
                [status] => (status, None, None),
                [status, headers] => (status, Some(headers), None),
                [status, headers, kid] => (status, Some(headers), Some(kid)),
                _ => {
                    return Err(at(format!(
                        "expected 1 to 3 elements, [status, ? headers, ? kid], got {}",
                        action.len()
                    )))
                }
            };
            match status {
                CborValue::Integer(code) if (100..=599).contains(code) => {}
                other => {
                    return Err(at(format!(
                        "the status must be an HTTP status code from 100 to 599, got {other:?}"
                    )))
                }
            }
            if let Some(kid) = kid {
                let CborValue::Text(kid) = kid else {
                    return Err(at(format!("the kid must be text, got {kid:?}")));
                };
                // An identifier the recipient looks up; a control character
                // in one is never legitimate.
                if kid.chars().any(char::is_control) {
                    return Err(at("the kid has a control character".to_string()));
                }
            }
            if let Some(headers) = headers {
                validate_headers(headers).map_err(at)?;
            }
        }
        Ok(())
    }

    fn validate_headers(headers: &CborValue) -> Result<(), String> {
        let CborValue::Map(headers) = headers else {
            return Err(format!("the headers must be a map, got {headers:?}"));
        };
        let mut names: Vec<&str> = Vec::with_capacity(headers.len());
        for (name, value) in headers {
            let MapKey::Text(name) = name else {
                return Err(format!("header names must be text, got {name}"));
            };
            if !super::catr::is_token(name) {
                return Err(format!("{name:?} isn't a valid header name"));
            }
            if names.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
                return Err(format!(
                    "header {name} is given twice (names are case-insensitive)"
                ));
            }
            names.push(name);
            match value {
                CborValue::Text(text) => check_field_text(name, text)?,
                CborValue::Array(parts) => {
                    if parts.is_empty() {
                        return Err(format!("header {name} has an empty array of parts"));
                    }
                    for part in parts {
                        match part {
                            CborValue::Text(text) => check_field_text(name, text)?,
                            CborValue::Integer(_) => {}
                            CborValue::Map(claims) => check_token_claims(name, claims)?,
                            other => {
                                return Err(format!(
                                    "a part of header {name} must be text, an integer or a \
                                     claim set, got {other:?}"
                                ))
                            }
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "header {name} must be text or an array of parts, got {other:?}"
                    ))
                }
            }
        }
        // 4.9.1: "fewer than 50 elements in all Arrays within the header
        // map, added together", including arrays inside embedded claim sets
        let elements = array_elements(headers.values());
        if elements > MAX_HEADER_VALUE_ELEMENTS {
            return Err(format!(
                "the headers have {elements} array elements in all; recipients must process \
                 only fewer than 50"
            ));
        }
        Ok(())
    }

    /// RFC 9110 5.5: a field value holds no control characters but tab
    fn check_field_text(name: &str, text: &str) -> Result<(), String> {
        if text.chars().any(|c| c.is_control() && c != '\t') {
            return Err(format!(
                "header {name} has a control character, which a header field value can't hold"
            ));
        }
        Ok(())
    }

    /// The elements of every array in `values`, however deeply nested,
    /// added together. Walks with a stack rather than recursing, as a value
    /// built in memory can nest arbitrarily deep.
    fn array_elements<'a>(values: impl IntoIterator<Item = &'a CborValue>) -> usize {
        let mut stack: Vec<&CborValue> = values.into_iter().collect();
        let mut elements = 0;
        while let Some(value) = stack.pop() {
            match value {
                CborValue::Array(items) => {
                    elements += items.len();
                    stack.extend(items);
                }
                CborValue::Map(map) => stack.extend(map.values()),
                CborValue::Tag(_, inner) => stack.push(inner),
                _ => {}
            }
        }
        elements
    }

    /// Only `iss` and `iat` are filled in for a null, so any other null
    /// would be signed as is, an invalid claim value. `Simple(22)` encodes
    /// as null too.
    fn check_token_claims(name: &str, claims: &BTreeMap<MapKey, CborValue>) -> Result<(), String> {
        let fillable = |label: &MapKey| matches!(label.as_int(), Some(l) if l == i64::from(cwt_keys::ISS) || l == i64::from(cwt_keys::IAT));
        let is_null = |value: &CborValue| matches!(value, CborValue::Null | CborValue::Simple(22));
        for (label, value) in claims {
            if is_null(value) && !fillable(label) {
                return Err(format!(
                    "the token in header {name} has a null {label}; only iss and iat are \
                     filled in by the recipient"
                ));
            }
        }
        // The recipient signs the rest as given, so check them as a token's
        // claims are checked at sign time, with the placeholders left out.
        let filled: BTreeMap<MapKey, CborValue> = claims
            .iter()
            .filter(|(label, value)| !(fillable(label) && is_null(value)))
            .map(|(label, value)| (label.clone(), value.clone()))
            .collect();
        crate::claims::Claims::try_from_map(&filled)
            .and_then(|claims| {
                claims.validate(&crate::claims::ValidateOptions {
                    moqt_labels: &[crate::constants::moqt_keys::MOQT],
                    in_catif_template: true,
                    ..Default::default()
                })
            })
            .map_err(|e| format!("the token in header {name} has an invalid claim: {e}"))
    }

    fn invalid(why: String) -> Error {
        Error::malformed("catif", why)
    }
}

/// Helpers for creating CATH (Common Access Token Header) claims
///
/// A `cath` claim (CTA-5007-B 4.6.13) maps header names to the match
/// conditions `catu` uses; a request satisfies it when every member's header
/// is present, non-empty, and matches. Build the conditions with the
/// [`catu`] match helpers.
///
/// # Example
///
/// CTA-5007-B 4.6.13.1's example:
///
/// ```
/// use common_access_token::{cat_keys, cath, catu, TokenBuilder};
///
/// let claim = cath::create([
///     ("User-Agent", catu::contains_match("Mozilla")),
///     ("My-Example-Header", catu::exact_match("CustomValue")),
/// ])
/// .unwrap();
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATH, claim);
/// ```
pub mod cath {
    use super::*;
    use crate::catu_claim::{parse_matches, MatchTarget, UriMatch};
    use crate::error::Error;
    use crate::token::{prepare_matches, Matched};

    /// A cath claim as [`Token::cath_claim`](crate::Token::cath_claim) reads
    /// it: each header name, as the claim gives it, with its matches in match
    /// type code order
    pub type Headers = Vec<(String, Vec<UriMatch>)>;

    /// A member of a parsed cath claim
    pub(crate) struct Member<'a> {
        /// The header name, as the claim gives it
        pub name: &'a str,
        /// "header {name}", for messages
        pub label: String,
        pub matches: Vec<UriMatch>,
        /// The compiled regexes, lined up with `matches`
        pub regexes: Vec<Option<regex_lite::Regex>>,
    }

    /// Parses a cath claim as the verifier does: a map of header names
    /// (RFC 9110 field-name tokens) to match conditions, no two names equal
    /// ignoring case, every regex valid. Fails with `Error::MalformedClaim`.
    ///
    /// An empty map is well-formed (4.6.13's CDDL is `{ * text => match }`);
    /// it restricts nothing, and only [`create`] and [`validate`], the
    /// issuer-side checks, refuse it.
    pub(crate) fn parse(value: &CborValue) -> Result<Vec<Member<'_>>, Error> {
        let invalid = |message: String| Err(Error::malformed("cath", message));
        let CborValue::Map(map) = value else {
            return invalid("CATH claim is not a map".to_string());
        };
        let mut members: Vec<Member<'_>> = Vec::with_capacity(map.len());
        for (key, conditions) in map {
            // cath-value = { * text => match }
            // A key that isn't a header name isn't quoted: it could hold a
            // credential ("Authorization: Bearer ..."), so only its kind,
            // length and first bad byte are given.
            let MapKey::Text(name) = key else {
                // An integer key can't hold a credential, so it's given.
                let kind = match key {
                    MapKey::Int(n) => n.to_string(),
                    MapKey::Array(_) => "an array".to_string(),
                    _ => "a non-text key".to_string(),
                };
                return invalid(format!(
                    "CATH claim keys are header names (text), got {kind}"
                ));
            };
            // The keys are header names (4.6.13), and RFC 9110 5.1 makes a
            // field name a token: a key that isn't one names no header a
            // request can have, so the claim is malformed, not unmatched.
            if name.is_empty() {
                return invalid("a CATH claim key is empty, which no header name is".to_string());
            }
            if !super::catr::is_token(name) {
                let at = name
                    .bytes()
                    .position(|b| !super::catr::is_tchar(b))
                    .unwrap_or(0);
                return invalid(format!(
                    "a CATH claim key ({} bytes) isn't a valid header name: byte {} isn't \
                     allowed in one",
                    name.len(),
                    at + 1
                ));
            }
            // 4.6.13: a recipient MAY consider a token whose keys match
            // case-insensitively invalid; which one applies would be
            // ambiguous, so it is.
            if members.iter().any(|m| m.name.eq_ignore_ascii_case(name)) {
                return invalid(format!(
                    "CATH claim lists header {name} more than once (names are case-insensitive)"
                ));
            }
            let label = format!("header {name}");
            let CborValue::Map(conditions) = conditions else {
                return invalid(format!("Match conditions for {label} is not a map"));
            };
            let matches = parse_matches(
                conditions,
                &MatchTarget {
                    claim: "CATH",
                    name: &label,
                    redact: true,
                },
            )?;
            let regexes = prepare_matches(&matches, &Matched::header(&label))?;
            members.push(Member {
                name,
                label,
                matches,
                regexes,
            });
        }
        Ok(members)
    }

    /// Creates a CATH claim from header names and their match conditions
    ///
    /// Build each name's conditions with the [`catu`] helpers
    /// (`catu::exact_match`, `catu::regex_match` and so on), merging the
    /// maps to require several; an empty map requires only that the header
    /// be present and non-empty.
    ///
    /// Fails with `Error::MalformedClaim` for a claim the verifier
    /// rejects, or that CTA-5007-B 4.6.13 forbids issuing:
    ///
    /// - no headers;
    /// - a name that isn't an RFC 9110 token, which no request header has;
    /// - two names equal ignoring case;
    /// - malformed match conditions, including a regex the verifier
    ///   refuses (non-POSIX syntax, over the size limits, text group
    ///   values) and a hash that isn't 32 bytes.
    pub fn create<N: Into<String>>(
        headers: impl IntoIterator<Item = (N, BTreeMap<i32, CborValue>)>,
    ) -> Result<CborValue, Error> {
        let mut map = BTreeMap::new();
        for (name, conditions) in headers {
            let name: String = name.into();
            let key = MapKey::Text(name.clone());
            // An equal name would replace this one in the map unseen.
            if map.contains_key(&key) {
                return Err(Error::malformed(
                    "cath",
                    format!(
                        "CATH claim lists header {name} more than once (names are \
                         case-insensitive)"
                    ),
                ));
            }
            map.insert(key, CborValue::map(conditions));
        }
        let claim = CborValue::Map(map);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATH claim as [`create`] does: [`parse`]'s checks, which
    /// are verifiers' (header names, duplicates, regexes and hash lengths),
    /// and, for issuers only, at least one header
    pub(crate) fn validate(value: &CborValue) -> Result<(), Error> {
        let members = parse(value)?;
        if members.is_empty() {
            return Err(Error::malformed("cath", "CATH claim lists no headers"));
        }
        Ok(())
    }
}

/// A CBOR number for `n`: an integer when `n` is a whole number an `f64`
/// holds exactly, otherwise a float (encoded in the shortest exact width)
fn number(n: f64) -> CborValue {
    const EXACT: f64 = 9_007_199_254_740_992.0; // 2^53
    if n.fract() == 0.0 && n.abs() <= EXACT {
        CborValue::Integer(n as i64)
    } else {
        CborValue::Float(n)
    }
}

/// A CBOR number's value, if `value` is one
fn read_number(value: &CborValue) -> Option<f64> {
    match value {
        CborValue::Integer(i) => Some(*i as f64),
        CborValue::Float(f) => Some(*f),
        _ => None,
    }
}

/// The value inside a Coordinate Reference System Wrapper (tag 279,
/// `[crs, value]`), or `value` itself if it isn't wrapped
fn unwrap_crs(value: &CborValue) -> Result<&CborValue, String> {
    match value {
        CborValue::Tag(279, inner) => match inner.as_ref() {
            CborValue::Array(pair) if pair.len() == 2 => Ok(&pair[1]),
            other => Err(format!(
                "a CRS wrapper (tag 279) must hold [crs, value], got {other:?}"
            )),
        },
        other => Ok(other),
    }
}

/// Helpers for creating CATPOR (Common Access Token Probability of
/// Rejection) claims
///
/// A `catpor` claim (CTA-5007-B 4.6.7) asks a recipient to reject the token
/// at random, with the given probability, and then to block tokens whose
/// `catpor` names the same identifier, until an optional expiration.
///
/// # Example
///
/// CTA-5007-B 4.6.7.1's examples:
///
/// ```
/// use common_access_token::{cat_keys, catpor, cwt_keys, TokenBuilder};
///
/// let id = vec![0x08, 0x7e, 0xe4, 0x4f, 0x23, 0x9f, 0x7a, 0x2e,
///               0x34, 0xb3, 0xd1, 0x64, 0x9a, 0xad, 0x8c, 0x1d];
/// // [.00005, h'087e…', 1700000000]
/// let claim = catpor::create(0.00005, catpor::Id::Bytes(id.clone()), Some(1_700_000_000)).unwrap();
/// // [.00005, 7, 1700000000]: block on the token's cti
/// let by_cti = catpor::create(0.00005, catpor::Id::claim(cwt_keys::CTI), Some(1_700_000_000)).unwrap();
///
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATPOR, claim);
/// ```
pub mod catpor {
    use super::*;
    use crate::error::Error;

    /// What a rejection blocks on
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Id {
        /// This byte string
        Bytes(Vec<u8>),
        /// The value of another claim in the same claim set, which must be a
        /// byte string (such as `cti`)
        Claim(MapKey),
    }

    impl Id {
        /// The value of the claim under `label`
        pub fn claim(label: impl Into<MapKey>) -> Self {
            Id::Claim(label.into())
        }
    }

    /// Creates a CATPOR claim: `[probability, id, ? expiration]`
    ///
    /// Fails with `Error::MalformedClaim` for a probability outside 0 to
    /// 1 (a token with one "MUST be rejected"), or an [`Id::Claim`] whose
    /// label is an array. Whether a referenced claim is present and a byte
    /// string depends on the rest of the token, so
    /// [`TokenBuilder::validate_claims`](crate::TokenBuilder::validate_claims)
    /// checks that when signing.
    pub fn create(probability: f64, id: Id, expiration: Option<u64>) -> Result<CborValue, Error> {
        let mut claim = vec![
            number(probability),
            match id {
                Id::Bytes(bytes) => CborValue::Bytes(bytes),
                Id::Claim(MapKey::Int(label)) => CborValue::Integer(label),
                Id::Claim(MapKey::Text(label)) => CborValue::Text(label),
                Id::Claim(other) => {
                    return Err(invalid(format!(
                        "the id must be a byte string or a claim label, got {other}"
                    )))
                }
            },
        ];
        if let Some(expiration) = expiration {
            claim.push(CborValue::Integer(
                i64::try_from(expiration).unwrap_or(i64::MAX),
            ));
        }
        let claim = CborValue::Array(claim);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATPOR claim's shape. Returns the label it references, if
    /// its id is one, for the caller to check against the claim set.
    pub(crate) fn validate(value: &CborValue) -> Result<Option<MapKey>, Error> {
        let CborValue::Array(parts) = value else {
            return Err(invalid(format!(
                "expected [probability, id, ? expiration], got {value:?}"
            )));
        };
        if !(2..=3).contains(&parts.len()) {
            return Err(invalid(format!(
                "expected [probability, id, ? expiration], got {} elements",
                parts.len()
            )));
        }
        // 4.6.7: "A claim with a value greater than 1 or less than 0 is not
        // well-formed and the token MUST be rejected."
        match read_number(&parts[0]) {
            Some(p) if (0.0..=1.0).contains(&p) => {}
            _ => {
                return Err(invalid(format!(
                    "the probability must be a number from 0 to 1, got {:?}",
                    parts[0]
                )))
            }
        }
        let reference = match &parts[1] {
            CborValue::Bytes(_) => None,
            CborValue::Integer(label) => Some(MapKey::Int(*label)),
            CborValue::Text(label) => Some(MapKey::Text(label.clone())),
            other => {
                return Err(invalid(format!(
                    "the id must be a byte string or a claim label, got {other:?}"
                )))
            }
        };
        // A NumericDate, as for exp (CTA-5007-B 4.5): an integer, negative
        // ones included, or a finite float other than negative zero
        if let Some(expiration) = parts.get(2) {
            match expiration {
                CborValue::Integer(_) => {}
                CborValue::Float(f) if f.is_finite() && !(*f == 0.0 && f.is_sign_negative()) => {}
                _ => {
                    return Err(invalid(format!(
                        "the expiration must be a NumericDate, got {expiration:?}"
                    )))
                }
            }
        }
        Ok(reference)
    }

    pub(crate) fn invalid(why: String) -> Error {
        Error::malformed("catpor", why)
    }
}

/// Helpers for creating CATALPN (Common Access Token ALPN) claims
///
/// A `catalpn` claim (CTA-5007-B 4.6.12) lists the TLS ALPN protocol IDs a
/// request may be made over.
///
/// ```
/// use common_access_token::{cat_keys, catalpn, TokenBuilder};
///
/// let claim = catalpn::create(["h2", "http/1.1"]).unwrap();
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATALPN, claim);
/// ```
pub mod catalpn {
    use super::*;
    use crate::error::Error;

    /// The most protocol IDs a recipient must process (CTA-5007-B 4.6.12)
    pub const MAX_ALPNS: usize = 50;

    /// Creates a CATALPN claim from ALPN protocol IDs, compared byte for
    /// byte
    ///
    /// Fails with `Error::MalformedClaim` for no IDs (the claim is
    /// `[ + bstr ]`), an ID that isn't 1 to 255 bytes (RFC 7301 3.1), a
    /// repeated ID (issuers SHOULD NOT), or more than [`MAX_ALPNS`], which a
    /// recipient may refuse.
    pub fn create<A: AsRef<[u8]>>(alpns: impl IntoIterator<Item = A>) -> Result<CborValue, Error> {
        let claim = CborValue::Array(
            alpns
                .into_iter()
                .map(|alpn| CborValue::Bytes(alpn.as_ref().to_vec()))
                .collect(),
        );
        validate(&claim)?;
        Ok(claim)
    }

    /// What the recipient knows of a request's TLS connection, for the
    /// CATALPN check
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Alpn {
        /// Made over TLS with this ALPN protocol ID
        Protocol(Vec<u8>),
        /// Made over TLS, but the recipient doesn't know the ALPN
        Unknown,
        /// Not made over TLS
        NotTls,
    }

    /// Checks a CATALPN claim (CTA-5007-B 4.6.12) against the request's TLS
    /// connection, failing with `Error::InvalidAlpnClaim`
    ///
    /// The claim is checked as [`create`] checks it, failing with
    /// `Error::MalformedClaim`. The ALPN must be one it
    /// lists, compared byte for byte; a request whose ALPN the recipient
    /// doesn't know, or that isn't over TLS, "MUST be rejected".
    pub(crate) fn verify(value: &CborValue, alpn: &Alpn) -> Result<(), Error> {
        let invalid = |why: &str| Error::InvalidAlpnClaim(format!("catalpn: {why}"));
        validate(value)?;
        let CborValue::Array(alpns) = value else {
            unreachable!("validate checked the shape")
        };
        match alpn {
            Alpn::Protocol(id)
                if alpns
                    .iter()
                    .any(|a| matches!(a, CborValue::Bytes(b) if b == id)) =>
            {
                Ok(())
            }
            Alpn::Protocol(_) => Err(invalid("the request's ALPN isn't one the token lists")),
            Alpn::Unknown => Err(invalid(
                "the token restricts the ALPN, and the request's isn't known",
            )),
            Alpn::NotTls => Err(invalid(
                "the token restricts the ALPN, and the request isn't over TLS",
            )),
        }
    }

    /// Checks a CATALPN claim as [`create`] and [`verify`] do, failing with
    /// `Error::MalformedClaim`
    pub(crate) fn validate(value: &CborValue) -> Result<(), Error> {
        let invalid = |why: String| Error::malformed("catalpn", why);
        let CborValue::Array(alpns) = value else {
            return Err(invalid(format!(
                "expected an array of byte strings, got {value:?}"
            )));
        };
        if alpns.is_empty() {
            return Err(invalid("the claim must list at least one ALPN".to_string()));
        }
        if alpns.len() > MAX_ALPNS {
            return Err(invalid(format!(
                "the claim lists {} ALPNs; recipients need process only {MAX_ALPNS}",
                alpns.len()
            )));
        }
        for (i, alpn) in alpns.iter().enumerate() {
            let CborValue::Bytes(id) = alpn else {
                return Err(invalid(format!("ALPNs are byte strings, got {alpn:?}")));
            };
            if id.is_empty() || id.len() > 255 {
                return Err(invalid(format!(
                    "an ALPN protocol ID is 1 to 255 bytes, got {}",
                    id.len()
                )));
            }
            if alpns[..i].contains(alpn) {
                return Err(invalid(format!(
                    "ALPN {:?} is listed twice",
                    String::from_utf8_lossy(id)
                )));
            }
        }
        Ok(())
    }
}

/// Helpers for creating CATGEOCOORD (Common Access Token Geographic
/// Coordinate) claims
///
/// A `catgeocoord` claim (CTA-5007-B 4.6.15) lists circles, in WGS84, that
/// the client must be within one of.
///
/// **4.6.15 requires it to be conveyed in an encrypted claim**, and
/// recipients "MUST consider a request that contains a "catgeocoord" claim
/// that is not conveyed within an encrypted claim to be invalid". This
/// crate's tokens aren't encrypted, so
/// [`TokenBuilder::validate_claims`](crate::TokenBuilder::validate_claims)
/// (and the JavaScript `signToken`) refuse a token that carries one, unless
/// [`TokenBuilder::allow_unencrypted_catgeocoord`](crate::TokenBuilder::allow_unencrypted_catgeocoord)
/// (`allowUnencryptedCatgeocoord`) is set, which isn't conformant.
///
/// ```
/// use common_access_token::catgeocoord::{self, Location};
///
/// // Within 5 km of Philadelphia City Hall
/// let claim = catgeocoord::create([Location::new(39.9526, -75.1652, 5000)]).unwrap();
/// ```
pub mod catgeocoord {
    use super::*;
    use crate::error::Error;

    /// A circle: a WGS84 latitude and longitude, in decimal degrees, and a
    /// radius in meters
    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Location {
        /// Degrees north of the equator (negative for south), -90 to 90
        pub latitude: f64,
        /// Degrees east of the prime meridian (negative for west), -180 to
        /// 180
        pub longitude: f64,
        /// The radius, in meters
        pub radius: u64,
    }

    impl Location {
        /// A circle of `radius` meters around a latitude and longitude
        pub fn new(latitude: f64, longitude: f64, radius: u64) -> Self {
            Self {
                latitude,
                longitude,
                radius,
            }
        }
    }

    /// Creates a CATGEOCOORD claim, `[ + [latitude, longitude, radius] ]`,
    /// always an array of locations (4.6.15), in WGS84, untagged
    ///
    /// Fails with `Error::MalformedClaim` for no locations, or a
    /// latitude or longitude out of range or not finite.
    pub fn create(locations: impl IntoIterator<Item = Location>) -> Result<CborValue, Error> {
        let claim = CborValue::Array(
            locations
                .into_iter()
                .map(|l| {
                    CborValue::Array(vec![
                        number(l.latitude),
                        number(l.longitude),
                        CborValue::Integer(i64::try_from(l.radius).unwrap_or(i64::MAX)),
                    ])
                })
                .collect(),
        );
        validate_shape(&claim)?;
        Ok(claim)
    }

    /// Checks a CATGEOCOORD claim's shape, CRS wrappers (tag 279) included
    pub(crate) fn validate_shape(value: &CborValue) -> Result<(), Error> {
        let invalid = |why: String| Error::malformed("catgeocoord", why);
        let CborValue::Array(locations) = unwrap_crs(value).map_err(invalid)? else {
            return Err(invalid(format!(
                "expected an array of locations, got {value:?}"
            )));
        };
        if locations.is_empty() {
            return Err(invalid(
                "the claim must list at least one location".to_string(),
            ));
        }
        for location in locations {
            let location = unwrap_crs(location).map_err(invalid)?;
            let CborValue::Array(parts) = location else {
                return Err(invalid(format!(
                    "a location is [latitude, longitude, radius], got {location:?}"
                )));
            };
            let [lat, lon, radius] = parts.as_slice() else {
                return Err(invalid(format!(
                    "a location is [latitude, longitude, radius], got {} elements",
                    parts.len()
                )));
            };
            match (read_number(lat), read_number(lon), read_number(radius)) {
                (Some(lat), Some(lon), Some(radius))
                    if (-90.0..=90.0).contains(&lat)
                        && (-180.0..=180.0).contains(&lon)
                        && radius >= 0.0
                        && radius.is_finite() => {}
                _ => {
                    return Err(invalid(format!(
                        "a location needs a latitude from -90 to 90, a longitude from -180 to \
                         180 and a non-negative radius, got {location:?}"
                    )))
                }
            }
        }
        Ok(())
    }

    /// The sign-time check: CTA-5007-B 4.6.15 makes an unencrypted
    /// catgeocoord invalid, and this crate's tokens aren't encrypted, so it's
    /// refused unless `allow_unencrypted` (not conformant)
    pub(crate) fn validate(
        value: &CborValue,
        allow_unencrypted: bool,
        in_catif_template: bool,
    ) -> Result<(), Error> {
        validate_shape(value)?;
        if allow_unencrypted && !in_catif_template {
            return Ok(());
        }
        let mut message = "catgeocoord must be conveyed in an encrypted claim (CTA-5007-B \
                           4.6.15), and this crate's tokens aren't encrypted"
            .to_string();
        // The opt-out doesn't apply in a catif template, whose token the
        // recipient signs.
        if !in_catif_template {
            message.push_str(
                "; TokenBuilder::allow_unencrypted_catgeocoord is the non-conformant opt-out",
            );
        }
        Err(Error::malformed("catgeocoord", message))
    }

    /// Checks a CATGEOCOORD claim (CTA-5007-B 4.6.15) against the client's
    /// WGS84 latitude and longitude, failing with `Error::InvalidGeoClaim`
    /// when the client is in none of its circles
    ///
    /// The claim's shape, CRS and encryption are checked first, by the
    /// caller.
    pub(crate) fn verify(value: &CborValue, latitude: f64, longitude: f64) -> Result<(), Error> {
        validate_shape(value)?;
        let CborValue::Array(locations) = value else {
            unreachable!("validate_shape accepts only an array");
        };
        let within = locations.iter().any(|location| {
            let CborValue::Array(parts) = location else {
                return false;
            };
            let [lat, lon, radius] = parts.as_slice() else {
                return false;
            };
            match (read_number(lat), read_number(lon), read_number(radius)) {
                (Some(lat), Some(lon), Some(radius)) => {
                    match geodesic_distance(latitude, longitude, lat, lon) {
                        Some(distance) => distance <= radius,
                        // Nearly antipodal: farther than any radius short of
                        // the longest possible geodesic
                        None => radius >= MAX_GEODESIC,
                    }
                }
                _ => false,
            }
        });
        if within {
            Ok(())
        } else {
            Err(Error::InvalidGeoClaim(
                "catgeocoord: the client isn't within any of the token's locations".to_string(),
            ))
        }
    }

    /// The WGS84 ellipsoid's semi-major axis, in meters
    const WGS84_A: f64 = 6_378_137.0;
    /// The WGS84 ellipsoid's flattening
    const WGS84_F: f64 = 1.0 / 298.257_223_563;
    /// No shortest geodesic on WGS84 is longer than half a meridian, pole to
    /// pole (20,003,931.4586 m), rounded up: even between antipodal points on
    /// the equator, the shortest way is over a pole
    const MAX_GEODESIC: f64 = 20_003_931.46;

    /// The distance in meters between two points on the WGS84 ellipsoid,
    /// along the geodesic (Vincenty's inverse formula, accurate to well
    /// under a millimeter), or `None` for nearly antipodal points, where the
    /// formula doesn't converge
    pub(crate) fn geodesic_distance(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> Option<f64> {
        let (a, f) = (WGS84_A, WGS84_F);
        let b = a * (1.0 - f);
        // At a pole every longitude is the same point, but the formula would
        // leave a tiny distance between them, so take the other point's
        let (lon1, lon2) = match (lat1.abs() == 90.0, lat2.abs() == 90.0) {
            (true, _) => (lon2, lon2),
            (false, true) => (lon1, lon1),
            (false, false) => (lon1, lon2),
        };
        // The longitude difference, wrapped into -180 to 180 degrees so a
        // short way across the antimeridian stays short
        let l = ((lon2 - lon1 + 180.0).rem_euclid(360.0) - 180.0).to_radians();
        // Reduced latitudes
        let u1 = ((1.0 - f) * lat1.to_radians().tan()).atan();
        let u2 = ((1.0 - f) * lat2.to_radians().tan()).atan();
        let (sin_u1, cos_u1) = u1.sin_cos();
        let (sin_u2, cos_u2) = u2.sin_cos();

        let mut lambda = l;
        for _ in 0..200 {
            let (sin_lambda, cos_lambda) = lambda.sin_cos();
            let sin_sigma = ((cos_u2 * sin_lambda).powi(2)
                + (cos_u1 * sin_u2 - sin_u1 * cos_u2 * cos_lambda).powi(2))
            .sqrt();
            if sin_sigma == 0.0 {
                return Some(0.0); // the same point
            }
            let cos_sigma = sin_u1 * sin_u2 + cos_u1 * cos_u2 * cos_lambda;
            let sigma = sin_sigma.atan2(cos_sigma);
            let sin_alpha = cos_u1 * cos_u2 * sin_lambda / sin_sigma;
            let cos_sq_alpha = 1.0 - sin_alpha * sin_alpha;
            // On the equator, cos²α is 0 and the term isn't used
            let cos_2sigma_m = if cos_sq_alpha == 0.0 {
                0.0
            } else {
                cos_sigma - 2.0 * sin_u1 * sin_u2 / cos_sq_alpha
            };
            let c = f / 16.0 * cos_sq_alpha * (4.0 + f * (4.0 - 3.0 * cos_sq_alpha));
            let previous = lambda;
            lambda = l
                + (1.0 - c)
                    * f
                    * sin_alpha
                    * (sigma
                        + c * sin_sigma
                            * (cos_2sigma_m
                                + c * cos_sigma * (-1.0 + 2.0 * cos_2sigma_m * cos_2sigma_m)));
            if (lambda - previous).abs() < 1e-12 {
                let u_sq = cos_sq_alpha * (a * a - b * b) / (b * b);
                let big_a = 1.0
                    + u_sq / 16384.0 * (4096.0 + u_sq * (-768.0 + u_sq * (320.0 - 175.0 * u_sq)));
                let big_b = u_sq / 1024.0 * (256.0 + u_sq * (-128.0 + u_sq * (74.0 - 47.0 * u_sq)));
                let delta_sigma = big_b
                    * sin_sigma
                    * (cos_2sigma_m
                        + big_b / 4.0
                            * (cos_sigma * (-1.0 + 2.0 * cos_2sigma_m * cos_2sigma_m)
                                - big_b / 6.0
                                    * cos_2sigma_m
                                    * (-3.0 + 4.0 * sin_sigma * sin_sigma)
                                    * (-3.0 + 4.0 * cos_2sigma_m * cos_2sigma_m)));
                return Some(b * big_a * (sigma - delta_sigma));
            }
            if !lambda.is_finite() || lambda.abs() > std::f64::consts::PI {
                return None;
            }
        }
        None
    }
}

/// Helpers for creating CATGEOALT (Common Access Token Altitude) claims
///
/// A `catgeoalt` claim (CTA-5007-B 4.6.17) limits the client to an altitude
/// range in WGS84: an altitude in meters, plus or minus a deviation.
///
/// ```
/// use common_access_token::{cat_keys, catgeoalt, TokenBuilder};
///
/// // From 0 m to 400 m
/// let claim = catgeoalt::create(200.0, 200.0).unwrap();
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATGEOALT, claim);
/// ```
pub mod catgeoalt {
    use super::*;
    use crate::error::Error;

    /// Creates a CATGEOALT claim, `[altitude, deviation]`, in meters (a
    /// negative altitude is below the datum), in WGS84, untagged
    ///
    /// Fails with `Error::MalformedClaim` for a value that isn't finite,
    /// or a negative deviation.
    pub fn create(altitude: f64, deviation: f64) -> Result<CborValue, Error> {
        let claim = CborValue::Array(vec![number(altitude), number(deviation)]);
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATGEOALT claim as [`create`] does, CRS wrappers (tag 279)
    /// included
    pub(crate) fn validate(value: &CborValue) -> Result<(), Error> {
        let invalid = |why: String| Error::malformed("catgeoalt", why);
        let spec = unwrap_crs(value).map_err(invalid)?;
        match spec {
            CborValue::Array(parts) => match parts.as_slice() {
                [altitude, deviation] => match (read_number(altitude), read_number(deviation)) {
                    (Some(a), Some(d)) if a.is_finite() && d.is_finite() && d >= 0.0 => Ok(()),
                    _ => Err(invalid(format!(
                        "expected a finite altitude and a non-negative deviation, got {spec:?}"
                    ))),
                },
                _ => Err(invalid(format!(
                    "expected [altitude, deviation], got {} elements",
                    parts.len()
                ))),
            },
            other => Err(invalid(format!(
                "expected [altitude, deviation], got {other:?}"
            ))),
        }
    }

    /// Checks a CATGEOALT claim (CTA-5007-B 4.6.17) against the client's
    /// altitude in meters, failing with `Error::InvalidGeoClaim` outside
    /// altitude ± deviation (inclusive)
    pub(crate) fn verify(value: &CborValue, client_altitude: f64) -> Result<(), Error> {
        validate(value)?;
        let CborValue::Array(parts) = value else {
            unreachable!("validate accepts only an array once unwrapped, and the caller refuses CRS wrappers");
        };
        let (Some(altitude), Some(deviation)) = (read_number(&parts[0]), read_number(&parts[1]))
        else {
            unreachable!("validate checks both are numbers");
        };
        if (altitude - deviation..=altitude + deviation).contains(&client_altitude) {
            Ok(())
        } else {
            Err(Error::InvalidGeoClaim(format!(
                "catgeoalt: the client's altitude isn't within {deviation} m of {altitude} m"
            )))
        }
    }
}

/// Helpers for creating CATTPK (Common Access Token TLS Public Key) claims
///
/// A `cattpk` claim (CTA-5007-B 4.6.18) holds a DER-encoded
/// SubjectPublicKeyInfo (RFC 5280 4.1.2.7); the client's certificate chain
/// must contain a certificate with that key.
///
/// ```
/// use common_access_token::{cat_keys, cattpk, TokenBuilder};
/// // A P-256 SubjectPublicKeyInfo: the algorithm, then the key as a BIT STRING
/// let mut spki_der = vec![
///     0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
///     0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
/// ];
/// spki_der.extend([0x11; 64]); // the point's coordinates
/// let claim = cattpk::create(&spki_der).unwrap();
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::CATTPK, claim);
/// ```
pub mod cattpk {
    use super::*;
    use crate::error::Error;

    /// Creates a CATTPK claim from a DER-encoded SubjectPublicKeyInfo
    ///
    /// Fails with `Error::MalformedClaim` if the bytes don't parse as
    /// one.
    pub fn create(spki_der: &[u8]) -> Result<CborValue, Error> {
        let claim = CborValue::Bytes(spki_der.to_vec());
        validate(&claim)?;
        Ok(claim)
    }

    /// Checks a CATTPK claim as [`create`] does
    pub(crate) fn validate(value: &CborValue) -> Result<(), Error> {
        use p256::pkcs8::spki::SubjectPublicKeyInfoRef;
        let invalid = |why: String| Error::malformed("cattpk", why);
        let CborValue::Bytes(der) = value else {
            return Err(invalid(format!("expected a byte string, got {value:?}")));
        };
        SubjectPublicKeyInfoRef::try_from(der.as_slice())
            .map(drop)
            .map_err(|e| invalid(format!("not a DER SubjectPublicKeyInfo: {e}")))
    }

    /// Checks that `spki_der` parses as a DER SubjectPublicKeyInfo
    pub(crate) fn check_key(spki_der: &[u8]) -> Result<(), String> {
        use p256::pkcs8::spki::SubjectPublicKeyInfoRef;
        SubjectPublicKeyInfoRef::try_from(spki_der)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Checks a CATTPK claim (CTA-5007-B 4.6.18) against the public keys,
    /// as DER SubjectPublicKeyInfo, of the certificates in the client's
    /// chain, failing with `Error::InvalidTlsKeyClaim` when none of them is
    /// the claim's, compared byte for byte
    pub(crate) fn verify(value: &CborValue, client_keys: &[Vec<u8>]) -> Result<(), Error> {
        validate(value)?;
        let CborValue::Bytes(claimed) = value else {
            unreachable!("validate accepts only a byte string");
        };
        if client_keys.is_empty() {
            return Err(Error::InvalidTlsKeyClaim(
                "cattpk: the token requires a client certificate, and the client presented none"
                    .to_string(),
            ));
        }
        if client_keys.iter().any(|key| key == claimed) {
            Ok(())
        } else {
            Err(Error::InvalidTlsKeyClaim(
                "cattpk: no certificate in the client's chain has the token's public key"
                    .to_string(),
            ))
        }
    }
}

/// Helpers for creating CATIFDATA (Common Access Token If Data) claims
///
/// A `catifdata` claim (CTA-5007-B 4.7.3) carries application-specific data
/// in tokens made because of a `catif` claim; issuers "MUST NOT" use it
/// elsewhere. So there are two uses:
///
/// - [`template`](catifdata::template), in a
///   [`catif::Part::token`](catif::Part::token)
///   claim set an issuer writes, where it can also hold the integers the
///   recipient replaces, as in 4.9.1.2's example;
/// - [`text`](catifdata::text) and [`list`](catifdata::list), in the token a
///   recipient signs when it acts on such a `catif` claim, which holds only
///   text. Sign that token with
///   [`TokenBuilder::catif_response`](crate::TokenBuilder::catif_response).
///
/// [`TokenBuilder::validate_claims`](crate::TokenBuilder::validate_claims)
/// refuses one in any other token.
///
/// ```
/// use common_access_token::{catif, catifdata, cwt_keys, CborValue};
///
/// // 4.9.1.2: the recipient puts the requested URI, without the token
/// // (catif::URI_WITHOUT_TOKEN), in catifdata
/// let token = catif::Part::token([
///     (cwt_keys::ISS, CborValue::Null),
///     (cwt_keys::IAT, CborValue::Null),
///     (common_access_token::cat_keys::CATIFDATA, catifdata::template([catif::Part::Replace(catif::URI_WITHOUT_TOKEN)]).unwrap()),
/// ]);
/// // The token the recipient then signs: ["https://content.example.net/some/content"]
/// let signed = catifdata::list(["https://content.example.net/some/content"]);
/// ```
pub mod catifdata {
    use super::*;
    use crate::error::Error;

    /// A text CATIFDATA claim
    pub fn text(text: impl Into<String>) -> CborValue {
        CborValue::Text(text.into())
    }

    /// A CATIFDATA claim listing text strings, `[ * string ]`
    pub fn list<S: Into<String>>(items: impl IntoIterator<Item = S>) -> CborValue {
        CborValue::Array(
            items
                .into_iter()
                .map(|s| CborValue::Text(s.into()))
                .collect(),
        )
    }

    /// A CATIFDATA claim for a [`catif::Part::token`](super::catif::Part::token)
    /// claim set, whose parts the recipient processes as a `catif` header
    /// value, without concatenating them: text as it is, replacer integers
    /// replaced, and claim sets turned into empty strings
    ///
    /// Fails with `Error::MalformedClaim` for a part [`catif::create`]
    /// would refuse in a header value.
    ///
    /// [`catif::create`]: super::catif::create
    pub fn template(
        parts: impl IntoIterator<Item = super::catif::Part>,
    ) -> Result<CborValue, Error> {
        let claim = CborValue::Array(parts.into_iter().map(|p| p.to_cbor()).collect());
        validate(&claim, true)?;
        Ok(claim)
    }

    /// Checks a CATIFDATA claim: `string / [ * string ]`, or, in a catif
    /// token template, an array that may also hold integers and claim sets
    pub(crate) fn validate(value: &CborValue, in_catif_template: bool) -> Result<(), Error> {
        let invalid = |why: String| Error::malformed("catifdata", why);
        match value {
            CborValue::Text(_) => Ok(()),
            CborValue::Array(items) => {
                for item in items {
                    match item {
                        CborValue::Text(_) => {}
                        CborValue::Integer(_) | CborValue::Map(_) if in_catif_template => {}
                        other if in_catif_template => {
                            return Err(invalid(format!(
                                "in a catif token, items are text, integers or claim sets, \
                                 got {other:?}"
                            )))
                        }
                        other => return Err(invalid(format!("items are text, got {other:?}"))),
                    }
                }
                Ok(())
            }
            other => Err(invalid(format!(
                "expected text or an array of text, got {other:?}"
            ))),
        }
    }
}

/// Helpers for creating `geohash` claims
///
/// A `geohash` claim (CTA-5009-A 14, CTA-5007-B 4.6.16) limits the client
/// to the regions some Geohashes describe: the client's own geohash must
/// start with one of them.
///
/// A geohash longer than [`MAX_UNENCRYPTED_LEN`](geohash::MAX_UNENCRYPTED_LEN) characters "MUST be
/// conveyed in an encrypted claim", and this crate's tokens aren't
/// encrypted, so [`create`](geohash::create) refuses one;
/// [`create_allowing_precise`](geohash::create_allowing_precise) is the
/// non-conformant way to build it.
///
/// A recipient checks the claim against the client's geohash
/// ([`VerificationOptions::client_geohash`](crate::VerificationOptions::client_geohash)),
/// or, without one, against the geohash of the client's location
/// ([`VerificationOptions::client_location`](crate::VerificationOptions::client_location)),
/// encoded as long as the claim's longest geohash. The client is then
/// within a geohash in the claim when its point lies in that geohash's
/// cell, and one location serves both `geohash` and `catgeocoord`, so the
/// two can't disagree about where the client is.
///
/// The encoding is the standard one: longitude and latitude bits
/// interleaved, longitude first, in base 32. Each bit halves an interval
/// that includes its lower bound and excludes its upper one, so a point on
/// the edge between two cells is in the cell to its north or east; latitude
/// 90 and longitude 180, where there's no cell beyond, are in the top and
/// rightmost cells (so longitude -180 and 180, the same meridian, are in
/// cells at opposite edges). The encoding is exact, with no rounding, for
/// geohashes of up to 18 characters, cells under 2 micrometers across; a
/// longer geohash, which only
/// [`VerificationOptions::allow_unencrypted_precise_geohash`](crate::VerificationOptions::allow_unencrypted_precise_geohash)
/// admits, never matches a location.
///
/// ```
/// use common_access_token::{cat_keys, geohash, TokenBuilder};
///
/// // Around San Francisco and around New York
/// let claim = geohash::create(["9q8y", "dr5r"]).unwrap();
/// let builder = TokenBuilder::new().custom_cbor(cat_keys::GEOHASH, claim);
/// ```
pub mod geohash {
    use super::*;
    use crate::error::Error;

    /// The longest geohash an unencrypted claim may hold (CTA-5007-B 4.6.16)
    pub const MAX_UNENCRYPTED_LEN: usize = 4;

    /// The geohash alphabet: base 32 without `a`, `i`, `l` and `o`
    const ALPHABET: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

    /// The longest geohash [`encode`] computes exactly. With at most 45
    /// bits for each coordinate, every interval end and midpoint is a whole
    /// multiple of 180 / 2^45 degrees, no more than 360 in magnitude, which
    /// an `f64` holds exactly, so no step rounds.
    pub(crate) const MAX_ENCODED_LEN: usize = 18;

    /// The geohash, `len` characters long, of the cell holding a WGS84
    /// point (`latitude` from -90 to 90, `longitude` from -180 to 180)
    ///
    /// Each bit halves the remaining interval, longitude first, keeping the
    /// upper half when the coordinate is at or above the midpoint, so cells
    /// include their south and west edges, and latitude 90 and longitude 180
    /// fall in the top and rightmost cells. Exact up to
    /// [`MAX_ENCODED_LEN`] characters.
    pub(crate) fn encode(latitude: f64, longitude: f64, len: usize) -> String {
        debug_assert!(len <= MAX_ENCODED_LEN);
        let mut latitudes = (-90.0_f64, 90.0_f64);
        let mut longitudes = (-180.0_f64, 180.0_f64);
        let mut is_longitude = true;
        let mut hash = String::with_capacity(len);
        for _ in 0..len {
            let mut index = 0;
            for _ in 0..5 {
                let (value, range) = if is_longitude {
                    (longitude, &mut longitudes)
                } else {
                    (latitude, &mut latitudes)
                };
                let mid = (range.0 + range.1) / 2.0;
                index <<= 1;
                if value >= mid {
                    index |= 1;
                    range.0 = mid;
                } else {
                    range.1 = mid;
                }
                is_longitude = !is_longitude;
            }
            hash.push(char::from(ALPHABET[index]));
        }
        hash
    }

    /// Creates a `geohash` claim listing geohashes of up to
    /// [`MAX_UNENCRYPTED_LEN`] characters
    ///
    /// Fails with `Error::MalformedClaim` for no geohashes (which would
    /// match no client), an empty one, a character outside the geohash
    /// alphabet, or one longer than [`MAX_UNENCRYPTED_LEN`].
    pub fn create<S: AsRef<str>>(hashes: impl IntoIterator<Item = S>) -> Result<CborValue, Error> {
        build(hashes, false)
    }

    /// Like [`create`], but allows geohashes longer than
    /// [`MAX_UNENCRYPTED_LEN`]
    ///
    /// **Not CTA-5007-B conformant** in an unencrypted token, which all of
    /// this crate's are: 4.6.16 requires such a claim to be encrypted, and
    /// recipients to reject it otherwise, as a longer geohash can identify a
    /// person or a place. Sign it with
    /// [`TokenBuilder::allow_unencrypted_precise_geohash`](crate::TokenBuilder::allow_unencrypted_precise_geohash),
    /// for recipients that set
    /// [`VerificationOptions::allow_unencrypted_precise_geohash`](crate::VerificationOptions::allow_unencrypted_precise_geohash).
    pub fn create_allowing_precise<S: AsRef<str>>(
        hashes: impl IntoIterator<Item = S>,
    ) -> Result<CborValue, Error> {
        build(hashes, true)
    }

    fn build<S: AsRef<str>>(
        hashes: impl IntoIterator<Item = S>,
        allow_precise: bool,
    ) -> Result<CborValue, Error> {
        let claim = CborValue::Array(
            hashes
                .into_iter()
                .map(|h| CborValue::Text(h.as_ref().to_string()))
                .collect(),
        );
        validate(&claim, allow_precise)?;
        Ok(claim)
    }

    /// The claim's geohashes, `tstr / [ * tstr ]`, each checked. A CRS
    /// wrapper (tag 279) is unwrapped when `crs_ok`, refused otherwise.
    fn members(value: &CborValue, crs_ok: bool, allow_precise: bool) -> Result<Vec<&str>, String> {
        let unwrap = |v| {
            if crs_ok {
                unwrap_crs(v)
            } else if matches!(v, CborValue::Tag(279, _)) {
                Err(
                    "a CRS wrapper (tag 279) names a coordinate system other than WGS84, \
                     which this crate doesn't support"
                        .to_string(),
                )
            } else {
                Ok(v)
            }
        };
        let items: Vec<&CborValue> = match unwrap(value)? {
            CborValue::Array(items) => items.iter().collect(),
            text @ CborValue::Text(_) => vec![text],
            other => {
                return Err(format!(
                    "expected a geohash or an array of them, got {other:?}"
                ))
            }
        };
        if items.is_empty() {
            return Err("the claim lists no geohashes, so it matches no client".to_string());
        }
        items
            .into_iter()
            .map(|item| {
                let CborValue::Text(hash) = unwrap(item)? else {
                    return Err(format!("geohashes are text, got {item:?}"));
                };
                check_hash(hash)?;
                if hash.len() > MAX_UNENCRYPTED_LEN && !allow_precise {
                    return Err(format!(
                        "geohash {hash:?} is longer than {MAX_UNENCRYPTED_LEN} characters, \
                         which an unencrypted token may not carry (CTA-5007-B 4.6.16)"
                    ));
                }
                Ok(hash.as_str())
            })
            .collect()
    }

    /// A non-empty geohash in the geohash alphabet, either case
    pub(crate) fn check_hash(hash: &str) -> Result<(), String> {
        if hash.is_empty() {
            return Err("a geohash can't be empty".to_string());
        }
        if !hash
            .bytes()
            .all(|b| ALPHABET.contains(&b.to_ascii_lowercase()))
        {
            return Err(format!(
                "{hash:?} isn't a geohash: its characters are 0-9 and b-z without i, l and o"
            ));
        }
        Ok(())
    }

    /// Checks a `geohash` claim at sign time, as [`create`] does (or
    /// [`create_allowing_precise`] with `allow_precise`). A CRS wrapper
    /// (tag 279) is accepted around a well-formed value.
    pub(crate) fn validate(value: &CborValue, allow_precise: bool) -> Result<(), Error> {
        members(value, true, allow_precise)
            .map(drop)
            .map_err(|why| Error::malformed("geohash", why))
    }

    /// Checks a `geohash` claim's shape as [`verify`] does, failing with
    /// `Error::MalformedClaim`
    pub(crate) fn check(value: &CborValue, allow_precise: bool) -> Result<(), Error> {
        check_members(value, allow_precise).map(drop)
    }

    /// The members of a `geohash` claim, read as [`verify`] does
    fn check_members(value: &CborValue, allow_precise: bool) -> Result<Vec<&str>, Error> {
        members(value, false, allow_precise).map_err(|why| Error::malformed("geohash", why))
    }

    /// Checks a `geohash` claim (CTA-5009-A 14, CTA-5007-B 4.6.16) against
    /// the client's geohash, failing with `Error::InvalidGeoClaim`
    ///
    /// The client matches a member its geohash starts with, ignoring case.
    /// A member longer than [`MAX_UNENCRYPTED_LEN`] characters makes the
    /// token invalid unless `allow_precise`, and a CRS wrapper (tag 279)
    /// does too, as this crate supports only WGS84: both fail with
    /// `Error::MalformedClaim`.
    pub(crate) fn verify(
        value: &CborValue,
        client: &str,
        allow_precise: bool,
    ) -> Result<(), Error> {
        let members = check_members(value, allow_precise)?;
        if within(&members, client) {
            Ok(())
        } else {
            Err(Error::InvalidGeoClaim(
                "geohash: the client's geohash isn't within one the token lists".to_string(),
            ))
        }
    }

    /// Checks a `geohash` claim as [`verify`] does, against the geohash of
    /// the client's WGS84 location (validated by the caller), encoded as
    /// long as the claim's longest member: the client matches a member
    /// whose cell holds its point
    ///
    /// A member longer than [`MAX_ENCODED_LEN`] characters, which needs
    /// `allow_precise`, matches no location.
    pub(crate) fn verify_location(
        value: &CborValue,
        latitude: f64,
        longitude: f64,
        allow_precise: bool,
    ) -> Result<(), Error> {
        let members = check_members(value, allow_precise)?;
        let len = members
            .iter()
            .map(|m| m.len())
            .max()
            .unwrap_or(0)
            .min(MAX_ENCODED_LEN);
        if within(&members, &encode(latitude, longitude, len)) {
            Ok(())
        } else {
            Err(Error::InvalidGeoClaim(
                "geohash: the client's location isn't within a geohash the token lists".to_string(),
            ))
        }
    }

    /// Whether the client's geohash starts with one of the members,
    /// ignoring case
    fn within(members: &[&str], client: &str) -> bool {
        let client = client.to_ascii_lowercase();
        members
            .iter()
            .any(|m| client.starts_with(&m.to_ascii_lowercase()))
    }
}
