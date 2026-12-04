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
//! - **CATPOR** (Common Access Token Probability of Rejection) - probabilistic rate limiting
//! - **CATNIP** (Common Access Token Network IP) - IP address restrictions
//! - **CATALPN** (Common Access Token ALPN) - TLS ALPN protocol restrictions
//! - **CATH** (Common Access Token Header) - HTTP header requirements
//! - **CATGEOISO3166** - geographic country/region restrictions
//! - **CATGEOCOORD** - geographic coordinate restrictions
//! - **CATGEOALT** - altitude restrictions
//! - **CATTPK** (Common Access Token TLS Public Key) - TLS public key pinning
//! - **CATDPOP** (Common Access Token DPoP Settings) - DPoP configuration
//! - **CATIF** (Common Access Token If) - conditional logic
//! - **CATIFDATA** (Common Access Token If Data) - data for conditional evaluation
//! - **CATNETPRINT** (Common Access Token Network Fingerprint) - network fingerprint restrictions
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
//! let catm_claim = catm::create(allowed_methods);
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
//! let catr_claim = catr::create(renewal_params);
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

use crate::header::CborValue;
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
    use crate::{constants::netprint_params, FingerprintType};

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
        CborValue::Map(params)
    }
}

/// Helper functions for creating CATU (Common Access Token URI) claims
pub mod catu {
    use super::*;
    use crate::constants::match_types;

    /// Creates a CATU claim with the specified URI component restrictions
    pub fn create(components: BTreeMap<i32, BTreeMap<i32, CborValue>>) -> CborValue {
        let mut map = BTreeMap::new();
        for (component_key, match_map) in components {
            let mut inner_map = BTreeMap::new();
            for (match_type, match_value) in match_map {
                inner_map.insert(match_type, match_value);
            }
            map.insert(component_key, CborValue::Map(inner_map));
        }
        CborValue::Map(map)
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
    pub fn create(params: BTreeMap<i32, CborValue>) -> CborValue {
        CborValue::Map(params)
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
    pub fn create(methods: Vec<&str>) -> Vec<CborValue> {
        methods
            .into_iter()
            .map(|s| CborValue::Text(s.to_string()))
            .collect()
    }
}

/// Helper functions for creating CATREPLAY claims
pub mod catreplay {
    use super::*;
    use crate::constants::replay_values;

    /// Creates a CATREPLAY claim with the specified value
    pub fn create(value: i32) -> CborValue {
        CborValue::Integer(value as i64)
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

    /// Creates a CATV claim with a specific version number
    #[deprecated(
        since = "0.6.0",
        note = "recipients reject any catv but 1 (CTA-5007-B 4.6.8): use `catv::create()`, or omit catv"
    )]
    pub fn with_version(version: i64) -> CborValue {
        CborValue::Integer(version)
    }
}

/// Helper functions for creating CATPOR (Common Access Token Probability of Rejection) claims
///
/// CATPOR specifies the probability that a token might be rejected, used for probabilistic
/// rate limiting or load shedding.
pub mod catpor {
    use super::*;

    /// Creates a CATPOR claim with a probability value (0.0 to 1.0)
    ///
    /// The probability is encoded as an integer representing the percentage (0-100).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catpor;
    ///
    /// // 25% probability of rejection
    /// let catpor_claim = catpor::create(25);
    /// ```
    pub fn create(probability_percent: i64) -> CborValue {
        CborValue::Integer(probability_percent)
    }
}

/// Helper functions for creating and reading CATNIP (Common Access Token
/// Network IP) claims
///
/// CATNIP restricts the networks from which the token can be used. The claim
/// is an array of network identifiers:
///
/// - **IP addresses and prefixes** use the RFC 9164 tags: 52 for IPv4 and 54
///   for IPv6. An address is a tagged byte string, such as
///   `52(h'c0a80164')` for `192.168.1.100`. A prefix is a tagged
///   `[prefix-length, address]` array whose address has trailing zero bytes
///   removed, such as `52([8, h'0a'])` for `10.0.0.0/8`.
/// - **Autonomous system numbers** are plain unsigned integers.
///
/// # Example
///
/// ```
/// use common_access_token::{catnip, CborValue};
///
/// let claim = catnip::create(vec!["192.168.1.100", "10.0.0.0/8", "64512"]).unwrap();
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
            let invalid = || Error::InvalidClaimValue(format!("invalid catnip entry: {s:?}"));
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
                return Err(Error::InvalidClaimValue(format!(
                    "catnip prefix length {len} exceeds {max}"
                )));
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
                |why: &str| Error::InvalidClaimValue(format!("invalid catnip entry: {why}"));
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
                |why: &str| Error::InvalidClaimValue(format!("invalid catnip entry: {why}"));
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
    /// let catnip_claim = catnip::create(vec!["192.168.1.100", "10.0.0.0/8"]).unwrap();
    /// ```
    pub fn create(entries: Vec<&str>) -> Result<Vec<CborValue>, Error> {
        entries
            .into_iter()
            .map(|e| NetworkIdentifier::parse(e).and_then(|id| id.to_cbor()))
            .collect()
    }

    /// Creates a CATNIP claim with a single address, prefix, or ASN
    pub fn single(entry: &str) -> Result<Vec<CborValue>, Error> {
        create(vec![entry])
    }

    /// Creates a CATNIP claim from typed network identifiers
    ///
    /// Fails if any entry is invalid (see [`NetworkIdentifier::to_cbor`]).
    pub fn from_identifiers(ids: &[NetworkIdentifier]) -> Result<Vec<CborValue>, Error> {
        ids.iter().map(NetworkIdentifier::to_cbor).collect()
    }

    /// Parses a CATNIP claim value (an array of network identifiers)
    pub fn parse(value: &CborValue) -> Result<Vec<NetworkIdentifier>, Error> {
        match value {
            CborValue::Array(entries) => entries.iter().map(NetworkIdentifier::from_cbor).collect(),
            _ => Err(Error::InvalidClaimValue(
                "catnip claim must be an array".to_string(),
            )),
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
    /// All errors are `Error::InvalidNetworkClaim`. See
    /// [`parse_allowing_precise`] for the non-conformant form that accepts
    /// full addresses and longer prefixes.
    pub fn parse_strict(value: &CborValue) -> Result<Vec<NetworkIdentifier>, Error> {
        parse_cta(value, false)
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
        let invalid = |why: String| Error::InvalidNetworkClaim(why);
        let CborValue::Array(entries) = value else {
            return Err(invalid("catnip claim must be an array".to_string()));
        };
        entries
            .iter()
            .map(|entry| {
                let id =
                    NetworkIdentifier::from_cbor(entry).map_err(|e| invalid(format!("{e}")))?;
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

/// Helper functions for creating CATALPN (Common Access Token ALPN) claims
///
/// CATALPN restricts the TLS Application-Layer Protocol Negotiation values.
pub mod catalpn {
    use super::*;

    /// Creates a CATALPN claim with a list of allowed ALPN protocols
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catalpn;
    ///
    /// // Allow HTTP/2 and HTTP/1.1
    /// let catalpn_claim = catalpn::create(vec!["h2", "http/1.1"]);
    /// ```
    pub fn create(protocols: Vec<&str>) -> Vec<CborValue> {
        protocols
            .into_iter()
            .map(|proto| CborValue::Text(proto.to_string()))
            .collect()
    }

    /// Creates a CATALPN claim for HTTP/2 only
    pub fn http2_only() -> Vec<CborValue> {
        vec![CborValue::Text("h2".to_string())]
    }

    /// Creates a CATALPN claim for HTTP/1.1 only
    pub fn http1_only() -> Vec<CborValue> {
        vec![CborValue::Text("http/1.1".to_string())]
    }
}

/// Helper functions for creating CATH (Common Access Token Header) claims
///
/// CATH specifies HTTP header requirements or restrictions.
pub mod cath {
    use super::*;

    /// Creates a CATH claim with header name-value pairs
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::cath;
    /// use std::collections::BTreeMap;
    ///
    /// let mut headers = BTreeMap::new();
    /// headers.insert("X-Custom-Header", "required-value");
    /// headers.insert("User-Agent", "MyApp/1.0");
    /// let cath_claim = cath::create(headers);
    /// ```
    pub fn create(headers: BTreeMap<&str, &str>) -> CborValue {
        let mut map = BTreeMap::new();
        for (i, (key, value)) in headers.iter().enumerate() {
            let mut header_map = BTreeMap::new();
            header_map.insert(0, CborValue::Text(key.to_string()));
            header_map.insert(1, CborValue::Text(value.to_string()));
            map.insert(i as i32, CborValue::Map(header_map));
        }
        CborValue::Map(map)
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
    /// let catgeoiso3166_claim = catgeoiso3166::create(vec!["US", "CA"]);
    /// ```
    pub fn create(country_codes: Vec<&str>) -> Vec<CborValue> {
        country_codes
            .into_iter()
            .map(|code| CborValue::Text(code.to_string()))
            .collect()
    }
}

/// Helper functions for creating CATGEOCOORD (Common Access Token Geographic Coordinate) claims
///
/// CATGEOCOORD restricts token usage based on geographic coordinates.
pub mod catgeocoord {
    use super::*;

    /// Creates a CATGEOCOORD claim with latitude and longitude
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catgeocoord;
    ///
    /// // Center of New York City
    /// let catgeocoord_claim = catgeocoord::create(40.7128, -74.0060);
    /// ```
    pub fn create(latitude: f64, longitude: f64) -> CborValue {
        let mut map = BTreeMap::new();
        // Using i64 representation of coordinates (multiply by 1e7 for precision)
        map.insert(0, CborValue::Integer((latitude * 10_000_000.0) as i64));
        map.insert(1, CborValue::Integer((longitude * 10_000_000.0) as i64));
        CborValue::Map(map)
    }

    /// Creates a CATGEOCOORD claim with latitude, longitude, and radius in meters
    pub fn with_radius(latitude: f64, longitude: f64, radius_meters: i64) -> CborValue {
        let mut map = BTreeMap::new();
        map.insert(0, CborValue::Integer((latitude * 10_000_000.0) as i64));
        map.insert(1, CborValue::Integer((longitude * 10_000_000.0) as i64));
        map.insert(2, CborValue::Integer(radius_meters));
        CborValue::Map(map)
    }
}

/// Helper functions for creating CATGEOALT (Common Access Token Geographic Altitude) claims
///
/// CATGEOALT restricts token usage based on altitude.
pub mod catgeoalt {
    use super::*;

    /// Creates a CATGEOALT claim with altitude in meters
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catgeoalt;
    ///
    /// // Sea level
    /// let catgeoalt_claim = catgeoalt::create(0);
    /// ```
    pub fn create(altitude_meters: i64) -> CborValue {
        CborValue::Integer(altitude_meters)
    }

    /// Creates a CATGEOALT claim with altitude range (min and max in meters)
    pub fn range(min_meters: i64, max_meters: i64) -> CborValue {
        let mut map = BTreeMap::new();
        map.insert(0, CborValue::Integer(min_meters));
        map.insert(1, CborValue::Integer(max_meters));
        CborValue::Map(map)
    }
}

/// Helper functions for creating CATTPK (Common Access Token TLS Public Key) claims
///
/// CATTPK pins the token to a specific TLS public key or certificate.
pub mod cattpk {
    use super::*;

    /// Creates a CATTPK claim with a public key hash
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::cattpk;
    ///
    /// // SHA-256 hash of the public key
    /// let key_hash = vec![0x01, 0x02, 0x03]; // truncated for example
    /// let cattpk_claim = cattpk::create(key_hash);
    /// ```
    pub fn create(public_key_hash: Vec<u8>) -> CborValue {
        CborValue::Bytes(public_key_hash)
    }

    /// Creates a CATTPK claim with multiple public key hashes
    pub fn multiple(public_key_hashes: Vec<Vec<u8>>) -> Vec<CborValue> {
        public_key_hashes
            .into_iter()
            .map(CborValue::Bytes)
            .collect()
    }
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
    /// let catdpop_claim = catdpop::create(dpop_config);
    /// ```
    pub fn create(config: BTreeMap<i32, CborValue>) -> CborValue {
        CborValue::Map(config)
    }

    /// Creates a basic CATDPOP claim requiring DPoP
    pub fn required() -> CborValue {
        let mut map = BTreeMap::new();
        map.insert(0, CborValue::Integer(1)); // required
        CborValue::Map(map)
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
    /// Rejected with `Error::InvalidClaimValue`: a claim that isn't a map; a
    /// `crit` that isn't an array of integers, lists -1, 0 or 1 (which are
    /// always understood), or lists any other setting, since this crate
    /// understands only `window` and `jti`; and a `window` or `jti` that isn't
    /// an unsigned integer (a CDDL type error). Their values are never a
    /// reason to reject, as the spec requires: a `jti` value other than 0 or 1
    /// is treated as 0. Other settings are ignored unless listed in `crit`.
    pub fn parse(value: &CborValue) -> Result<DpopSettings, Error> {
        let invalid = |why: String| Error::InvalidClaimValue(format!("catdpop: {why}"));
        let CborValue::Map(settings) = value else {
            return Err(invalid("expected a map of settings".to_string()));
        };
        if let Some(crit) = settings.get(&CRIT) {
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
            match settings.get(&key) {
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

/// Helper functions for creating CATIF (Common Access Token If) claims
///
/// CATIF provides conditional logic for token handling.
pub mod catif {
    use super::*;

    /// Creates a CATIF claim with conditional expressions
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catif;
    /// use std::collections::BTreeMap;
    ///
    /// let mut condition = BTreeMap::new();
    /// condition.insert(0, common_access_token::CborValue::Text("status".to_string()));
    /// condition.insert(1, common_access_token::CborValue::Text("eq".to_string()));
    /// condition.insert(2, common_access_token::CborValue::Integer(200));
    /// let catif_claim = catif::create(condition);
    /// ```
    pub fn create(condition: BTreeMap<i32, CborValue>) -> CborValue {
        CborValue::Map(condition)
    }
}

/// Helper functions for creating CATIFDATA (Common Access Token If Data) claims
///
/// CATIFDATA provides data for conditional evaluation in CATIF.
pub mod catifdata {
    use super::*;

    /// Creates a CATIFDATA claim with data values
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::cat_claims::catifdata;
    /// use std::collections::BTreeMap;
    ///
    /// let mut data = BTreeMap::new();
    /// data.insert(0, common_access_token::CborValue::Text("user_role".to_string()));
    /// data.insert(1, common_access_token::CborValue::Text("admin".to_string()));
    /// let catifdata_claim = catifdata::create(data);
    /// ```
    pub fn create(data: BTreeMap<i32, CborValue>) -> CborValue {
        CborValue::Map(data)
    }
}
