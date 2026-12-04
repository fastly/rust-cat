//! # Constants for Common Access Token
//!
//! This module provides centralized constants used throughout the Common Access Token library.
//! It includes constants for CAT-specific claim keys, URI components, match types, and more.
//!
//! The claim-key, COSE header label and catreplay modules also map their
//! codes to names and back (`cat_keys::name(312)` is `Some("catu")`), and
//! [`claim_name`] and [`claim_label`] do so for every claim key.

/// CAT-specific claim keys
pub mod cat_keys {
    /// Geohash (geohash) claim key: a geohash string or an array of them,
    /// defined by CTA-5009 and used by CTA-5007-B 4.6.16
    pub const GEOHASH: i32 = 282;
    /// Common Access Token Replay (catreplay) claim key
    pub const CATREPLAY: i32 = 308;
    /// Common Access Token Probability of Rejection (catpor) claim key
    pub const CATPOR: i32 = 309;
    /// Common Access Token Version (catv) claim key
    pub const CATV: i32 = 310;
    /// Common Access Token Network IP (catnip) claim key
    pub const CATNIP: i32 = 311;
    /// Common Access Token URI (catu) claim key
    pub const CATU: i32 = 312;
    /// Common Access Token Methods (catm) claim key
    pub const CATM: i32 = 313;
    /// Common Access Token ALPN (catalpn) claim key
    pub const CATALPN: i32 = 314;
    /// Common Access Token Header (cath) claim key
    pub const CATH: i32 = 315;
    /// Common Access Token Geographic ISO3166 (catgeoiso3166) claim key
    pub const CATGEOISO3166: i32 = 316;
    /// Common Access Token Geographic Coordinate (catgeocoord) claim key
    pub const CATGEOCOORD: i32 = 317;
    /// Common Access Token Altitude (catgeoalt) claim key
    pub const CATGEOALT: i32 = 318;
    /// Common Access Token TLS Public Key (cattpk) claim key
    pub const CATTPK: i32 = 319;
    /// Common Access Token If Data (catifdata) claim key
    pub const CATIFDATA: i32 = 320;
    /// Common Access Token DPoP Settings (catdpop) claim key
    pub const CATDPOP: i32 = 321;
    /// Common Access Token If (catif) claim key
    pub const CATIF: i32 = 322;
    /// Common Access Token Renewal (catr) claim key
    pub const CATR: i32 = 323;
    /// Common Access Token Network Fingerprint (catnetprint) claim key
    ///
    /// **Provisional.** `catnetprint` isn't part of CTA-5007-B and has no
    /// IANA-registered key, so this is a value from the RFC 8392 Private Use
    /// range (below -65536), clear of the MoQ placeholders in [`moqt_keys`].
    /// It will change if the claim is registered. Verifiers can follow a
    /// different key with
    /// [`VerificationOptions::catnetprint_label`](crate::VerificationOptions::catnetprint_label).
    ///
    /// [`moqt_keys`]: crate::moqt_keys
    pub const CATNETPRINT: i32 = -66000;

    /// Each claim's name, as CTA-5007-B (and CTA-5009 for `geohash`) spells it
    pub(crate) const NAMES: &[(i32, &str)] = &[
        (GEOHASH, "geohash"),
        (CATREPLAY, "catreplay"),
        (CATPOR, "catpor"),
        (CATV, "catv"),
        (CATNIP, "catnip"),
        (CATU, "catu"),
        (CATM, "catm"),
        (CATALPN, "catalpn"),
        (CATH, "cath"),
        (CATGEOISO3166, "catgeoiso3166"),
        (CATGEOCOORD, "catgeocoord"),
        (CATGEOALT, "catgeoalt"),
        (CATTPK, "cattpk"),
        (CATIFDATA, "catifdata"),
        (CATDPOP, "catdpop"),
        (CATIF, "catif"),
        (CATR, "catr"),
        (CATNETPRINT, "catnetprint"),
    ];

    /// The name of a CAT claim key (`312` is `"catu"`), or `None` for a key
    /// not in this module
    ///
    /// Names describe the default keys. `catnetprint`'s key is provisional,
    /// and a verifier can read the claim under another one
    /// ([`VerificationOptions::catnetprint_label`](crate::VerificationOptions::catnetprint_label)),
    /// which this doesn't know about.
    ///
    /// ```
    /// use common_access_token::cat_keys;
    /// assert_eq!(cat_keys::name(cat_keys::CATU), Some("catu"));
    /// assert_eq!(cat_keys::name(cat_keys::CATNETPRINT), Some("catnetprint"));
    /// assert_eq!(cat_keys::name(1), None);
    /// ```
    pub const fn name(key: i32) -> Option<&'static str> {
        super::name_of(NAMES, key)
    }

    /// The default key of a CAT claim by its name (`"catu"` is `312`)
    ///
    /// The match is exact and case-sensitive: `"CATU"` is `None`. For
    /// `"catnetprint"` this is the provisional [`CATNETPRINT`].
    pub fn from_name(name: &str) -> Option<i32> {
        super::code_of(NAMES, name)
    }
}

/// URI component identifiers for CATU claim
pub mod uri_components {
    /// Scheme (RFC 3986 Section 3.1)
    pub const SCHEME: i32 = 0;
    /// Host (RFC 3986 Section 3.2.2)
    pub const HOST: i32 = 1;
    /// Port (RFC 3986 Section 3.2.3)
    pub const PORT: i32 = 2;
    /// Path (RFC 3986 Section 3.3)
    pub const PATH: i32 = 3;
    /// Query (RFC 3986 Section 3.4)
    pub const QUERY: i32 = 4;
    /// Parent path
    pub const PARENT_PATH: i32 = 5;
    /// Filename
    pub const FILENAME: i32 = 6;
    /// Stem
    pub const STEM: i32 = 7;
    /// Extension
    pub const EXTENSION: i32 = 8;
}

/// Match types for CATU claim
pub mod match_types {
    /// Exact text match
    pub const EXACT: i32 = 0;
    /// Prefix match
    pub const PREFIX: i32 = 1;
    /// Suffix match
    pub const SUFFIX: i32 = 2;
    /// Contains match
    pub const CONTAINS: i32 = 3;
    /// Regular expression match
    pub const REGEX: i32 = 4;
    /// SHA-256 match
    pub const SHA256: i32 = -1;
    /// SHA-512/256 match
    pub const SHA512_256: i32 = -2;
}

/// MoQ Transport claim keys (draft-ietf-moq-c4m-02)
///
/// These keys are **provisional**: IANA has not yet assigned `TBD_MOQT` and
/// `TBD_MOQT_REVAL`. The values are the RFC 8392 Private Use placeholders that
/// draft-ietf-moq-c4m-02's test vectors use, and they will change once IANA
/// assigns real keys. Validators can override them with
/// [`MoqtClaimLabels`](crate::MoqtClaimLabels).
pub mod moqt_keys {
    /// MoQ Transport scope (moqt) claim key
    pub const MOQT: i32 = -65537;
    /// MoQ Transport revalidation interval (moqt-reval) claim key
    pub const MOQT_REVAL: i32 = -65538;

    /// Each claim's name, as draft-ietf-moq-c4m-02 spells it
    pub(crate) const NAMES: &[(i32, &str)] = &[(MOQT, "moqt"), (MOQT_REVAL, "moqt-reval")];

    /// The name of a MoQ claim key (`-65537` is `"moqt"`), or `None` for a key
    /// not in this module
    ///
    /// Names describe the provisional default keys. A verifier can read the
    /// claims under others with [`MoqtClaimLabels`](crate::MoqtClaimLabels),
    /// which this doesn't know about.
    ///
    /// ```
    /// use common_access_token::moqt_keys;
    /// assert_eq!(moqt_keys::name(moqt_keys::MOQT_REVAL), Some("moqt-reval"));
    /// ```
    pub const fn name(key: i32) -> Option<&'static str> {
        super::name_of(NAMES, key)
    }

    /// The provisional default key of a MoQ claim by its name (`"moqt"` is
    /// `-65537`)
    ///
    /// The match is exact and case-sensitive: `"moqt_reval"` and `"MOQT"` are
    /// `None`.
    pub fn from_name(name: &str) -> Option<i32> {
        super::code_of(NAMES, name)
    }
}

/// Keys of the moqt claim map (draft-ietf-moq-c4m-02, Section 2.1)
///
/// Every other key is reserved for future revisions of the draft. A claim that
/// uses a key this library does not know is rejected.
pub mod moqt_claim_keys {
    /// The array of scopes
    pub const SCOPES: i32 = 0;
}

/// MoQ Transport action codes for the moqt claim (draft-ietf-moq-c4m-02, Table 1)
///
/// Code 0 is not assigned. Draft -01 used 0 for CLIENT_SETUP and 1 for
/// SERVER_SETUP. moq-transport-22 merged those two messages into SETUP.
pub mod moqt_actions {
    /// SETUP
    pub const SETUP: i64 = 1;
    /// PUBLISH_NAMESPACE
    pub const PUBLISH_NAMESPACE: i64 = 2;
    /// SUBSCRIBE_NAMESPACE
    pub const SUBSCRIBE_NAMESPACE: i64 = 3;
    /// SUBSCRIBE
    pub const SUBSCRIBE: i64 = 4;
    /// REQUEST_UPDATE
    pub const REQUEST_UPDATE: i64 = 5;
    /// PUBLISH
    pub const PUBLISH: i64 = 6;
    /// FETCH
    pub const FETCH: i64 = 7;
    /// TRACK_STATUS
    pub const TRACK_STATUS: i64 = 8;
    /// SUBSCRIBE_TRACKS
    pub const SUBSCRIBE_TRACKS: i64 = 9;
}

/// Binary match types for the moqt claim (a bare byte string is an exact match)
pub mod moqt_match_types {
    /// Prefix match
    pub const PREFIX: i64 = 1;
    /// Suffix match
    pub const SUFFIX: i64 = 2;
}

/// Renewal types for CATR claim
pub mod renewal_types {
    /// Automatic renewal
    pub const AUTOMATIC: i32 = 0;
    /// Cookie renewal
    pub const COOKIE: i32 = 1;
    /// Header renewal
    pub const HEADER: i32 = 2;
    /// Redirect renewal
    pub const REDIRECT: i32 = 3;
}

/// Renewal parameter labels for CATR claim
pub mod renewal_params {
    /// Renewal type
    pub const TYPE: i32 = 0;
    /// Expiration extension
    pub const EXPADD: i32 = 1;
    /// Renewal deadline
    pub const DEADLINE: i32 = 2;
    /// Name for cookie
    pub const COOKIE_NAME: i32 = 3;
    /// Name for header
    pub const HEADER_NAME: i32 = 4;
    /// Additional cookie parameters
    pub const COOKIE_PARAMS: i32 = 5;
    /// Additional header parameters
    pub const HEADER_PARAMS: i32 = 6;
    /// Status code for redirects
    pub const STATUS_CODE: i32 = 7;
}

/// CATREPLAY values
pub mod replay_values {
    /// Replay is permitted
    pub const PERMITTED: i32 = 0;
    /// Replay is prohibited
    pub const PROHIBITED: i32 = 1;
    /// Reuse-detection
    pub const REUSE_DETECTION: i32 = 2;

    /// Each value's name
    pub(crate) const NAMES: &[(i32, &str)] = &[
        (PERMITTED, "permitted"),
        (PROHIBITED, "prohibited"),
        (REUSE_DETECTION, "reuse_detection"),
    ];

    /// The name of a catreplay value (`1` is `"prohibited"`), or `None` for a
    /// value not in this module
    ///
    /// CTA-5007-B describes the values but gives them no keywords; these
    /// names match the [`catreplay`](crate::catreplay) builders
    /// (`catreplay::reuse_detection()` for 2).
    ///
    /// ```
    /// use common_access_token::replay_values;
    /// assert_eq!(replay_values::name(replay_values::REUSE_DETECTION), Some("reuse_detection"));
    /// ```
    pub const fn name(value: i32) -> Option<&'static str> {
        super::name_of(NAMES, value)
    }

    /// A catreplay value by its name (`"prohibited"` is `1`)
    ///
    /// The match is exact and case-sensitive: `"reuse-detection"` and
    /// `"Prohibited"` are `None`.
    pub fn from_name(name: &str) -> Option<i32> {
        super::code_of(NAMES, name)
    }
}

/// Parameter labels for the CATNETPRINT claim
pub mod netprint_params {
    /// Network Fingerprint Type
    pub const FINGERPRINT_TYPE: i32 = 0;
    /// Network Fingerprint Value
    pub const FINGERPRINT_VALUE: i32 = 1;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(i64)] // Use i64 to match CBOR Integer type used in serialization
pub enum FingerprintType {
    JA3 = 0,
    JA3S = 1,
    JA4 = 2,
    JA4S = 3,
    JA4H = 4,
    JA4L = 5,
    JA4X = 6,
    JA4SSH = 7,
    JA4T = 8,
    JA4TS = 9,
    JA4TSCAN = 10,
    JA4D = 11,
    JA4D6 = 12,
}

impl FingerprintType {
    pub fn as_str(&self) -> &'static str {
        match self {
            FingerprintType::JA3 => "JA3",
            FingerprintType::JA3S => "JA3S",
            FingerprintType::JA4 => "JA4",
            FingerprintType::JA4S => "JA4S",
            FingerprintType::JA4H => "JA4H",
            FingerprintType::JA4L => "JA4L",
            FingerprintType::JA4X => "JA4X",
            FingerprintType::JA4SSH => "JA4SSH",
            FingerprintType::JA4T => "JA4T",
            FingerprintType::JA4TS => "JA4TS",
            FingerprintType::JA4TSCAN => "JA4TScan",
            FingerprintType::JA4D => "JA4D",
            FingerprintType::JA4D6 => "JA4D6",
        }
    }

    pub fn from_i64(val: i64) -> Option<Self> {
        match val {
            0 => Some(FingerprintType::JA3),
            1 => Some(FingerprintType::JA3S),
            2 => Some(FingerprintType::JA4),
            3 => Some(FingerprintType::JA4S),
            4 => Some(FingerprintType::JA4H),
            5 => Some(FingerprintType::JA4L),
            6 => Some(FingerprintType::JA4X),
            7 => Some(FingerprintType::JA4SSH),
            8 => Some(FingerprintType::JA4T),
            9 => Some(FingerprintType::JA4TS),
            10 => Some(FingerprintType::JA4TSCAN),
            11 => Some(FingerprintType::JA4D),
            12 => Some(FingerprintType::JA4D6),
            _ => None,
        }
    }
}

impl std::fmt::Display for FingerprintType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// CWT claim keys as defined in RFC 8392
pub mod cwt_keys {
    /// Issuer claim key
    pub const ISS: i32 = 1;
    /// Subject claim key
    pub const SUB: i32 = 2;
    /// Audience claim key
    pub const AUD: i32 = 3;
    /// Expiration time claim key
    pub const EXP: i32 = 4;
    /// Not before claim key
    pub const NBF: i32 = 5;
    /// Issued at claim key
    pub const IAT: i32 = 6;
    /// CWT ID claim key
    pub const CTI: i32 = 7;
    /// Confirmation (proof-of-possession key) claim key (RFC 8747)
    pub const CNF: i32 = 8;

    /// Each claim's name, from the IANA CWT Claims registry
    pub(crate) const NAMES: &[(i32, &str)] = &[
        (ISS, "iss"),
        (SUB, "sub"),
        (AUD, "aud"),
        (EXP, "exp"),
        (NBF, "nbf"),
        (IAT, "iat"),
        (CTI, "cti"),
        (CNF, "cnf"),
    ];

    /// The registered name of a CWT claim key (`1` is `"iss"`), or `None` for
    /// a key not in this module
    ///
    /// ```
    /// use common_access_token::cwt_keys;
    /// assert_eq!(cwt_keys::name(cwt_keys::EXP), Some("exp"));
    /// assert_eq!(cwt_keys::name(100), None);
    /// ```
    pub const fn name(key: i32) -> Option<&'static str> {
        super::name_of(NAMES, key)
    }

    /// The key of a CWT claim by its registered name (`"iss"` is `1`)
    ///
    /// The match is exact and case-sensitive: `"ISS"` is `None`.
    pub fn from_name(name: &str) -> Option<i32> {
        super::code_of(NAMES, name)
    }
}

/// Members of the `cnf` claim: the CWT Confirmation Methods registry
pub mod cnf_methods {
    /// COSE_Key (RFC 8747)
    pub const COSE_KEY: i32 = 1;
    /// Encrypted_COSE_Key (RFC 8747)
    pub const ENCRYPTED_COSE_KEY: i32 = 2;
    /// Key identifier (RFC 8747)
    pub const KID: i32 = 3;
    /// COSE Key SHA-256 thumbprint (RFC 9679)
    pub const CKT: i32 = 5;
    /// JWK SHA-256 thumbprint, for DPoP (CTA-5007-B 4.8.1, RFC 9449): a
    /// 32-byte byte string
    pub const JKT: i32 = 323;
}

/// COSE header parameter labels
pub mod cose_labels {
    /// Algorithm (used in protected header)
    pub const ALG: i32 = 1;
    /// Critical header parameters (protected header only; RFC 9052 §3.1)
    pub const CRIT: i32 = 2;
    /// Key identifier (used in protected or unprotected header)
    pub const KID: i32 = 4;

    /// Each parameter's name, from the IANA COSE Header Parameters registry
    pub(crate) const NAMES: &[(i32, &str)] = &[(ALG, "alg"), (CRIT, "crit"), (KID, "kid")];

    /// The registered name of a COSE header parameter label (`4` is `"kid"`),
    /// or `None` for a label not in this module
    ///
    /// ```
    /// use common_access_token::cose_labels;
    /// assert_eq!(cose_labels::name(cose_labels::ALG), Some("alg"));
    /// ```
    pub const fn name(label: i32) -> Option<&'static str> {
        super::name_of(NAMES, label)
    }

    /// The label of a COSE header parameter by its registered name (`"kid"`
    /// is `4`)
    ///
    /// The match is exact and case-sensitive: `"KID"` is `None`.
    pub fn from_name(name: &str) -> Option<i32> {
        super::code_of(NAMES, name)
    }
}

/// COSE algorithm identifiers
pub mod cose_algs {
    /// HMAC with SHA-256 (COSE algorithm identifier: 5)
    pub const HMAC_SHA_256: i32 = 5;
    /// ECDSA using P-256 curve and SHA-256 (COSE algorithm identifier: -7)
    pub const ES256: i32 = -7;
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (COSE algorithm identifier: -37)
    pub const PS256: i32 = -37;
}

/// The name of a claim key this library defines (`1` is `"iss"`, `312` is
/// `"catu"`, `-65538` is `"moqt-reval"`), or `None` for any other key
///
/// Covers [`cwt_keys`], [`cat_keys`] and [`moqt_keys`], whose keys and names
/// don't overlap. Names describe the default keys: `catnetprint`, `moqt` and
/// `moqt-reval` have provisional keys that a verifier can override
/// ([`VerificationOptions::catnetprint_label`](crate::VerificationOptions::catnetprint_label),
/// [`MoqtClaimLabels`](crate::MoqtClaimLabels)), and this doesn't know about
/// an override.
///
/// ```
/// use common_access_token::{cat_keys, claim_name};
/// assert_eq!(claim_name(cat_keys::CATREPLAY), Some("catreplay"));
/// assert_eq!(claim_name(4), Some("exp"));
/// assert_eq!(claim_name(-65537), Some("moqt"));
/// assert_eq!(claim_name(100), None);
/// ```
pub const fn claim_name(key: i32) -> Option<&'static str> {
    match cwt_keys::name(key) {
        Some(name) => Some(name),
        None => match cat_keys::name(key) {
            Some(name) => Some(name),
            None => moqt_keys::name(key),
        },
    }
}

/// The default key of a claim by its name (`"iss"` is `1`, `"catu"` is
/// `312`), the inverse of [`claim_name`]
///
/// The match is exact and case-sensitive. For `catnetprint`, `moqt` and
/// `moqt-reval` this is the provisional default key.
///
/// ```
/// use common_access_token::{cat_keys, claim_label};
/// assert_eq!(claim_label("catnetprint"), Some(cat_keys::CATNETPRINT));
/// assert_eq!(claim_label("Catu"), None);
/// ```
pub fn claim_label(name: &str) -> Option<i32> {
    cwt_keys::from_name(name)
        .or_else(|| cat_keys::from_name(name))
        .or_else(|| moqt_keys::from_name(name))
}

/// The name paired with `code` in a module's table
const fn name_of(table: &[(i32, &'static str)], code: i32) -> Option<&'static str> {
    let mut i = 0;
    while i < table.len() {
        if table[i].0 == code {
            return Some(table[i].1);
        }
        i += 1;
    }
    None
}

/// The code paired with `name` in a module's table
fn code_of(table: &[(i32, &str)], name: &str) -> Option<i32> {
    table
        .iter()
        .find(|&&(_, entry)| entry == name)
        .map(|&(code, _)| code)
}
