//! # Header Types for Common Access Token
//!
//! This module provides the header structure and related types for Common Access Tokens.
//!
//! Headers in Common Access Tokens are divided into two categories:
//!
//! - **Protected Headers**: These headers are integrity-protected and are part of the signature input.
//! - **Unprotected Headers**: These headers are not integrity-protected and can be modified without invalidating the signature.
//!
//! The most important header parameters are:
//!
//! - **Algorithm (alg)**: Specifies the cryptographic algorithm used to secure the token.
//! - **Key ID (kid)**: Identifies the key used to secure the token.

use crate::constants::cose_algs;
use std::collections::BTreeMap;
use std::fmt;

/// Supported algorithms for token signing and verification.
///
/// This enum represents the cryptographic algorithms that can be used
/// to sign and verify Common Access Tokens.
///
/// The following algorithms are supported:
///
/// - **HmacSha256**: HMAC-SHA256, a symmetric MAC algorithm (COSE_Mac0 structure).
/// - **Es256**: ECDSA using the P-256 curve and SHA-256, an asymmetric signature
///   algorithm (COSE_Sign1 structure).
/// - **Ps256**: RSASSA-PSS using SHA-256 and MGF1 with SHA-256, an asymmetric
///   signature algorithm (COSE_Sign1 structure).
///
/// # Example
///
/// ```
/// use common_access_token::Algorithm;
///
/// // Create a token with HMAC-SHA256 algorithm
/// let alg = Algorithm::HmacSha256;
/// assert_eq!(alg.identifier(), 5); // COSE algorithm identifier
///
/// assert_eq!(Algorithm::Es256.identifier(), -7);
/// assert_eq!(Algorithm::Ps256.identifier(), -37);
/// ```
///
/// This enum is marked `#[non_exhaustive]`: future algorithm support can be
/// added without it being a breaking change, so downstream `match` expressions
/// must include a wildcard arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// HMAC with SHA-256 (COSE algorithm identifier: 5)
    HmacSha256,
    /// ECDSA using P-256 curve and SHA-256 (COSE algorithm identifier: -7)
    Es256,
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (COSE algorithm identifier: -37)
    Ps256,
}

/// The COSE class an algorithm belongs to.
///
/// COSE partitions algorithms into classes with distinct message structures:
/// signature algorithms (RFC 9053 §2) are "used with the COSE_Signature and
/// COSE_Sign1 structures", while MAC algorithms (RFC 9053 §3) are "used in the
/// COSE_Mac and COSE_Mac0 structures" (RFC 9052 §8.1, §8.2). This crate encodes
/// that convention: the class determines both the CBOR tag emitted on the wire
/// (COSE_Mac0 = 17, COSE_Sign1 = 18) and the context string used in the signed
/// input (RFC 9052 §4.4, §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmClass {
    /// A MAC algorithm using the COSE_Mac0 structure.
    Mac,
    /// A digital signature algorithm using the COSE_Sign1 structure.
    Signature,
}

impl AlgorithmClass {
    /// The context string for this class's signed/MACed input structure.
    ///
    /// Per RFC 9052, the `Sig_structure` for COSE_Sign1 uses `"Signature1"`
    /// (§4.4) and the `MAC_structure` for COSE_Mac0 uses `"MAC0"` (§6.3).
    pub fn context(&self) -> &'static str {
        match self {
            AlgorithmClass::Mac => "MAC0",
            AlgorithmClass::Signature => "Signature1",
        }
    }

    /// The CBOR tag emitted on the wire for this class's COSE structure.
    ///
    /// Per RFC 9052 §8.1/§8.2, COSE_Mac0 is tag 17 and COSE_Sign1 is tag 18.
    /// This lives beside [`Self::context`] so both wire-encoding facts the class
    /// determines (the tag and the context string) are co-located and stay in
    /// sync as classes are added.
    pub fn cbor_tag(&self) -> u64 {
        match self {
            AlgorithmClass::Mac => 17,       // COSE_Mac0
            AlgorithmClass::Signature => 18, // COSE_Sign1
        }
    }
}

impl Algorithm {
    /// Get the algorithm identifier as defined in the COSE spec
    pub fn identifier(&self) -> i32 {
        match self {
            Algorithm::HmacSha256 => cose_algs::HMAC_SHA_256,
            Algorithm::Es256 => cose_algs::ES256,
            Algorithm::Ps256 => cose_algs::PS256,
        }
    }

    /// Create an Algorithm from an identifier
    pub fn from_identifier(id: i32) -> Option<Self> {
        match id {
            cose_algs::HMAC_SHA_256 => Some(Algorithm::HmacSha256),
            cose_algs::ES256 => Some(Algorithm::Es256),
            cose_algs::PS256 => Some(Algorithm::Ps256),
            _ => None,
        }
    }

    /// The COSE class this algorithm belongs to.
    ///
    /// This is the single source of truth for the algorithm → message-structure
    /// mapping: MAC algorithms (RFC 9053 §3) use COSE_Mac0, signature algorithms
    /// (RFC 9053 §2) use COSE_Sign1. The `match` is exhaustive (no wildcard), so
    /// adding a new `Algorithm` variant is a compile error here until its class
    /// is declared — preventing a new algorithm from silently defaulting to the
    /// wrong structure.
    pub fn class(&self) -> AlgorithmClass {
        match self {
            Algorithm::HmacSha256 => AlgorithmClass::Mac,
            Algorithm::Es256 | Algorithm::Ps256 => AlgorithmClass::Signature,
        }
    }

    /// Returns `true` if this algorithm is a MAC (symmetric) algorithm that uses
    /// the COSE_Mac0 structure. Returns `false` for asymmetric signature
    /// algorithms that use the COSE_Sign1 structure.
    pub fn is_mac(&self) -> bool {
        matches!(self.class(), AlgorithmClass::Mac)
    }
}

/// A typed verification key, used by [`crate::token::Token::verify_with_key`].
///
/// Each variant carries the key material *and* the algorithm it is valid for.
/// Because the key's type is the algorithm, the token's self-declared `alg`
/// header cannot steer verification to a different cryptographic primitive:
/// `verify_with_key` rejects any token whose header algorithm does not match
/// the key's algorithm before running any cryptography.
///
/// This prevents algorithm-confusion forgery: a token declaring
/// `alg = HmacSha256` with a MAC computed over the (public) ES256 key is
/// rejected by a verifier that supplies a [`VerifyingKey::Es256`] key.
///
/// # Example
///
/// ```
/// use common_access_token::VerifyingKey;
///
/// let secret = b"my-secret-key";
/// let key = VerifyingKey::HmacSha256(secret);
/// ```
///
/// The [`Debug`] implementation never prints key material.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum VerifyingKey<'a> {
    /// HMAC-SHA256 shared secret, as raw key bytes (COSE_Mac0, alg 5).
    HmacSha256(&'a [u8]),
    /// ES256 public key, as SPKI DER (COSE_Sign1, alg -7).
    Es256(&'a [u8]),
    /// PS256 public key, as SPKI DER (COSE_Sign1, alg -37).
    Ps256(&'a [u8]),
}

impl VerifyingKey<'_> {
    /// The algorithm this key is valid for.
    pub fn algorithm(&self) -> Algorithm {
        match self {
            VerifyingKey::HmacSha256(_) => Algorithm::HmacSha256,
            VerifyingKey::Es256(_) => Algorithm::Es256,
            VerifyingKey::Ps256(_) => Algorithm::Ps256,
        }
    }
}

impl<'a> VerifyingKey<'a> {
    /// An HMAC-SHA256 key, checked to be at least 32 bytes (RFC 7518 §3.2
    /// requires a key at least as long as the hash output).
    ///
    /// The [`VerifyingKey::HmacSha256`] variant accepts any key unchecked.
    pub fn hmac_sha256(secret: &'a [u8]) -> Result<Self, crate::Error> {
        if secret.len() < crate::utils::MIN_HMAC_SHA256_KEY_BYTES {
            return Err(crate::Error::InvalidKey(format!(
                "HMAC-SHA256 key is too short: {} bytes (minimum {})",
                secret.len(),
                crate::utils::MIN_HMAC_SHA256_KEY_BYTES
            )));
        }
        Ok(VerifyingKey::HmacSha256(secret))
    }

    /// An ES256 public key, checked to be a valid SPKI DER-encoded P-256 key.
    ///
    /// Validating at construction surfaces a bad key when it is configured,
    /// rather than as a verification failure on the first token.
    pub fn es256_spki(der: &'a [u8]) -> Result<Self, crate::Error> {
        crate::utils::check_es256_public_key(der)?;
        Ok(VerifyingKey::Es256(der))
    }

    /// A PS256 public key, checked to be a valid SPKI DER-encoded RSA key of
    /// at least 2048 bits.
    pub fn ps256_spki(der: &'a [u8]) -> Result<Self, crate::Error> {
        crate::utils::check_ps256_public_key(der)?;
        Ok(VerifyingKey::Ps256(der))
    }
}

// Manual impl so an HMAC secret never ends up in logs or panic messages.
impl fmt::Debug for VerifyingKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}(<redacted>)", self.algorithm())
    }
}

/// Key identifier that can be either a binary or string value.
///
/// The key identifier (kid) is used to indicate which key was used to secure the token.
/// This allows the recipient to select the appropriate key for verification without
/// having to try each key.
///
/// On the wire a `kid` is always a byte string (RFC 9052 3.1), so a
/// `String` key ID is written as its UTF-8 bytes, and decodes as `Binary`.
/// The variant only records how the key ID was made: two key IDs with the
/// same bytes are equal and hash alike, whichever variant they are, so
/// `KeyId::string("k1") == KeyId::binary(b"k1".to_vec())`. Use
/// [`KeyId::as_text`] or [`Header::key_id_text`] to read a key ID as text.
///
/// # Examples
///
/// Creating a string key identifier:
///
/// ```
/// use common_access_token::KeyId;
///
/// let string_kid = KeyId::string("my-key-2023");
/// ```
///
/// Creating a binary key identifier:
///
/// ```
/// use common_access_token::KeyId;
///
/// let binary_kid = KeyId::binary(vec![0x01, 0x02, 0x03, 0x04]);
/// ```
#[derive(Debug, Clone)]
pub enum KeyId {
    /// Binary key identifier (for binary key identifiers like UUIDs or hashes)
    Binary(Vec<u8>),
    /// String key identifier (for human-readable key identifiers)
    String(String),
}

impl KeyId {
    /// Create a new binary key identifier
    pub fn binary<T: Into<Vec<u8>>>(data: T) -> Self {
        KeyId::Binary(data.into())
    }

    /// Create a new string key identifier
    pub fn string<T: Into<String>>(data: T) -> Self {
        KeyId::String(data.into())
    }

    /// Get the key identifier as bytes
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            KeyId::Binary(data) => data,
            KeyId::String(data) => data.as_bytes(),
        }
    }

    /// The key identifier as text, if its bytes are valid UTF-8
    pub fn as_text(&self) -> Option<&str> {
        match self {
            KeyId::Binary(data) => std::str::from_utf8(data).ok(),
            KeyId::String(data) => Some(data),
        }
    }
}

/// Key IDs are equal when their bytes are, whichever variant they are.
impl PartialEq for KeyId {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for KeyId {}

impl std::hash::Hash for KeyId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

/// A CBOR map key: an integer, a text string, or an array of them
///
/// CWT claims and COSE header parameters are labelled by integers or text
/// (RFC 8392, RFC 9052), CTA-5007-B's `cath` keys are header names, and its
/// `catif` keys are claim labels or arrays of them. Keys convert from
/// integers and strings, so `token.get_custom_claim(cat_keys::CATU)` and
/// `claims.custom.get(&cat_keys::CATU.into())` both work.
///
/// Keys are ordered integers first (numerically), then text (bytewise), then
/// arrays (element by element), which is also the order maps are encoded in.
/// That keeps integer-keyed maps in the order earlier versions encoded them;
/// CTA-5007-B 4.3.1 doesn't require maps to be in bytewise lexicographic or
/// length-first key order. Equality and hashing are structural, so `1` and
/// `"1"` are different keys.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MapKey {
    /// An integer key
    Int(i64),
    /// A text key
    Text(String),
    /// An array of integer and text keys, such as a `catif` label set
    Array(Vec<MapKey>),
}

impl MapKey {
    /// The key as an integer, if it is one
    pub fn as_int(&self) -> Option<i64> {
        match self {
            MapKey::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// The key as text, if it is text
    pub fn as_text(&self) -> Option<&str> {
        match self {
            MapKey::Text(s) => Some(s),
            _ => None,
        }
    }
}

impl From<i32> for MapKey {
    fn from(i: i32) -> Self {
        MapKey::Int(i.into())
    }
}

impl From<i64> for MapKey {
    fn from(i: i64) -> Self {
        MapKey::Int(i)
    }
}

impl From<&str> for MapKey {
    fn from(s: &str) -> Self {
        MapKey::Text(s.to_string())
    }
}

impl From<String> for MapKey {
    fn from(s: String) -> Self {
        MapKey::Text(s)
    }
}

impl From<Vec<MapKey>> for MapKey {
    fn from(keys: Vec<MapKey>) -> Self {
        MapKey::Array(keys)
    }
}

impl std::fmt::Display for MapKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MapKey::Int(i) => write!(f, "{i}"),
            MapKey::Text(s) => write!(f, "{s:?}"),
            MapKey::Array(keys) => {
                write!(f, "[")?;
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{k}")?;
                }
                write!(f, "]")
            }
        }
    }
}

/// CBOR value type for header and claim values.
///
/// This enum represents the different types of values that can be stored
/// in token headers and claims. It supports the most common CBOR data types:
/// integers, byte strings, text strings, and maps (which can contain nested values).
///
/// # Examples
///
/// Creating different types of CBOR values:
///
/// ```
/// use common_access_token::CborValue;
/// use std::collections::BTreeMap;
///
/// // Integer value
/// let int_value = CborValue::Integer(42);
///
/// // Text string value
/// let text_value = CborValue::Text("Hello, world!".to_string());
///
/// // Byte string value
/// let bytes_value = CborValue::Bytes(vec![0x01, 0x02, 0x03]);
///
/// // Map value (nested CBOR map), keyed by integers and/or text
/// let map_value = CborValue::map([(1, CborValue::Text("nested value".to_string()))]);
/// assert_eq!(map_value.get(1), Some(&CborValue::Text("nested value".to_string())));
/// let header_map = CborValue::map([("User-Agent", CborValue::Text("x".into()))]);
///
/// // Tagged value: an RFC 9164 IPv4 address, as used by the catnip claim
/// let tagged = CborValue::Tag(52, Box::new(CborValue::Bytes(vec![192, 0, 2, 1])));
/// ```
///
/// This enum is marked `#[non_exhaustive]`: new CBOR value kinds can be added
/// without it being a breaking change, so downstream `match` expressions must
/// include a wildcard arm.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CborValue {
    /// Integer value (signed 64-bit integer)
    Integer(i64),
    /// Byte string value (binary data)
    Bytes(Vec<u8>),
    /// Text string value (UTF-8 encoded string)
    Text(String),
    /// Map value (nested CBOR map), keyed by integers, text or arrays of them
    Map(BTreeMap<MapKey, CborValue>),
    /// Array value (list of CBOR values)
    Array(Vec<CborValue>),
    /// Null value
    Null,
    /// Boolean value (CBOR simple values `true` and `false`)
    ///
    /// No claim defined by CTA-5007-B uses booleans, but claims from other
    /// specifications can, and recipients must be able to decode a token that
    /// carries one in order to ignore it (CTA-5007-B 4.3.1.5).
    Bool(bool),
    /// Floating-point value (decoded from half, single, or double precision)
    ///
    /// Encoded using the shortest of half, single, or double precision that
    /// represents the value exactly, as deterministic CBOR requires.
    Float(f64),
    /// Tagged value (CBOR major type 6): a tag number and the value it wraps
    ///
    /// Tags can appear anywhere in a claim value. For example, `catnip`
    /// encodes IP addresses with the RFC 9164 tags 52 (IPv4) and 54 (IPv6).
    Tag(u64, Box<CborValue>),
    /// The CBOR simple value `undefined` (simple value 23)
    ///
    /// No CTA-5007-B claim uses it, but a claim from another specification
    /// can, and a recipient must decode such a token to ignore the claim.
    Undefined,
    /// An unassigned CBOR simple value (0-19 or 32-255)
    ///
    /// `false`, `true`, `null` and `undefined` (20-23) are [`CborValue::Bool`],
    /// [`CborValue::Null`] and [`CborValue::Undefined`]; 24-31 aren't valid
    /// simple values.
    Simple(u8),
}

impl CborValue {
    /// A map value from `(key, value)` pairs, with keys that convert to
    /// [`MapKey`] (integers, strings)
    pub fn map<K: Into<MapKey>>(entries: impl IntoIterator<Item = (K, CborValue)>) -> CborValue {
        CborValue::Map(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// The value under `key`, if this is a map that has one
    pub fn get(&self, key: impl Into<MapKey>) -> Option<&CborValue> {
        match self {
            CborValue::Map(map) => map.get(&key.into()),
            _ => None,
        }
    }
}

// Floats compare by bit pattern, not IEEE equality. Decoded tokens are
// checked for mutation by comparing their claims and protected header with
// the values decoded from the signed bytes. Under IEEE rules a NaN never
// equals itself, so an untouched token carrying a NaN looked modified and was
// re-encoded, which broke its signature.
impl PartialEq for CborValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Bytes(a), Self::Bytes(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Map(a), Self::Map(b)) => a == b,
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a.to_bits() == b.to_bits(),
            (Self::Tag(a, x), Self::Tag(b, y)) => a == b && x == y,
            (Self::Undefined, Self::Undefined) => true,
            (Self::Simple(a), Self::Simple(b)) => a == b,
            _ => false,
        }
    }
}

/// Type alias for header maps
pub type HeaderMap = BTreeMap<MapKey, CborValue>;

/// COSE header parameter labels
pub mod labels {
    use crate::constants::cose_labels;

    /// Algorithm (used in protected header)
    pub const ALG: i32 = cose_labels::ALG;
    /// Critical header parameters (protected header only)
    pub const CRIT: i32 = cose_labels::CRIT;
    /// Key identifier (used in protected or unprotected header)
    pub const KID: i32 = cose_labels::KID;
}

/// Header for a Common Access Token.
///
/// The header contains metadata about the token, such as the algorithm used
/// for signing and the key identifier. It is divided into two parts:
///
/// - **Protected Header**: Contains parameters that are integrity-protected and
///   included in the signature input. This typically includes the algorithm.
///
/// - **Unprotected Header**: Contains parameters that are not integrity-protected
///   and can be modified without invalidating the signature. This might include
///   non-critical metadata.
///
/// # Examples
///
/// Creating a header with algorithm and key identifier:
///
/// ```
/// use common_access_token::{Algorithm, Header, KeyId};
///
/// let header = Header::new()
///     .with_algorithm(Algorithm::HmacSha256)
///     .with_protected_key_id(KeyId::string("my-key-2023"));
///
/// assert_eq!(header.algorithm(), Some(Algorithm::HmacSha256));
/// ```
#[derive(Debug, Clone, Default)]
pub struct Header {
    /// Protected header parameters (must be integrity protected)
    pub protected: HeaderMap,
    /// Unprotected header parameters
    pub unprotected: HeaderMap,
}

impl Header {
    /// Creates a new empty header with no parameters.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Header;
    ///
    /// let header = Header::new();
    /// assert!(header.protected.is_empty());
    /// assert!(header.unprotected.is_empty());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the algorithm in the protected header.
    ///
    /// The algorithm is always placed in the protected header because
    /// it is a critical parameter that must be integrity-protected.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Algorithm, Header};
    ///
    /// let header = Header::new().with_algorithm(Algorithm::HmacSha256);
    /// assert_eq!(header.algorithm(), Some(Algorithm::HmacSha256));
    /// ```
    pub fn with_algorithm(mut self, alg: Algorithm) -> Self {
        self.protected.insert(
            labels::ALG.into(),
            CborValue::Integer(alg.identifier() as i64),
        );
        self
    }

    /// Sets the key identifier in the protected header.
    ///
    /// The key identifier in the protected header is integrity-protected
    /// and cannot be modified without invalidating the signature.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Header, KeyId};
    ///
    /// let header = Header::new().with_protected_key_id(KeyId::string("my-key-2023"));
    /// assert_eq!(header.key_id_text().as_deref(), Some("my-key-2023"));
    /// assert_eq!(header.key_id(), Some(KeyId::string("my-key-2023")));
    /// ```
    ///
    /// A `KeyId::String` is written as its UTF-8 bytes, since a `kid` is a
    /// byte string (RFC 9052 3.1).
    pub fn with_protected_key_id(mut self, kid: KeyId) -> Self {
        let bytes = match kid {
            KeyId::Binary(data) => data,
            KeyId::String(data) => data.into_bytes(),
        };
        self.protected
            .insert(labels::KID.into(), CborValue::Bytes(bytes));
        self
    }

    /// Sets the key identifier in the unprotected header.
    ///
    /// The key identifier in the unprotected header is not integrity-protected
    /// and can be modified without invalidating the signature.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Header, KeyId};
    ///
    /// let header = Header::new().with_unprotected_key_id(KeyId::string("my-key-2023"));
    /// assert_eq!(header.key_id_text().as_deref(), Some("my-key-2023"));
    /// assert_eq!(header.key_id(), Some(KeyId::string("my-key-2023")));
    /// ```
    ///
    /// A `KeyId::String` is written as its UTF-8 bytes, since a `kid` is a
    /// byte string (RFC 9052 3.1).
    pub fn with_unprotected_key_id(mut self, kid: KeyId) -> Self {
        let bytes = match kid {
            KeyId::Binary(data) => data,
            KeyId::String(data) => data.into_bytes(),
        };
        self.unprotected
            .insert(labels::KID.into(), CborValue::Bytes(bytes));
        self
    }

    /// Gets the algorithm from the protected header.
    ///
    /// Returns `None` if the algorithm is not present or is not a valid algorithm.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Algorithm, Header};
    ///
    /// let header = Header::new().with_algorithm(Algorithm::HmacSha256);
    /// assert_eq!(header.algorithm(), Some(Algorithm::HmacSha256));
    ///
    /// let empty_header = Header::new();
    /// assert_eq!(empty_header.algorithm(), None);
    /// ```
    pub fn algorithm(&self) -> Option<Algorithm> {
        if let Some(CborValue::Integer(alg)) = self.protected.get(&labels::ALG.into()) {
            // Out-of-range values must not truncate onto a valid identifier
            i32::try_from(*alg)
                .ok()
                .and_then(Algorithm::from_identifier)
        } else {
            None
        }
    }

    /// Gets the key identifier from the protected or unprotected header.
    ///
    /// This method first checks the protected header, and if the key identifier
    /// is not found there, it checks the unprotected header.
    ///
    /// Returns `None` if the key identifier is not present in either header.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Header, KeyId};
    ///
    /// let header = Header::new().with_protected_key_id(KeyId::string("my-key-2023"));
    /// // Written as bytes, so it reads back as Binary, equal to the original.
    /// assert_eq!(header.key_id(), Some(KeyId::binary(b"my-key-2023".to_vec())));
    /// assert_eq!(header.key_id(), Some(KeyId::string("my-key-2023")));
    ///
    /// let empty_header = Header::new();
    /// assert_eq!(empty_header.key_id(), None);
    /// ```
    ///
    /// A text `kid`, which earlier versions of this crate wrote for
    /// `KeyId::String`, still decodes, as `KeyId::String`.
    pub fn key_id(&self) -> Option<KeyId> {
        // First check protected header
        if let Some(kid) = self.protected.get(&labels::KID.into()) {
            return match kid {
                CborValue::Bytes(data) => Some(KeyId::Binary(data.clone())),
                CborValue::Text(data) => Some(KeyId::String(data.clone())),
                _ => None,
            };
        }

        // Then check unprotected header
        if let Some(kid) = self.unprotected.get(&labels::KID.into()) {
            return match kid {
                CborValue::Bytes(data) => Some(KeyId::Binary(data.clone())),
                CborValue::Text(data) => Some(KeyId::String(data.clone())),
                _ => None,
            };
        }

        None
    }

    /// The key identifier as text, if it's valid UTF-8, from either header
    ///
    /// Use it to look up keys by name: a key ID set with `KeyId::string`
    /// decodes as bytes, and this reads it back as the string.
    pub fn key_id_text(&self) -> Option<String> {
        self.key_id()
            .and_then(|kid| kid.as_text().map(str::to_owned))
    }
}
