//! # Claims for Common Access Token
//!
//! This module provides the claims structure and related types for Common Access Tokens.
//!
//! Claims in Common Access Tokens are divided into two categories:
//!
//! - **Registered Claims**: Standard claims defined in RFC 8392, such as issuer, subject, audience, and expiration time.
//! - **Custom Claims**: Application-specific claims that can contain any CBOR-encodable value.
//!
//! Claims are used to convey information about the token subject and context, and can be used for
//! authorization decisions by the token verifier.

use crate::constants::cwt_keys;
use crate::error::Error;
use crate::header::{CborValue, MapKey};
use std::collections::BTreeMap;

/// CWT claim keys as defined in RFC 8392
pub mod keys {
    use crate::constants::cwt_keys;

    /// Issuer claim key
    pub const ISS: i32 = cwt_keys::ISS;
    /// Subject claim key
    pub const SUB: i32 = cwt_keys::SUB;
    /// Audience claim key
    pub const AUD: i32 = cwt_keys::AUD;
    /// Expiration time claim key
    pub const EXP: i32 = cwt_keys::EXP;
    /// Not before claim key
    pub const NBF: i32 = cwt_keys::NBF;
    /// Issued at claim key
    pub const IAT: i32 = cwt_keys::IAT;
    /// CWT ID claim key
    pub const CTI: i32 = cwt_keys::CTI;
}

/// Type alias for claims map
/// Type alias for claims map. Keys are [`MapKey`]s: CWT claim labels can be
/// text as well as integers (RFC 8392).
pub type ClaimsMap = BTreeMap<MapKey, CborValue>;

/// The `aud` (audience) claim: one audience or several
///
/// RFC 8392 (via RFC 7519 4.1.3) allows `aud` to be a single text string or
/// an array of them; a single string is the one-audience case. The variant
/// records which form the claim uses, so re-encoding a token keeps it.
///
/// For matching, use [`Audience::contains`] or [`Audience::iter`], which treat
/// both forms alike.
///
/// # Example
///
/// ```
/// use common_access_token::Audience;
///
/// let one = Audience::from("api");
/// let many = Audience::from(vec!["api", "cdn"]);
/// assert!(one.contains("api") && many.contains("cdn"));
/// assert_eq!(many.iter().collect::<Vec<_>>(), ["api", "cdn"]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// A single audience, encoded as a text string
    One(String),
    /// Audiences encoded as an array of text strings (possibly empty, which
    /// matches no recipient)
    Many(Vec<String>),
}

impl Audience {
    /// Every audience, in order: one for [`Audience::One`], each entry for
    /// [`Audience::Many`].
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        let slice = match self {
            Audience::One(aud) => std::slice::from_ref(aud),
            Audience::Many(auds) => auds.as_slice(),
        };
        slice.iter().map(String::as_str)
    }

    /// Whether `audience` is one of the audiences.
    pub fn contains(&self, audience: &str) -> bool {
        self.iter().any(|aud| aud == audience)
    }

    fn to_cbor(&self) -> CborValue {
        match self {
            Audience::One(aud) => CborValue::Text(aud.clone()),
            Audience::Many(auds) => {
                CborValue::Array(auds.iter().cloned().map(CborValue::Text).collect())
            }
        }
    }

    /// Reads an `aud` value: a text string, or an array of text strings.
    fn from_cbor(value: &CborValue) -> Option<Self> {
        match value {
            CborValue::Text(aud) => Some(Audience::One(aud.clone())),
            CborValue::Array(items) => items
                .iter()
                .map(|item| match item {
                    CborValue::Text(aud) => Some(aud.clone()),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()
                .map(Audience::Many),
            _ => None,
        }
    }
}

impl From<String> for Audience {
    fn from(aud: String) -> Self {
        Audience::One(aud)
    }
}

impl From<&str> for Audience {
    fn from(aud: &str) -> Self {
        Audience::One(aud.to_string())
    }
}

impl<S: Into<String>> From<Vec<S>> for Audience {
    fn from(auds: Vec<S>) -> Self {
        Audience::Many(auds.into_iter().map(Into::into).collect())
    }
}

/// Standard registered claims as defined in RFC 8392.
///
/// These claims are standardized and have well-defined meanings:
///
/// - **iss** (Issuer): Identifies the principal that issued the token.
/// - **sub** (Subject): Identifies the principal that is the subject of the token.
/// - **aud** (Audience): Identifies the recipients that the token is intended for.
/// - **exp** (Expiration Time): Identifies the expiration time on or after which the token MUST NOT be accepted.
/// - **nbf** (Not Before): Identifies the time before which the token MUST NOT be accepted.
/// - **iat** (Issued At): Identifies the time at which the token was issued.
/// - **cti** (CWT ID): Provides a unique identifier for the token.
///
/// # Example
///
/// ```
/// use common_access_token::RegisteredClaims;
/// use common_access_token::current_timestamp;
///
/// let now = current_timestamp();
/// let claims = RegisteredClaims::new()
///     .with_issuer("example-issuer")
///     .with_subject("user-123")
///     .with_audience("example-service")
///     .with_expiration(now + 3600) // 1 hour from now
///     .with_not_before(now)
///     .with_issued_at(now);
///
/// assert_eq!(claims.iss, Some("example-issuer".to_string()));
/// assert_eq!(claims.sub, Some("user-123".to_string()));
/// assert_eq!(claims.exp.unwrap(), now + 3600);
/// ```
///
/// This struct is `#[non_exhaustive]`: build it with [`RegisteredClaims::new`]
/// and the `with_*` methods (or assign its public fields), so registered
/// claims can be added without a breaking change.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RegisteredClaims {
    /// Issuer - identifies the principal that issued the token
    pub iss: Option<String>,
    /// Subject - identifies the principal that is the subject of the token
    pub sub: Option<String>,
    /// Audience - identifies the recipients that the token is intended for,
    /// as one audience or several
    pub aud: Option<Audience>,
    /// Expiration time (seconds since Unix epoch) - token must not be accepted after this time
    pub exp: Option<u64>,
    /// Not before (seconds since Unix epoch) - token must not be accepted before this time
    pub nbf: Option<u64>,
    /// Issued at (seconds since Unix epoch) - when the token was issued
    pub iat: Option<u64>,
    /// CWT ID - unique identifier for the token
    pub cti: Option<Vec<u8>>,
}

impl RegisteredClaims {
    /// Creates a new empty set of registered claims.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    ///
    /// let claims = RegisteredClaims::new();
    /// assert!(claims.iss.is_none());
    /// assert!(claims.sub.is_none());
    /// assert!(claims.exp.is_none());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the issuer claim.
    ///
    /// The issuer claim identifies the principal that issued the token.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    ///
    /// let claims = RegisteredClaims::new().with_issuer("https://auth.example.com");
    /// assert_eq!(claims.iss, Some("https://auth.example.com".to_string()));
    /// ```
    pub fn with_issuer<S: Into<String>>(mut self, iss: S) -> Self {
        self.iss = Some(iss.into());
        self
    }

    /// Sets the subject claim.
    ///
    /// The subject claim identifies the principal that is the subject of the token.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    ///
    /// let claims = RegisteredClaims::new().with_subject("user-123");
    /// assert_eq!(claims.sub, Some("user-123".to_string()));
    /// ```
    pub fn with_subject<S: Into<String>>(mut self, sub: S) -> Self {
        self.sub = Some(sub.into());
        self
    }

    /// Sets the audience claim.
    ///
    /// The audience claim identifies the recipients that the token is intended for.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Audience, RegisteredClaims};
    ///
    /// let claims = RegisteredClaims::new().with_audience("https://api.example.com");
    /// assert_eq!(claims.aud, Some(Audience::One("https://api.example.com".to_string())));
    /// ```
    pub fn with_audience<S: Into<String>>(mut self, aud: S) -> Self {
        self.aud = Some(Audience::One(aud.into()));
        self
    }

    /// Sets the audience claim to several audiences, encoded as an array.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Audience, RegisteredClaims};
    ///
    /// let claims = RegisteredClaims::new().with_audiences(["relay-a", "relay-b"]);
    /// assert_eq!(claims.aud, Some(Audience::from(vec!["relay-a", "relay-b"])));
    /// ```
    pub fn with_audiences<I, S>(mut self, audiences: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.aud = Some(Audience::Many(
            audiences.into_iter().map(Into::into).collect(),
        ));
        self
    }

    /// Sets the expiration time claim.
    ///
    /// The expiration time claim identifies the time on or after which the token
    /// MUST NOT be accepted for processing. The value is a Unix timestamp (seconds
    /// since the Unix epoch).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    /// use common_access_token::current_timestamp;
    ///
    /// let now = current_timestamp();
    /// let claims = RegisteredClaims::new().with_expiration(now + 3600); // 1 hour from now
    /// assert_eq!(claims.exp, Some(now + 3600));
    /// ```
    pub fn with_expiration(mut self, exp: u64) -> Self {
        self.exp = Some(exp);
        self
    }

    /// Sets the not before claim.
    ///
    /// The not before claim identifies the time before which the token
    /// MUST NOT be accepted for processing. The value is a Unix timestamp (seconds
    /// since the Unix epoch).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    /// use common_access_token::current_timestamp;
    ///
    /// let now = current_timestamp();
    /// let claims = RegisteredClaims::new().with_not_before(now); // Valid from now
    /// assert_eq!(claims.nbf, Some(now));
    /// ```
    pub fn with_not_before(mut self, nbf: u64) -> Self {
        self.nbf = Some(nbf);
        self
    }

    /// Sets the issued at claim.
    ///
    /// The issued at claim identifies the time at which the token was issued.
    /// The value is a Unix timestamp (seconds since the Unix epoch).
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    /// use common_access_token::current_timestamp;
    ///
    /// let now = current_timestamp();
    /// let claims = RegisteredClaims::new().with_issued_at(now);
    /// assert_eq!(claims.iat, Some(now));
    /// ```
    pub fn with_issued_at(mut self, iat: u64) -> Self {
        self.iat = Some(iat);
        self
    }

    /// Sets the CWT ID claim.
    ///
    /// The CWT ID claim provides a unique identifier for the token.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    ///
    /// let id = vec![1, 2, 3, 4];
    /// let claims = RegisteredClaims::new().with_cti(id.clone());
    /// assert_eq!(claims.cti, Some(id));
    /// ```
    pub fn with_cti<T: Into<Vec<u8>>>(mut self, cti: T) -> Self {
        self.cti = Some(cti.into());
        self
    }

    /// Set token lifetime with issued-at, not-before, and expiration claims
    ///
    /// This is a convenience method that sets all three time-related claims:
    /// - `iat` (issued at) is set to the current time
    /// - `nbf` (not before) is set to the current time
    /// - `exp` (expiration) is set to current time plus the specified seconds
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{RegisteredClaims, current_timestamp};
    ///
    /// // Token valid for 1 hour
    /// let claims = RegisteredClaims::new().with_lifetime_secs(3600);
    ///
    /// let now = current_timestamp();
    /// assert_eq!(claims.iat, Some(now));
    /// assert_eq!(claims.nbf, Some(now));
    /// assert_eq!(claims.exp, Some(now + 3600));
    /// ```
    pub fn with_lifetime_secs(mut self, seconds: u64) -> Self {
        let now = crate::utils::current_timestamp();
        self.iat = Some(now);
        self.nbf = Some(now);
        self.exp = Some(now + seconds);
        self
    }

    /// Set token lifetime with issued-at, not-before, and expiration claims using a Duration
    ///
    /// This is a convenience method that sets all three time-related claims:
    /// - `iat` (issued at) is set to the current time
    /// - `nbf` (not before) is set to the current time
    /// - `exp` (expiration) is set to current time plus the specified duration
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{RegisteredClaims, current_timestamp};
    /// use std::time::Duration;
    ///
    /// // Token valid for 1 hour
    /// let claims = RegisteredClaims::new().with_lifetime(Duration::from_secs(3600));
    ///
    /// let now = current_timestamp();
    /// assert_eq!(claims.iat, Some(now));
    /// assert_eq!(claims.nbf, Some(now));
    /// assert_eq!(claims.exp, Some(now + 3600));
    /// ```
    pub fn with_lifetime(self, duration: std::time::Duration) -> Self {
        self.with_lifetime_secs(duration.as_secs())
    }

    /// Check if the claims have expired
    ///
    /// Returns `true` if there's an expiration claim and the current time is at or after it.
    /// Returns `false` if there's no expiration claim or it hasn't expired yet.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{RegisteredClaims, current_timestamp};
    ///
    /// let now = current_timestamp();
    /// let claims = RegisteredClaims::new().with_expiration(now + 3600);
    /// assert!(!claims.is_expired());
    ///
    /// let expired = RegisteredClaims::new().with_expiration(now - 100);
    /// assert!(expired.is_expired());
    /// ```
    pub fn is_expired(&self) -> bool {
        if let Some(exp) = self.exp {
            crate::utils::current_timestamp() >= exp
        } else {
            false
        }
    }

    /// Check if the claims are valid based on the not-before claim
    ///
    /// Returns `true` if there's no nbf claim or if the current time is at or after it.
    /// Returns `false` if there's an nbf claim and the current time is before it.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{RegisteredClaims, current_timestamp};
    ///
    /// let now = current_timestamp();
    /// let claims = RegisteredClaims::new().with_not_before(now);
    /// assert!(claims.is_valid_yet());
    ///
    /// let future = RegisteredClaims::new().with_not_before(now + 3600);
    /// assert!(!future.is_valid_yet());
    /// ```
    pub fn is_valid_yet(&self) -> bool {
        if let Some(nbf) = self.nbf {
            crate::utils::current_timestamp() >= nbf
        } else {
            true
        }
    }

    /// Converts registered claims to a claims map.
    ///
    /// This method is primarily used internally for token encoding.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::RegisteredClaims;
    /// use common_access_token::header::{CborValue, MapKey};
    /// use common_access_token::claims::keys;
    ///
    /// let claims = RegisteredClaims::new()
    ///     .with_issuer("example-issuer")
    ///     .with_subject("user-123");
    ///
    /// let map = claims.to_map();
    /// assert!(matches!(map.get(&MapKey::from(keys::ISS)), Some(CborValue::Text(s)) if s == "example-issuer"));
    /// assert!(matches!(map.get(&MapKey::from(keys::SUB)), Some(CborValue::Text(s)) if s == "user-123"));
    /// ```
    pub fn to_map(&self) -> ClaimsMap {
        let mut map = ClaimsMap::new();

        if let Some(iss) = &self.iss {
            map.insert(keys::ISS.into(), CborValue::Text(iss.clone()));
        }

        if let Some(sub) = &self.sub {
            map.insert(keys::SUB.into(), CborValue::Text(sub.clone()));
        }

        if let Some(aud) = &self.aud {
            map.insert(keys::AUD.into(), aud.to_cbor());
        }

        if let Some(exp) = self.exp {
            map.insert(keys::EXP.into(), encode_numeric_date(exp));
        }

        if let Some(nbf) = self.nbf {
            map.insert(keys::NBF.into(), encode_numeric_date(nbf));
        }

        if let Some(iat) = self.iat {
            map.insert(keys::IAT.into(), encode_numeric_date(iat));
        }

        if let Some(cti) = &self.cti {
            map.insert(keys::CTI.into(), CborValue::Bytes(cti.clone()));
        }

        map
    }

    /// Strictly decode registered claims from a claims map.
    ///
    /// Unlike [`RegisteredClaims::from_map`], which skips values of the wrong
    /// type, this rejects any registered claim that is present but malformed,
    /// so a claim that would restrict the token can never be silently dropped:
    ///
    /// - `iss` and `sub` must be text strings.
    /// - `aud` must be a text string, or an array of text strings (exposed by
    ///   [`Token::audiences`](crate::Token::audiences); `aud` here is then `None`).
    /// - `exp`, `nbf`, and `iat` must be NumericDates (integers or floats). A negative value
    ///   (before the epoch, which CTA-5007-B §4.5 allows) clamps to 0: an
    ///   `exp` that has passed, or an `nbf` that has been reached.
    /// - `cti` must be a byte string.
    ///
    /// `Token::from_bytes` uses this, and returns
    /// [`Error::InvalidRegisteredClaim`] on failure.
    pub fn try_from_map(map: &ClaimsMap) -> Result<Self, Error> {
        Ok(Self {
            iss: text_claim(map, keys::ISS)?,
            sub: text_claim(map, keys::SUB)?,
            aud: match map.get(&MapKey::from(keys::AUD)) {
                None => None,
                Some(value @ CborValue::Array(_)) => {
                    Some(Audience::from_cbor(value).ok_or_else(|| {
                        invalid(keys::AUD, "array must contain only text strings")
                    })?)
                }
                Some(value) => Some(Audience::from_cbor(value).ok_or_else(|| {
                    invalid(keys::AUD, "must be a text string or array of text strings")
                })?),
            },
            exp: numeric_date(map, keys::EXP)?,
            nbf: numeric_date(map, keys::NBF)?,
            iat: numeric_date(map, keys::IAT)?,
            cti: match map.get(&MapKey::from(keys::CTI)) {
                None => None,
                Some(CborValue::Bytes(cti)) => Some(cti.clone()),
                Some(_) => return Err(invalid(keys::CTI, "must be a byte string")),
            },
        })
    }

    /// Extracts registered claims from a claims map, skipping any that are
    /// malformed.
    ///
    /// This is lenient: a claim of the wrong type or with an invalid value is
    /// left as `None`. Use [`RegisteredClaims::try_from_map`] (as
    /// `Token::from_bytes` does) to reject malformed claims instead.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{RegisteredClaims, CborValue};
    /// use common_access_token::claims::{keys, ClaimsMap};
    ///
    /// let mut map = ClaimsMap::new();
    /// map.insert(keys::ISS.into(), CborValue::Text("example-issuer".to_string()));
    /// map.insert(keys::SUB.into(), CborValue::Text("user-123".to_string()));
    ///
    /// let claims = RegisteredClaims::from_map(&map);
    /// assert_eq!(claims.iss, Some("example-issuer".to_string()));
    /// assert_eq!(claims.sub, Some("user-123".to_string()));
    /// ```
    pub fn from_map(map: &ClaimsMap) -> Self {
        let mut claims = Self::new();

        if let Some(CborValue::Text(iss)) = map.get(&MapKey::from(keys::ISS)) {
            claims.iss = Some(iss.clone());
        }

        if let Some(CborValue::Text(sub)) = map.get(&MapKey::from(keys::SUB)) {
            claims.sub = Some(sub.clone());
        }

        claims.aud = map
            .get(&MapKey::from(keys::AUD))
            .and_then(Audience::from_cbor);

        // A negative NumericDate is before the epoch, so it clamps to 0
        // (casting would turn exp = -1 into "never expires").
        match map.get(&MapKey::from(keys::EXP)) {
            Some(CborValue::Integer(exp)) => claims.exp = Some(clamp_numeric_date(*exp)),
            Some(CborValue::Float(exp)) => claims.exp = Some(float_numeric_date(*exp, false, 0)),
            _ => {}
        }

        match map.get(&MapKey::from(keys::NBF)) {
            Some(CborValue::Integer(nbf)) => claims.nbf = Some(clamp_numeric_date(*nbf)),
            Some(CborValue::Float(nbf)) => {
                claims.nbf = Some(float_numeric_date(*nbf, true, u64::MAX))
            }
            _ => {}
        }

        match map.get(&MapKey::from(keys::IAT)) {
            Some(CborValue::Integer(iat)) => claims.iat = Some(clamp_numeric_date(*iat)),
            Some(CborValue::Float(iat)) => claims.iat = Some(float_numeric_date(*iat, false, 0)),
            _ => {}
        }

        if let Some(CborValue::Bytes(cti)) = map.get(&MapKey::from(keys::CTI)) {
            claims.cti = Some(cti.clone());
        }

        claims
    }
}

/// Convert a floating-point NumericDate, which CTA-5007-B §4.5 allows, to
/// whole seconds. `round_up` rounds toward rejection: down for `exp` (expires
/// no later than stated), up for `nbf` (valid no earlier than stated).
/// Out-of-range values saturate, so a negative one becomes 0.
///
/// NaN, ±Infinity and negative zero are not valid NumericDates (CTA-5007-B
/// §4.5). They map to `invalid`, which callers pick so the check fails.
/// Without this, an `exp` of +Infinity would never expire, and an `nbf` of
/// -Infinity would always be valid.
fn float_numeric_date(value: f64, round_up: bool, invalid: u64) -> u64 {
    if !value.is_finite() || (value == 0.0 && value.is_sign_negative()) {
        return invalid;
    }
    let rounded = if round_up {
        value.ceil()
    } else {
        value.floor()
    };
    rounded as u64
}

/// Claims for a Common Access Token.
///
/// This struct combines standard registered claims with custom application-specific claims.
/// It provides a flexible way to include both standardized information and custom data
/// in a token.
///
/// # Example
///
/// ```
/// use common_access_token::{Claims, RegisteredClaims};
/// use common_access_token::current_timestamp;
///
/// let now = current_timestamp();
/// let registered_claims = RegisteredClaims::new()
///     .with_issuer("example-issuer")
///     .with_expiration(now + 3600);
///
/// let claims = Claims::new()
///     .with_registered_claims(registered_claims)
///     .with_custom_string(100, "custom-value")
///     .with_custom_int(101, 42);
///
/// // Access claims
/// assert_eq!(claims.registered.iss, Some("example-issuer".to_string()));
/// ```
#[derive(Debug, Clone, Default)]
pub struct Claims {
    /// Standard registered claims as defined in RFC 8392
    pub registered: RegisteredClaims,
    /// Custom application-specific claims with integer keys
    pub custom: ClaimsMap,
}

impl Claims {
    /// Creates a new empty claims set with no registered or custom claims.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    ///
    /// let claims = Claims::new();
    /// assert!(claims.registered.iss.is_none());
    /// assert!(claims.custom.is_empty());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the registered claims.
    ///
    /// This method replaces any existing registered claims with the provided ones.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Claims, RegisteredClaims};
    ///
    /// let registered = RegisteredClaims::new()
    ///     .with_issuer("example-issuer")
    ///     .with_subject("user-123");
    ///
    /// let claims = Claims::new().with_registered_claims(registered);
    /// assert_eq!(claims.registered.iss, Some("example-issuer".to_string()));
    /// ```
    pub fn with_registered_claims(mut self, registered: RegisteredClaims) -> Self {
        self.registered = registered;
        self
    }

    /// Adds a custom claim with a string value.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    /// use common_access_token::header::CborValue;
    ///
    /// let claims = Claims::new().with_custom_string(100, "custom-value");
    /// assert!(matches!(claims.get_custom_claim(100), Some(CborValue::Text(s)) if s == "custom-value"));
    /// ```
    pub fn with_custom_string<S: Into<String>>(mut self, key: impl Into<MapKey>, value: S) -> Self {
        self.custom
            .insert(key.into(), CborValue::Text(value.into()));
        self
    }

    /// Adds a custom claim with a binary value.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    /// use common_access_token::header::CborValue;
    ///
    /// let binary_data = vec![0x01, 0x02, 0x03];
    /// let claims = Claims::new().with_custom_binary(101, binary_data.clone());
    /// assert!(matches!(claims.get_custom_claim(101), Some(CborValue::Bytes(b)) if b == &binary_data));
    /// ```
    pub fn with_custom_binary<B: Into<Vec<u8>>>(
        mut self,
        key: impl Into<MapKey>,
        value: B,
    ) -> Self {
        self.custom
            .insert(key.into(), CborValue::Bytes(value.into()));
        self
    }

    /// Adds a custom claim with an integer value.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    /// use common_access_token::header::CborValue;
    ///
    /// let claims = Claims::new().with_custom_int(102, 42);
    /// assert!(matches!(claims.get_custom_claim(102), Some(CborValue::Integer(i)) if *i == 42));
    /// ```
    pub fn with_custom_int(mut self, key: impl Into<MapKey>, value: i64) -> Self {
        self.custom.insert(key.into(), CborValue::Integer(value));
        self
    }

    /// Adds a custom claim with a nested map value.
    ///
    /// This allows for complex structured data to be included in the token.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Claims, CborValue};
    /// use std::collections::BTreeMap;
    ///
    /// let mut nested_map = BTreeMap::new();
    /// nested_map.insert(1, CborValue::Text("nested-value".to_string()));
    ///
    /// let claims = Claims::new().with_custom_map(103, nested_map);
    /// let nested = claims.get_custom_claim(103).unwrap();
    /// assert!(matches!(nested.get(1), Some(CborValue::Text(v)) if v == "nested-value"));
    /// ```
    pub fn with_custom_map<K: Into<MapKey>>(
        mut self,
        key: impl Into<MapKey>,
        value: impl IntoIterator<Item = (K, CborValue)>,
    ) -> Self {
        self.custom.insert(key.into(), CborValue::map(value));
        self
    }

    /// Get a custom claim as a string
    ///
    /// Returns `Some(&str)` if the claim exists and is a text value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    ///
    /// let claims = Claims::new().with_custom_string(100, "custom-value");
    /// assert_eq!(claims.get_custom_string(100), Some("custom-value"));
    /// assert_eq!(claims.get_custom_string(999), None);
    /// ```
    pub fn get_custom_string(&self, key: impl Into<MapKey>) -> Option<&str> {
        match self.custom.get(&key.into()) {
            Some(CborValue::Text(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Get a custom claim as an integer
    ///
    /// Returns `Some(i64)` if the claim exists and is an integer value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    ///
    /// let claims = Claims::new().with_custom_int(100, 42);
    /// assert_eq!(claims.get_custom_int(100), Some(42));
    /// assert_eq!(claims.get_custom_int(999), None);
    /// ```
    pub fn get_custom_int(&self, key: impl Into<MapKey>) -> Option<i64> {
        match self.custom.get(&key.into()) {
            Some(CborValue::Integer(i)) => Some(*i),
            _ => None,
        }
    }

    /// Get a custom claim as binary data
    ///
    /// Returns `Some(&[u8])` if the claim exists and is a bytes value, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    ///
    /// let data = vec![1, 2, 3, 4];
    /// let claims = Claims::new().with_custom_binary(100, data.clone());
    /// assert_eq!(claims.get_custom_binary(100), Some(data.as_slice()));
    /// assert_eq!(claims.get_custom_binary(999), None);
    /// ```
    pub fn get_custom_binary(&self, key: impl Into<MapKey>) -> Option<&[u8]> {
        match self.custom.get(&key.into()) {
            Some(CborValue::Bytes(b)) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Get a reference to a custom claim value
    ///
    /// Returns `Some(&CborValue)` if the claim exists, `None` otherwise.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Claims, CborValue};
    ///
    /// let claims = Claims::new().with_custom_string(100, "value");
    /// if let Some(CborValue::Text(s)) = claims.get_custom_claim(100) {
    ///     assert_eq!(s, "value");
    /// }
    /// ```
    pub fn get_custom_claim(&self, key: impl Into<MapKey>) -> Option<&CborValue> {
        self.custom.get(&key.into())
    }

    /// Check if a custom claim exists
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::Claims;
    ///
    /// let claims = Claims::new().with_custom_string(100, "value");
    /// assert!(claims.has_custom_claim(100));
    /// assert!(!claims.has_custom_claim(999));
    /// ```
    pub fn has_custom_claim(&self, key: impl Into<MapKey>) -> bool {
        self.custom.contains_key(&key.into())
    }

    /// Converts all claims (registered and custom) to a combined claims map.
    ///
    /// This method is primarily used internally for token encoding.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Claims, RegisteredClaims};
    ///
    /// let claims = Claims::new()
    ///     .with_registered_claims(RegisteredClaims::new().with_issuer("example-issuer"))
    ///     .with_custom_string(100, "custom-value");
    ///
    /// let map = claims.to_map();
    /// assert_eq!(map.len(), 2); // One registered claim + one custom claim
    /// ```
    pub fn to_map(&self) -> ClaimsMap {
        let mut map = self.registered.to_map();

        // Add custom claims
        for (key, value) in &self.custom {
            map.insert(key.clone(), value.clone());
        }

        map
    }

    /// Strictly decode claims from a map, rejecting malformed registered
    /// claims (see [`RegisteredClaims::try_from_map`])
    pub fn try_from_map(map: &ClaimsMap) -> Result<Self, Error> {
        let mut claims = Self::from_map(map);
        claims.registered = RegisteredClaims::try_from_map(map)?;
        Ok(claims)
    }

    /// Creates a Claims struct from a claims map.
    ///
    /// This method is primarily used internally for token decoding.
    ///
    /// # Example
    ///
    /// ```
    /// use common_access_token::{Claims, CborValue};
    /// use common_access_token::claims::{keys, ClaimsMap};
    ///
    /// let mut map = ClaimsMap::new();
    /// map.insert(keys::ISS.into(), CborValue::Text("example-issuer".to_string()));
    /// map.insert(100.into(), CborValue::Text("custom-value".to_string()));
    ///
    /// let claims = Claims::from_map(&map);
    /// assert_eq!(claims.registered.iss, Some("example-issuer".to_string()));
    /// assert!(claims.has_custom_claim(100));
    /// ```
    pub fn from_map(map: &ClaimsMap) -> Self {
        let registered = RegisteredClaims::from_map(map);

        // Extract custom claims (all keys not in the registered claims)
        let mut custom = ClaimsMap::new();
        for (key, value) in map {
            let registered = key
                .as_int()
                .and_then(|k| i32::try_from(k).ok())
                .is_some_and(|k| {
                    matches!(
                        k,
                        keys::ISS
                            | keys::SUB
                            | keys::AUD
                            | keys::EXP
                            | keys::NBF
                            | keys::IAT
                            | keys::CTI
                    )
                });
            if !registered {
                custom.insert(key.clone(), value.clone());
            }
        }

        Self { registered, custom }
    }

    /// Checks the CAT claims that [`TokenBuilder::validate_claims`] covers,
    /// with the checks their builders and verifiers apply, and, when a label
    /// in `options.moqt_labels` holds a claim (so the token is for MoQ), the
    /// MoQ single-connection rule
    ///
    /// [`TokenBuilder::validate_claims`]: crate::TokenBuilder::validate_claims
    pub(crate) fn validate(&self, options: &ValidateOptions<'_>) -> Result<(), Error> {
        let ValidateOptions {
            moqt_labels,
            moqt_reval_labels,
            ..
        } = *options;
        for (key, value) in &self.custom {
            // The CAT claims have integer labels; a text or array label is
            // never one of them.
            let Some(label) = key.as_int().and_then(|l| i32::try_from(l).ok()) else {
                continue;
            };
            self.validate_claim(label, value, options)?;
        }
        // moqt-reval is read under the labels the caller named, or the
        // default. A label named for moqt-reval isn't read as moqt, so the
        // two can swap labels.
        let default_reval = [crate::constants::moqt_keys::MOQT_REVAL];
        let reval_labels = if moqt_reval_labels.is_empty() {
            &default_reval[..]
        } else {
            moqt_reval_labels
        };
        let mut moqt = false;
        for &label in moqt_labels.iter().filter(|l| !reval_labels.contains(l)) {
            if let Some(value) = self.custom.get(&MapKey::from(label)) {
                crate::moqt::MoqtClaim::from_cbor(value)?;
                moqt = true;
            }
        }
        if moqt {
            self.check_moqt_single_connection()?;
            for &label in reval_labels {
                if let Some(value) = self.custom.get(&MapKey::from(label)) {
                    crate::moqt::parse_moqt_reval(value)?;
                }
            }
        }
        Ok(())
    }

    /// Checks one claim, under `label`, as [`Claims::validate`] does
    pub(crate) fn validate_claim(
        &self,
        label: i32,
        value: &CborValue,
        options: &ValidateOptions<'_>,
    ) -> Result<(), Error> {
        let ValidateOptions {
            allow_precise_catnip,
            allow_unencrypted_catgeocoord,
            allow_precise_geohash,
            in_catif_template,
            catif_response,
            ..
        } = *options;
        use crate::cat_claims::{
            catalpn, catdpop, catgeoalt, catgeocoord, catgeoiso3166, cath, catif, catifdata, catm,
            catnetprint, catnip, catpor, catr, catreplay, cattpk, geohash,
        };
        use crate::constants::cat_keys;
        match label {
            cat_keys::CATV => crate::token::check_catv(Some(value))?,
            // Not in a catif template: the §4.9.1.2 example's template
            // writes catu components as arrays, not §4.6.10's match maps.
            cat_keys::CATU if !in_catif_template => crate::token::check_catu(value).map(drop)?,
            cat_keys::CATNETPRINT => catnetprint::check(value)?,
            cwt_keys::CNF => crate::token::check_cnf_shape(value)?,
            cat_keys::CATREPLAY => catreplay::validate(value).map(drop)?,
            cat_keys::CATM => catm::validate(value).map(drop)?,
            cat_keys::CATNIP => catnip::validate(value, allow_precise_catnip)?,
            cat_keys::CATDPOP => catdpop::validate(value)?,
            cat_keys::CATR => catr::validate(value)?,
            cat_keys::CATH => cath::validate(value)?,
            cat_keys::CATIF => catif::validate(value)?,
            cat_keys::CATALPN => catalpn::validate(value)?,
            cat_keys::CATGEOCOORD => {
                catgeocoord::validate(value, allow_unencrypted_catgeocoord, in_catif_template)?
            }
            cat_keys::CATGEOISO3166 => catgeoiso3166::validate(value)?,
            cat_keys::GEOHASH => geohash::validate(value, allow_precise_geohash)?,
            cat_keys::CATGEOALT => catgeoalt::validate(value)?,
            cat_keys::CATTPK => cattpk::validate(value)?,
            cat_keys::CATIFDATA => {
                // 4.7.3: issuers "MUST NOT" use catifdata "except in the
                // context of a catif claim": a catif template, or the
                // token a recipient issues in response to one.
                if !in_catif_template && !catif_response {
                    return Err(Error::malformed(
                        "catifdata",
                        "CTA-5007-B 4.7.3 allows it only in the context of a catif claim; \
                         set TokenBuilder::catif_response for a token issued in response to \
                         one",
                    ));
                }
                catifdata::validate(value, in_catif_template)?
            }
            cat_keys::CATPOR => {
                // 4.6.7: a referenced claim that's missing or isn't a
                // byte string makes the token not well-formed.
                if let Some(label) = catpor::validate(value)? {
                    let is_bytes = match label.as_int() {
                        Some(l) if l == i64::from(crate::constants::cwt_keys::CTI) => {
                            self.registered.cti.is_some()
                        }
                        _ => matches!(self.custom.get(&label), Some(CborValue::Bytes(_))),
                    };
                    if !is_bytes {
                        return Err(catpor::invalid(format!(
                            "the id refers to claim {label}, which the token doesn't hold as \
                             a byte string"
                        )));
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// draft-ietf-moq-c4m-02 §3: under MoQ, catreplay 1 means
    /// single-connection use, and such a token must carry cti and exp
    pub(crate) fn check_moqt_single_connection(&self) -> Result<(), Error> {
        use crate::constants::{cat_keys, replay_values};
        if matches!(
            self.custom.get(&MapKey::from(cat_keys::CATREPLAY)),
            Some(CborValue::Integer(v)) if *v == i64::from(replay_values::PROHIBITED)
        ) && (self.registered.cti.is_none() || self.registered.exp.is_none())
        {
            return Err(Error::malformed(
                "catreplay",
                "catreplay 1 (single connection) requires both cti and exp claims",
            ));
        }
        Ok(())
    }
}

/// A malformed registered claim, named as in the CWT registry
fn invalid(key: i32, reason: &str) -> Error {
    Error::InvalidRegisteredClaim(match cwt_keys::name(key) {
        Some(name) => format!("{name} {reason}"),
        None => format!("claim {key} {reason}"),
    })
}

/// What [`Claims::validate`] allows beyond the default, strict checks
#[derive(Clone, Copy, Default)]
pub(crate) struct ValidateOptions<'a> {
    /// Labels a `moqt` claim may be under, besides the default
    pub moqt_labels: &'a [i32],
    /// Labels a `moqt-reval` claim may be under; empty means the default
    pub moqt_reval_labels: &'a [i32],
    /// Accept full addresses and longer prefixes in `catnip`, as
    /// `TokenBuilder::allow_unencrypted_precise_catnip` does
    pub allow_precise_catnip: bool,
    /// Accept `catgeocoord` in an unencrypted token, as
    /// `TokenBuilder::allow_unencrypted_catgeocoord` does
    pub allow_unencrypted_catgeocoord: bool,
    /// Accept `geohash` members longer than 4 characters, as
    /// `TokenBuilder::allow_unencrypted_precise_geohash` does
    pub allow_precise_geohash: bool,
    /// The claims are a `catif` token template, whose `catifdata` can also
    /// hold replacers and claim sets
    pub in_catif_template: bool,
    /// The token is one a recipient issues in response to a `catif` claim,
    /// as `TokenBuilder::catif_response` says, so it may carry `catifdata`
    pub catif_response: bool,
}

fn text_claim(map: &ClaimsMap, key: i32) -> Result<Option<String>, Error> {
    match map.get(&MapKey::from(key)) {
        None => Ok(None),
        Some(CborValue::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid(key, "must be a text string")),
    }
}

/// A NumericDate (RFC 8392 §2): seconds since the Unix epoch. CTA-5007-B
/// allows integers and floats; floats round toward rejection (`nbf` up, `exp`
/// and `iat` down), and NaN or negative zero is invalid (CTA-5007-B §4.5).
fn numeric_date(map: &ClaimsMap, key: i32) -> Result<Option<u64>, Error> {
    match map.get(&MapKey::from(key)) {
        None => Ok(None),
        Some(CborValue::Integer(i)) => Ok(Some(clamp_numeric_date(*i))),
        Some(CborValue::Float(f)) if !f.is_finite() || (*f == 0.0 && f.is_sign_negative()) => {
            Err(invalid(key, "must not be NaN, infinite or negative zero"))
        }
        Some(CborValue::Float(f)) => Ok(Some(float_numeric_date(*f, key == keys::NBF, 0))),
        Some(_) => Err(invalid(key, "must be a NumericDate")),
    }
}

/// Encode a NumericDate as a CBOR integer. `CborValue::Integer` is an `i64`,
/// so a date above `i64::MAX` saturates rather than wrapping to a negative
/// value, which a decoder would read as before the epoch (an `nbf` of
/// `u64::MAX` would become valid at once). `i64::MAX` seconds is about 2.9e11
/// years, so the meaning is kept.
fn encode_numeric_date(value: u64) -> CborValue {
    CborValue::Integer(i64::try_from(value).unwrap_or(i64::MAX))
}

/// CTA-5007-B §4.5 allows negative NumericDates. Every check compares against
/// the current time, which is never before the epoch, so a negative value
/// behaves exactly like 0.
fn clamp_numeric_date(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod strict_decoding_tests {
    use super::keys;
    use crate::{Algorithm, CborValue, Error, Token, TokenBuilder, VerificationOptions};

    const KEY: &[u8] = b"strict-claims-key";

    /// MAC a token whose registered claim `key` carries `value` verbatim.
    ///
    /// Encoded by hand rather than with `TokenBuilder`, whose `sign` rejects
    /// a malformed registered claim.
    fn token_bytes_with(key: i32, value: CborValue) -> Vec<u8> {
        let mut map = super::ClaimsMap::new();
        map.insert(key.into(), value);
        let payload = crate::token::encode_map(&map).unwrap();
        // Protected header { 1 (alg): 5 (HS256) }
        crate::tests::build_mac0_token_bytes(&[0xa1, 0x01, 0x05], &payload, KEY)
    }

    /// Round-trip a built token through its wire encoding.
    fn decode(token: &Token) -> Token {
        Token::from_bytes(&token.to_bytes().unwrap()).unwrap()
    }

    fn rejects(key: i32, value: CborValue) -> bool {
        matches!(
            Token::from_bytes(&token_bytes_with(key, value)),
            Err(Error::InvalidRegisteredClaim(_))
        )
    }

    #[test]
    fn test_negative_numeric_dates_are_before_the_epoch() {
        let decode = |key| Token::from_bytes(&token_bytes_with(key, CborValue::Integer(-1)));
        // exp = -1 has passed: previously it was cast to a far-future time
        let expired = decode(keys::EXP).unwrap();
        assert_eq!(expired.expiration(), Some(0));
        assert!(matches!(
            expired.verify_claims(&VerificationOptions::new()),
            Err(Error::Expired)
        ));
        // nbf = -1 has been reached
        let started = decode(keys::NBF).unwrap();
        assert!(started.verify_claims(&VerificationOptions::new()).is_ok());
        assert!(decode(keys::IAT).is_ok());
    }

    #[test]
    fn test_non_integer_numeric_dates_are_rejected() {
        for key in [keys::EXP, keys::NBF, keys::IAT] {
            assert!(
                rejects(key, CborValue::Text("2000000000".into())),
                "key {key}"
            );
            assert!(rejects(key, CborValue::Bytes(vec![1])), "key {key}");
            assert!(rejects(key, CborValue::Null), "key {key}");
        }
    }

    #[test]
    fn test_text_claims_of_wrong_type_are_rejected() {
        for key in [keys::ISS, keys::SUB] {
            assert!(
                rejects(key, CborValue::Bytes(b"issuer".to_vec())),
                "key {key}"
            );
            assert!(rejects(key, CborValue::Integer(1)), "key {key}");
        }
        assert!(rejects(keys::AUD, CborValue::Bytes(b"aud".to_vec())));
        assert!(rejects(
            keys::AUD,
            CborValue::Array(vec![CborValue::Text("ok".into()), CborValue::Integer(1)])
        ));
        assert!(rejects(keys::CTI, CborValue::Integer(7)));
    }

    #[test]
    fn test_well_formed_claims_still_decode() {
        let token = Token::from_bytes(&token_bytes_with(
            keys::EXP,
            CborValue::Integer(4_000_000_000),
        ))
        .unwrap();
        assert_eq!(token.expiration(), Some(4_000_000_000));
        let token = Token::from_bytes(&token_bytes_with(
            keys::ISS,
            CborValue::Text("issuer".into()),
        ))
        .unwrap();
        assert_eq!(token.issuer(), Some("issuer"));
    }

    #[test]
    fn test_array_audience_is_matched_by_any_entry() {
        let token = Token::from_bytes(&token_bytes_with(
            keys::AUD,
            CborValue::Array(vec![
                CborValue::Text("relay-a".into()),
                CborValue::Text("relay-b".into()),
            ]),
        ))
        .unwrap();
        assert_eq!(
            token.audience(),
            Some(&crate::Audience::from(vec!["relay-a", "relay-b"]))
        );
        assert_eq!(token.audiences(), vec!["relay-a", "relay-b"]);

        let check =
            |aud: &str| token.verify_claims(&VerificationOptions::new().expected_audience(aud));
        assert!(check("relay-b").is_ok());
        // Previously an array aud was dropped, so any expected audience passed
        assert!(matches!(check("relay-c"), Err(Error::InvalidAudience)));
    }

    #[test]
    fn test_lenient_from_map_skips_malformed_claims() {
        let mut map = super::ClaimsMap::new();
        map.insert(keys::EXP.into(), CborValue::Integer(-1));
        map.insert(keys::ISS.into(), CborValue::Bytes(b"x".to_vec()));
        let claims = super::RegisteredClaims::from_map(&map);
        assert_eq!(claims.exp, Some(0));
        assert_eq!(claims.iss, None);
        assert!(super::RegisteredClaims::try_from_map(&map).is_err());
    }

    #[test]
    fn test_empty_array_audience_matches_nothing() {
        let token =
            Token::from_bytes(&token_bytes_with(keys::AUD, CborValue::Array(vec![]))).unwrap();
        assert!(token.audiences().is_empty());
        // A present but empty aud is not a missing one (RFC 7519 §4.1.3), and
        // no recipient can identify with it, so it's rejected either way
        assert!(matches!(
            token.verify_claims(&VerificationOptions::new().expected_audience("relay")),
            Err(Error::InvalidAudience)
        ));
        assert!(matches!(
            token.verify_claims(&VerificationOptions::new()),
            Err(Error::UnverifiedClaim(_))
        ));
    }

    #[test]
    fn test_built_token_array_audience_is_checked() {
        let token = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(
                keys::AUD,
                CborValue::Array(vec![
                    CborValue::Text("relay-a".into()),
                    CborValue::Text("relay-b".into()),
                ]),
            )
            .sign(KEY)
            .unwrap();
        assert_eq!(token.audiences(), vec!["relay-a", "relay-b"]);
        let check =
            |aud: &str| token.verify_claims(&VerificationOptions::new().expected_audience(aud));
        assert!(check("relay-a").is_ok());
        assert!(matches!(check("relay-c"), Err(Error::InvalidAudience)));
    }

    #[test]
    fn test_numeric_dates_above_i64_max_saturate_on_encode() {
        // A u64 date used to be cast to a negative i64, which decodes as
        // before the epoch: nbf = u64::MAX became valid at once
        let sign = |claims: super::RegisteredClaims| {
            TokenBuilder::new()
                .algorithm(Algorithm::HmacSha256)
                .registered_claims(claims)
                .sign(KEY)
                .unwrap()
        };
        let opts = VerificationOptions::new();

        let built = sign(super::RegisteredClaims::new().with_not_before(u64::MAX));
        assert_eq!(built.not_before(), Some(i64::MAX as u64));
        assert!(matches!(
            built.verify_claims(&opts),
            Err(Error::NotYetValid)
        ));
        let decoded = decode(&built);
        assert_eq!(decoded.not_before(), Some(i64::MAX as u64));
        assert!(matches!(
            decoded.verify_claims(&opts),
            Err(Error::NotYetValid)
        ));

        // exp = u64::MAX ("never expires") must not become expired
        let built = sign(super::RegisteredClaims::new().with_expiration(u64::MAX));
        assert!(built.verify_claims(&opts).is_ok());
        let decoded = decode(&built);
        assert_eq!(decoded.expiration(), Some(i64::MAX as u64));
        assert!(decoded.verify_claims(&opts).is_ok());

        let built = sign(super::RegisteredClaims::new().with_issued_at(u64::MAX));
        assert_eq!(decode(&built).issued_at(), Some(i64::MAX as u64));
    }

    #[test]
    fn test_custom_array_aud_overrides_registered_aud_on_built_token() {
        // `custom_cbor` wins over the typed setter in the signed payload, so
        // the built token must see the array aud too, not the text one
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .registered_claims(super::RegisteredClaims::new().with_audience("x"))
            .custom_cbor(
                keys::AUD,
                CborValue::Array(vec![CborValue::Text("a".into())]),
            )
            .sign(KEY)
            .unwrap();
        for token in [&built, &decode(&built)] {
            assert_eq!(token.audience(), Some(&crate::Audience::from(vec!["a"])));
            assert_eq!(token.audiences(), vec!["a"]);
            let check =
                |aud: &str| token.verify_claims(&VerificationOptions::new().expected_audience(aud));
            assert!(check("a").is_ok());
            assert!(matches!(check("x"), Err(Error::InvalidAudience)));
        }
        assert!(built
            .verify_with_key(crate::VerifyingKey::HmacSha256(KEY))
            .is_ok());
    }

    #[test]
    fn test_custom_text_aud_overrides_registered_aud_on_built_token() {
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .registered_claims(super::RegisteredClaims::new().with_audience("x"))
            .custom_cbor(keys::AUD, CborValue::Text("a".into()))
            .sign(KEY)
            .unwrap();
        for token in [&built, &decode(&built)] {
            assert_eq!(token.audience(), Some(&crate::Audience::One("a".into())));
            assert_eq!(token.audiences(), vec!["a"]);
            assert!(matches!(
                token.verify_claims(&VerificationOptions::new().expected_audience("x")),
                Err(Error::InvalidAudience)
            ));
        }
    }

    #[test]
    fn test_custom_negative_exp_on_built_token_is_expired() {
        let built = TokenBuilder::new()
            .algorithm(Algorithm::HmacSha256)
            .custom_cbor(keys::EXP, CborValue::Integer(-1))
            .sign(KEY)
            .unwrap();
        for token in [&built, &decode(&built)] {
            assert_eq!(token.expiration(), Some(0));
            assert!(matches!(
                token.verify_claims(&VerificationOptions::new()),
                Err(Error::Expired)
            ));
        }
    }

    #[test]
    fn test_sign_rejects_malformed_registered_claims() {
        let sign = |key, value| {
            TokenBuilder::new()
                .algorithm(Algorithm::HmacSha256)
                .custom_cbor(key, value)
                .sign(KEY)
        };
        assert!(matches!(
            sign(
                keys::AUD,
                CborValue::Array(vec![CborValue::Text("ok".into()), CborValue::Integer(1)])
            ),
            Err(Error::InvalidRegisteredClaim(_))
        ));
        assert!(matches!(
            sign(keys::CTI, CborValue::Text("id".into())),
            Err(Error::InvalidRegisteredClaim(_))
        ));
        assert!(matches!(
            sign(keys::EXP, CborValue::Text("2000000000".into())),
            Err(Error::InvalidRegisteredClaim(_))
        ));
    }
}
