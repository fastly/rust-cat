//! Input generation shared by the fuzz targets.
//!
//! Raw bytes rarely decode to a claim set of the right shape, so these
//! types let libFuzzer build CBOR values directly, with keys drawn mostly
//! from the labels the crate acts on: claim keys, URI components, match
//! types and the like. That keeps the fuzzer in the claim logic instead of
//! the CBOR decoder, which `decode_token` covers.

use arbitrary::{Arbitrary, Result, Unstructured};
use common_access_token::{CborValue, FingerprintType, MapKey};
use std::collections::BTreeMap;

/// Integers the claim parsers give meaning to, as map keys and values
const INTERESTING_INTS: &[i64] = &[
    -66000,
    -65538,
    -65537,
    -2,
    -1,
    0,
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    52,
    54,
    61,
    100,
    200,
    279,
    282,
    307,
    308,
    309,
    310,
    311,
    312,
    313,
    314,
    315,
    316,
    317,
    318,
    319,
    320,
    321,
    322,
    323,
    401,
    599,
    600,
    64512,
    4_294_967_295,
    i64::MAX,
    i64::MIN,
];

/// Strings the claim parsers give meaning to
const INTERESTING_TEXT: &[&str] = &[
    "",
    "a",
    "/",
    "GET",
    "HEAD",
    "h2",
    "US",
    "US-CA",
    "9q8y",
    "Location",
    "x-a",
    "^/a$",
    "^[[:digit:]]+$",
    "(a)",
    "a{1,2}",
    "example.com",
    "https://example.com/a/b.c?d=e",
    "192.0.2.1",
    "CTA-Common-Access-Token",
];

/// CBOR tags the claim parsers give meaning to
const INTERESTING_TAGS: &[u64] = &[1, 17, 18, 24, 41, 52, 54, 61, 279];

fn int(u: &mut Unstructured<'_>) -> Result<i64> {
    if u.ratio(3, 4)? {
        Ok(*u.choose(INTERESTING_INTS)?)
    } else {
        u.arbitrary()
    }
}

fn text(u: &mut Unstructured<'_>) -> Result<String> {
    if u.ratio(2, 3)? {
        Ok(u.choose(INTERESTING_TEXT)?.to_string())
    } else {
        Ok(String::arbitrary(u)?)
    }
}

/// A map key: mostly an interesting integer, sometimes text or an array
pub fn map_key(u: &mut Unstructured<'_>) -> Result<MapKey> {
    Ok(match u.int_in_range(0..=9)? {
        0..=6 => MapKey::Int(int(u)?),
        7 | 8 => MapKey::Text(text(u)?),
        _ => MapKey::Array(
            (0..u.int_in_range(0..=2)?)
                .map(|_| int(u).map(MapKey::Int))
                .collect::<Result<_>>()?,
        ),
    })
}

/// A CBOR value nested at most `depth` deep
pub fn value(u: &mut Unstructured<'_>, depth: u32) -> Result<CborValue> {
    let leaf = depth == 0 || u.is_empty();
    Ok(match u.int_in_range(0..=if leaf { 6 } else { 9 })? {
        0 => CborValue::Integer(int(u)?),
        1 => CborValue::Text(text(u)?),
        2 => CborValue::Bytes(Vec::<u8>::arbitrary(u)?),
        3 => CborValue::Float(f64::arbitrary(u)?),
        4 => CborValue::Bool(bool::arbitrary(u)?),
        5 => CborValue::Null,
        6 => CborValue::Integer(u.int_in_range(-2..=600)?),
        7 => CborValue::Array(
            (0..u.int_in_range(0..=4)?)
                .map(|_| value(u, depth - 1))
                .collect::<Result<_>>()?,
        ),
        8 => CborValue::Map(
            (0..u.int_in_range(0..=4)?)
                .map(|_| Ok((map_key(u)?, value(u, depth - 1)?)))
                .collect::<Result<_>>()?,
        ),
        _ => CborValue::Tag(*u.choose(INTERESTING_TAGS)?, Box::new(value(u, depth - 1)?)),
    })
}

/// Claim keys the crate reads: the CAT claims, `cnf`, and the provisional
/// MoQ and `catnetprint` labels
pub const CLAIM_KEYS: &[i32] = &[
    8, 282, 308, 309, 310, 311, 312, 313, 314, 315, 316, 317, 318, 319, 320, 321, 322, 323, -65537,
    -65538, -66000,
];

/// Two P-256 public keys, as DER SubjectPublicKeyInfo, for `cattpk` claims
/// and the client certificate chains they're checked against
pub const SPKIS: &[&[u8]] = &[
    &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xc8, 0xe0, 0x26,
        0xbc, 0xf2, 0xac, 0x2e, 0xf5, 0x81, 0xb8, 0x5b, 0xbb, 0xa2, 0xe4, 0xcc, 0x73, 0xf0, 0x72,
        0x01, 0x76, 0xf4, 0x11, 0xe3, 0x43, 0x75, 0x51, 0x8a, 0x36, 0xc4, 0x79, 0x4b, 0x4d, 0x65,
        0x34, 0xe6, 0xdf, 0x2d, 0xe4, 0xc4, 0xea, 0x57, 0x22, 0xe3, 0x29, 0xd0, 0x7a, 0x95, 0x81,
        0x39, 0x32, 0x15, 0x08, 0x57, 0xdf, 0x88, 0x3a, 0x26, 0x38, 0x62, 0xec, 0x9c, 0xb7, 0x39,
        0xda,
    ],
    &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x01, 0xaf, 0x9f,
        0xdd, 0xa2, 0x63, 0x8a, 0xe3, 0xbe, 0xa8, 0x89, 0x50, 0x54, 0xca, 0xa8, 0x4f, 0x27, 0xb7,
        0xb1, 0x5e, 0x4b, 0x14, 0xe3, 0x38, 0x73, 0xf4, 0x20, 0xc5, 0x4f, 0x07, 0x32, 0xde, 0x56,
        0x4b, 0x7a, 0x33, 0x58, 0xed, 0x9c, 0xd7, 0x44, 0xbb, 0xd5, 0xe1, 0xea, 0x01, 0x72, 0x6a,
        0xfe, 0x6a, 0xe6, 0x79, 0x03, 0xff, 0x42, 0x08, 0x3f, 0x5d, 0x65, 0xb1, 0x31, 0xae, 0xef,
        0x37,
    ],
];

/// A key for `cattpk`: mostly one of [`SPKIS`], sometimes one cut short or
/// arbitrary bytes
pub fn spki(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    let key = u.choose(SPKIS)?;
    Ok(match u.int_in_range(0..=5)? {
        0 => key[..u.choose_index(key.len())?].to_vec(),
        1 => Vec::<u8>::arbitrary(u)?,
        _ => key.to_vec(),
    })
}

/// Coordinates, altitudes and radii the geo claims give meaning to:
/// range ends, either side of them, and values that aren't finite
const INTERESTING_FLOATS: &[f64] = &[
    0.0,
    -0.0,
    1.0,
    51.5,
    -37.6,
    89.999,
    90.0,
    90.0001,
    -90.0,
    179.9999,
    180.0,
    180.0001,
    -180.0,
    360.0,
    1e7,
    20_003_931.46,
    f64::NAN,
    f64::INFINITY,
    f64::NEG_INFINITY,
];

/// A number for a geo claim or the client's location: mostly an
/// interesting float, sometimes an integer or an arbitrary float
pub fn number(u: &mut Unstructured<'_>) -> Result<f64> {
    Ok(match u.int_in_range(0..=5)? {
        0..=3 => *u.choose(INTERESTING_FLOATS)?,
        4 => f64::from(u.int_in_range(-200..=200)?),
        _ => f64::arbitrary(u)?,
    })
}

fn number_value(u: &mut Unstructured<'_>) -> Result<CborValue> {
    let n = number(u)?;
    // Integers too, as an encoder may send a whole number
    Ok(
        if n.fract() == 0.0 && n.abs() < 1e15 && bool::arbitrary(u)? {
            CborValue::Integer(n as i64)
        } else {
            CborValue::Float(n)
        },
    )
}

/// Fingerprint types and values for `catnetprint` claims and the client's
/// fingerprints, so the two often meet: a few types, and values that differ
/// only in case
const FINGERPRINT_TYPES: &[FingerprintType] = &[
    FingerprintType::JA3,
    FingerprintType::JA4,
    FingerprintType::JA4H,
];
const FINGERPRINT_VALUES: &[&str] = &[
    "t13d1516h2_8daaf6152771_b186095e22b6",
    "T13D1516H2_8DAAF6152771_B186095E22B6",
    "e7d705a3286e19ea42f587b344ee6865",
    "",
];

/// A fingerprint: mostly one of [`FINGERPRINT_TYPES`] with one of
/// [`FINGERPRINT_VALUES`], sometimes any type or an arbitrary value
pub fn fingerprint(u: &mut Unstructured<'_>) -> Result<(FingerprintType, String)> {
    let kind = if u.ratio(7, 8)? {
        *u.choose(FINGERPRINT_TYPES)?
    } else {
        FingerprintType::from_i64(u.int_in_range(0..=12)?).expect("types 0-12 exist")
    };
    let value = if u.ratio(7, 8)? {
        u.choose(FINGERPRINT_VALUES)?.to_string()
    } else {
        String::arbitrary(u)?
    };
    Ok((kind, value))
}

/// A geohash for the `geohash` claim: mostly one holding a location made of
/// [`INTERESTING_FLOATS`] (the corners of the world, the cells around the
/// origin, (51.5, 0), (-37.6, 0) and (-37.6, 180)), sometimes a random one
/// of up to 20 characters, past the 18 a location is encoded to; in either
/// case, sometimes in upper case
fn geohash(u: &mut Unstructured<'_>) -> Result<String> {
    const ALPHABET: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";
    let hash = if u.ratio(2, 3)? {
        u.choose(&[
            "s", "s0", "s000", "7zzz", "kp", "eb", "zzzz", "0000", "bpbp", "pbpb", "u10h", "rcrf",
            "k124", "9q8y", "x", "8",
        ])?
        .to_string()
    } else {
        (0..u.int_in_range(1..=20)?)
            .map(|_| u.choose(ALPHABET).map(|&b| char::from(b)))
            .collect::<Result<_>>()?
    };
    Ok(if u.ratio(1, 8)? {
        hash.to_ascii_uppercase()
    } else {
        hash
    })
}

/// A value for claim `key`: for claims whose shape random values rarely hit,
/// mostly that shape
fn claim_value(u: &mut Unstructured<'_>, key: i32) -> Result<CborValue> {
    if u.ratio(1, 3)? {
        return value(u, 4);
    }
    Ok(match key {
        // catgeocoord: [ + [latitude, longitude, radius] ]
        317 => CborValue::Array(
            (0..u.int_in_range(0..=3)?)
                .map(|_| {
                    let len = if u.ratio(7, 8)? {
                        3
                    } else {
                        u.int_in_range(0..=4)?
                    };
                    (0..len)
                        .map(|_| number_value(u))
                        .collect::<Result<_>>()
                        .map(CborValue::Array)
                })
                .collect::<Result<_>>()?,
        ),
        // catgeoalt: [altitude, deviation]
        318 => CborValue::Array(
            (0..if u.ratio(7, 8)? {
                2
            } else {
                u.int_in_range(0..=3)?
            })
                .map(|_| number_value(u))
                .collect::<Result<_>>()?,
        ),
        // geohash: tstr / [ * tstr ]
        282 => {
            if u.ratio(1, 4)? {
                CborValue::Text(geohash(u)?)
            } else {
                CborValue::Array(
                    (0..u.int_in_range(0..=3)?)
                        .map(|_| geohash(u).map(CborValue::Text))
                        .collect::<Result<_>>()?,
                )
            }
        }
        // cattpk: an SPKI
        319 => CborValue::Bytes(spki(u)?),
        // catnetprint: { 0: type, 1: value }, sometimes of a type the crate
        // doesn't know
        -66000 => {
            let (kind, value) = fingerprint(u)?;
            let kind = if u.ratio(1, 8)? {
                i64::arbitrary(u)?
            } else {
                kind as i64
            };
            CborValue::Map(BTreeMap::from([
                (MapKey::from(0), CborValue::Integer(kind)),
                (MapKey::from(1), CborValue::Text(value)),
            ]))
        }
        _ => value(u, 4)?,
    })
}

/// A claim set: claims under the keys the crate reads, with values of any
/// shape
pub fn claims(u: &mut Unstructured<'_>) -> Result<Vec<(i32, CborValue)>> {
    (0..u.int_in_range(0..=4)?)
        .map(|_| {
            let key = *u.choose(CLAIM_KEYS)?;
            Ok((key, claim_value(u, key)?))
        })
        .collect()
}
