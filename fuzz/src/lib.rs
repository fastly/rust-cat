//! Input generation shared by the fuzz targets.
//!
//! Raw bytes rarely decode to a claim set of the right shape, so these
//! types let libFuzzer build CBOR values directly, with keys drawn mostly
//! from the labels the crate acts on: claim keys, URI components, match
//! types and the like. That keeps the fuzzer in the claim logic instead of
//! the CBOR decoder, which `decode_token` covers.

use arbitrary::{Arbitrary, Result, Unstructured};
use common_access_token::{CborValue, MapKey};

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

/// A claim set: claims under the keys the crate reads, with values of any
/// shape
pub fn claims(u: &mut Unstructured<'_>) -> Result<Vec<(i32, CborValue)>> {
    (0..u.int_in_range(0..=4)?)
        .map(|_| Ok((*u.choose(CLAIM_KEYS)?, value(u, 4)?)))
        .collect()
}
