//! Errors thrown to JavaScript.
//!
//! Library errors become an `Error` named `"CatError"` with a stable `code`
//! (the Rust variant name, listed in the `CatErrorCode` TypeScript type). Bad
//! arguments, such as a misspelled option or a value CBOR can't hold, are
//! thrown as a plain `TypeError`.

use common_access_token::Error;
use js_sys::Reflect;
use wasm_bindgen::JsValue;

pub type Result<T> = std::result::Result<T, JsValue>;

pub fn type_error(message: &str) -> JsValue {
    js_sys::TypeError::new(message).into()
}

/// The `code` for a library error. New variants (the enum is
/// `#[non_exhaustive]`) map to `"Other"` until they're added here and to
/// `CatErrorCode` in lib.rs.
pub fn code(error: &Error) -> &'static str {
    match error {
        Error::CborEncode(_) | Error::CborEncodeInfallible(_) => "CborEncode",
        Error::CborDecode(_) => "CborDecode",
        Error::InvalidFormat(_) => "InvalidFormat",
        Error::InvalidAlgorithm(_) => "InvalidAlgorithm",
        Error::UnsupportedCriticalHeader(_) => "UnsupportedCriticalHeader",
        Error::InvalidKey(_) => "InvalidKey",
        Error::SignatureVerification => "SignatureVerification",
        Error::MissingClaim(_) => "MissingClaim",
        Error::Expired => "Expired",
        Error::NotYetValid => "NotYetValid",
        Error::InvalidIssuer => "InvalidIssuer",
        Error::InvalidAudience => "InvalidAudience",
        Error::InvalidClaimValue(_) => "InvalidClaimValue",
        Error::InvalidRegisteredClaim(_) => "InvalidRegisteredClaim",
        Error::InvalidUriClaim(_) => "InvalidUriClaim",
        Error::InvalidMethodClaim(_) => "InvalidMethodClaim",
        Error::InvalidRenewalClaim(_) => "InvalidRenewalClaim",
        Error::ReplayViolation(_) => "ReplayViolation",
        Error::InvalidNetworkFingerprintClaim(_) => "InvalidNetworkFingerprintClaim",
        Error::InvalidMoqtClaim(_) => "InvalidMoqtClaim",
        Error::MoqtNotAuthorized(_) => "MoqtNotAuthorized",
        Error::MoqtRevalidationUnsupported(_) => "MoqtRevalidationUnsupported",
        Error::MoqtDpopRequired(_) => "MoqtDpopRequired",
        Error::UnverifiedClaim(_) => "UnverifiedClaim",
        Error::UnsupportedVersion(_) => "UnsupportedVersion",
        Error::InvalidNetworkClaim(_) => "InvalidNetworkClaim",
        _ => "Other",
    }
}

/// Converts a library error into a JavaScript `CatError`, or a `TypeError`
/// for contradictory verify options, which are bad arguments rather than a
/// problem with the token.
pub fn cat_error(error: Error) -> JsValue {
    if let Error::InvalidOptions(message) = &error {
        return type_error(&format!("options: {message}"));
    }
    let js = js_sys::Error::new(&error.to_string());
    js.set_name("CatError");
    // Setting a property on a fresh Error object can't fail.
    let _ = Reflect::set(&js, &"code".into(), &code(&error).into());
    js.into()
}
