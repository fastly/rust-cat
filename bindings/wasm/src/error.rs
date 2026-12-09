//! Errors thrown to JavaScript.
//!
//! Library errors become an `Error` named `"CatError"` with a stable `code`
//! (the Rust variant name, listed in the `CatErrorCode` TypeScript type), a
//! `category` (the Rust `ErrorCategory`, listed in `CatErrorCategory`) and,
//! for `MalformedClaim`, a `claim` naming the malformed claim. Bad
//! arguments, such as a misspelled option or a value CBOR can't hold, are
//! thrown as a plain `TypeError`.

use common_access_token::{Error, ErrorCategory};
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
        Error::MalformedClaim { .. } => "MalformedClaim",
        Error::InvalidUriClaim(_) => "InvalidUriClaim",
        Error::InvalidHeaderClaim(_) => "InvalidHeaderClaim",
        Error::InvalidAlpnClaim(_) => "InvalidAlpnClaim",
        Error::InvalidTlsKeyClaim(_) => "InvalidTlsKeyClaim",
        Error::InvalidGeoClaim(_) => "InvalidGeoClaim",
        Error::InvalidMethodClaim(_) => "InvalidMethodClaim",
        Error::ReplayViolation(_) => "ReplayViolation",
        Error::InvalidNetworkFingerprintClaim(_) => "InvalidNetworkFingerprintClaim",
        Error::MoqtNotAuthorized(_) => "MoqtNotAuthorized",
        Error::MoqtRevalidationUnsupported(_) => "MoqtRevalidationUnsupported",
        Error::MoqtDpopRequired(_) => "MoqtDpopRequired",
        Error::UnverifiedClaim(_) => "UnverifiedClaim",
        Error::UnsupportedVersion(_) => "UnsupportedVersion",
        Error::InvalidNetworkClaim(_) => "InvalidNetworkClaim",
        _ => "Other",
    }
}

/// The `category` for a library error. New categories (the enum is
/// `#[non_exhaustive]`) map to `"Unauthorized"`, which refuses the request,
/// until they're added here and to `CatErrorCategory` in lib.rs.
pub fn category(error: &Error) -> &'static str {
    match error.category() {
        ErrorCategory::Malformed => "Malformed",
        ErrorCategory::Untrusted => "Untrusted",
        ErrorCategory::Unauthorized => "Unauthorized",
        ErrorCategory::Expired => "Expired",
        ErrorCategory::NotYetValid => "NotYetValid",
        ErrorCategory::Unverifiable => "Unverifiable",
        ErrorCategory::Recipient => "Recipient",
        _ => "Unauthorized",
    }
}

/// Converts a library error into a JavaScript `CatError`, or a `TypeError`
/// for contradictory verify options, which are bad arguments rather than a
/// problem with the token.
pub fn cat_error(error: Error) -> JsValue {
    if let Error::InvalidOptions(message) = &error {
        return type_error(&format!("options: {}", js_names(message)));
    }
    let js = js_sys::Error::new(&js_names(&error.to_string()));
    js.set_name("CatError");
    // Setting a property on a fresh Error object can't fail.
    let _ = Reflect::set(&js, &"code".into(), &code(&error).into());
    let _ = Reflect::set(&js, &"category".into(), &category(&error).into());
    if let Error::MalformedClaim { claim, .. } = &error {
        let _ = Reflect::set(&js, &"claim".into(), &claim.into());
    }
    js.into()
}

/// Rewrites the Rust option names that the core's error messages mention to
/// the names JavaScript callers use, so a message tells them what to pass.
fn js_names(message: &str) -> String {
    const NAMES: [(&str, &str); 30] = [
        // Longest first, so the combined forms win.
        (
            "VerificationOptions::allow_unencrypted_catgeocoord",
            "allowUnencryptedCatgeocoord",
        ),
        (
            "TokenBuilder::allow_unencrypted_catgeocoord",
            "allowUnencryptedCatgeocoord",
        ),
        ("tls_alpn, tls_alpn_unknown or not_over_tls", "alpn"),
        ("VerificationOptions::max_regexes", "maxRegexes"),
        // The flags the refuse_unchecked_claims message names are options
        // a JavaScript caller passes rather than sets.
        (
            "(refuse_unchecked_claims); set it",
            "(refuseUncheckedClaims); pass it",
        ),
        ("refuse_unchecked_claims", "refuseUncheckedClaims"),
        ("verify_catreplay isn't set", "no tokenSeenBefore was given"),
        ("verify_moqt isn't set", "no moqt was given"),
        ("verify_moqt", "moqt"),
        ("DEFAULT_MAX_REGEXES", "the default maxRegexes"),
        ("fingerprint_type and fingerprint_value", "fingerprint"),
        ("client_fingerprints", "clientFingerprints"),
        ("client_ip or client_asn", "clientIp or clientAsn"),
        (
            "skip_audience_check and expected audiences",
            "skipAudienceCheck and audience",
        ),
        (
            "set verify_catreplay and token_seen_before",
            "pass tokenSeenBefore",
        ),
        ("verify_catreplay", "tokenSeenBefore"),
        ("token_seen_before", "tokenSeenBefore"),
        ("not_relevant", "notRelevant"),
        ("supported_claims", "supportedClaims"),
        ("dpop_verified", "dpopVerified"),
        ("http_method", "method"),
        ("request_headers", "headers"),
        ("client_country", "clientCountry"),
        ("client_region", "clientRegion"),
        ("client_geohash", "clientGeohash"),
        ("client_certificate_keys", "clientCertificateKeys"),
        ("client_location", "clientLocation"),
        ("client_altitude", "clientAltitude"),
        ("client_ip", "clientIp"),
        ("client_asn", "clientAsn"),
    ];
    let mut message = message.to_string();
    for (rust, js) in NAMES {
        message = message.replace(rust, js);
    }
    message
}

#[cfg(test)]
mod tests {
    use super::js_names;

    #[test]
    fn option_names_are_rewritten_for_javascript() {
        assert_eq!(
            js_names("not_relevant lists catnip, but its client_ip or client_asn was given"),
            "notRelevant lists catnip, but its clientIp or clientAsn was given"
        );
        assert_eq!(
            js_names("no fingerprint_type and fingerprint_value was given"),
            "no fingerprint was given"
        );
        assert_eq!(
            js_names(
                "no client_fingerprints (or fingerprint_type and fingerprint_value) was given"
            ),
            "no clientFingerprints (or fingerprint) was given"
        );
        assert_eq!(
            js_names("cnf: no verified proof of possession (dpop_verified) was given"),
            "cnf: no verified proof of possession (dpopVerified) was given"
        );
        assert_eq!(
            js_names("set verify_catreplay and token_seen_before (seen on another connection)"),
            "pass tokenSeenBefore (seen on another connection)"
        );
        assert_eq!(js_names("no http_method was given"), "no method was given");
        assert_eq!(
            js_names(
                "more than the 2 this verification accepts (VerificationOptions::max_regexes)"
            ),
            "more than the 2 this verification accepts (maxRegexes)"
        );
        assert_eq!(
            js_names("client_certificate_keys: key 1 isn't a DER SubjectPublicKeyInfo"),
            "clientCertificateKeys: key 1 isn't a DER SubjectPublicKeyInfo"
        );
        assert_eq!(
            js_names("client_location: (91, 0) isn't a latitude from -90 to 90"),
            "clientLocation: (91, 0) isn't a latitude from -90 to 90"
        );
        assert_eq!(
            js_names(
                "catalpn: the token restricts the TLS ALPN, but no tls_alpn, tls_alpn_unknown or \
                 not_over_tls was given (refuse_unchecked_claims); pass it, list the claim in \
                 supported_claims"
            ),
            "catalpn: the token restricts the TLS ALPN, but no alpn was given \
             (refuseUncheckedClaims); pass it, list the claim in supportedClaims"
        );
        assert_eq!(
            js_names(
                "moqt: the token restricts MoQ actions, but verify_moqt isn't set \
                 (refuse_unchecked_claims); set it, or list the claim in not_relevant"
            ),
            "moqt: the token restricts MoQ actions, but no moqt was given \
             (refuseUncheckedClaims); pass it, or list the claim in notRelevant"
        );
        assert_eq!(
            js_names("catreplay: the token restricts its reuse, but verify_catreplay isn't set"),
            "catreplay: the token restricts its reuse, but no tokenSeenBefore was given"
        );
        assert_eq!(
            js_names("not_relevant lists moqt, but verify_moqt is set"),
            "notRelevant lists moqt, but moqt is set"
        );
        assert_eq!(js_names("no uri was given"), "no uri was given");
    }
}
