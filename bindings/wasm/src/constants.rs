//! Claim labels and claim-value codes, exported to JavaScript as enums.
//!
//! wasm-bindgen needs literal discriminants, so the values are repeated here;
//! the test at the bottom checks each one against the core crate.

use wasm_bindgen::prelude::*;

/// Claim labels: the CWT registered claims, the CAT claims and the MoQ claims.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimKey {
    Iss = 1,
    Sub = 2,
    Aud = 3,
    Exp = 4,
    Nbf = 5,
    Iat = 6,
    Cti = 7,
    Cnf = 8,
    /// geohash (CTA-5009, used by CTA-5007-B 4.6.16)
    Geohash = 282,
    Catreplay = 308,
    Catpor = 309,
    Catv = 310,
    Catnip = 311,
    Catu = 312,
    Catm = 313,
    Catalpn = 314,
    Cath = 315,
    Catgeoiso3166 = 316,
    Catgeocoord = 317,
    Catgeoalt = 318,
    Cattpk = 319,
    Catifdata = 320,
    Catdpop = 321,
    Catif = 322,
    Catr = 323,
    /// Provisional: not IANA-assigned. A private-use key until `catnetprint`
    /// is registered.
    Catnetprint = -66000,
    /// Provisional: not IANA-assigned. The private-use placeholder from
    /// draft-ietf-moq-c4m-02's test vectors.
    Moqt = -65537,
    /// Provisional: not IANA-assigned. The private-use placeholder from
    /// draft-ietf-moq-c4m-02's test vectors.
    MoqtReval = -65538,
}

/// MoQ Transport actions in a `moqt` claim (draft-ietf-moq-c4m-02).
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoqtAction {
    Setup = 1,
    PublishNamespace = 2,
    SubscribeNamespace = 3,
    Subscribe = 4,
    RequestUpdate = 5,
    Publish = 6,
    Fetch = 7,
    TrackStatus = 8,
    SubscribeTracks = 9,
}

/// URI component keys inside a catu claim.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriComponent {
    Scheme = 0,
    Host = 1,
    Port = 2,
    Path = 3,
    Query = 4,
    ParentPath = 5,
    Filename = 6,
    Stem = 7,
    Extension = 8,
}

/// Match types for a catu URI component.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchType {
    Exact = 0,
    Prefix = 1,
    Suffix = 2,
    Contains = 3,
    Regex = 4,
    Sha256 = -1,
    Sha512_256 = -2,
}

/// catreplay claim values.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayValue {
    Permitted = 0,
    Prohibited = 1,
    ReuseDetection = 2,
}

/// catr renewal types.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewalType {
    Automatic = 0,
    Cookie = 1,
    Header = 2,
    Redirect = 3,
}

/// catr parameter keys.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewalParam {
    Type = 0,
    ExpAdd = 1,
    Deadline = 2,
    CookieName = 3,
    HeaderName = 4,
    CookieParams = 5,
    HeaderParams = 6,
    StatusCode = 7,
}

/// catnetprint parameter keys.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetprintParam {
    FingerprintType = 0,
    FingerprintValue = 1,
}

/// Network fingerprint types for catnetprint.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[cfg(test)]
mod tests {
    use super::*;
    use common_access_token as cat;
    use common_access_token::{
        cat_keys, cwt_keys, match_types, moqt_actions, moqt_keys, netprint_params, renewal_params,
        renewal_types, replay_values, uri_components,
    };

    #[test]
    fn claim_keys_match_core() {
        let pairs = [
            (ClaimKey::Iss, cwt_keys::ISS),
            (ClaimKey::Sub, cwt_keys::SUB),
            (ClaimKey::Aud, cwt_keys::AUD),
            (ClaimKey::Exp, cwt_keys::EXP),
            (ClaimKey::Nbf, cwt_keys::NBF),
            (ClaimKey::Iat, cwt_keys::IAT),
            (ClaimKey::Cti, cwt_keys::CTI),
            (ClaimKey::Cnf, cwt_keys::CNF),
            (ClaimKey::Geohash, cat_keys::GEOHASH),
            (ClaimKey::Catreplay, cat_keys::CATREPLAY),
            (ClaimKey::Catpor, cat_keys::CATPOR),
            (ClaimKey::Catv, cat_keys::CATV),
            (ClaimKey::Catnip, cat_keys::CATNIP),
            (ClaimKey::Catu, cat_keys::CATU),
            (ClaimKey::Catm, cat_keys::CATM),
            (ClaimKey::Catalpn, cat_keys::CATALPN),
            (ClaimKey::Cath, cat_keys::CATH),
            (ClaimKey::Catgeoiso3166, cat_keys::CATGEOISO3166),
            (ClaimKey::Catgeocoord, cat_keys::CATGEOCOORD),
            (ClaimKey::Catgeoalt, cat_keys::CATGEOALT),
            (ClaimKey::Cattpk, cat_keys::CATTPK),
            (ClaimKey::Catifdata, cat_keys::CATIFDATA),
            (ClaimKey::Catdpop, cat_keys::CATDPOP),
            (ClaimKey::Catif, cat_keys::CATIF),
            (ClaimKey::Catr, cat_keys::CATR),
            (ClaimKey::Catnetprint, cat_keys::CATNETPRINT),
            (ClaimKey::Moqt, moqt_keys::MOQT),
            (ClaimKey::MoqtReval, moqt_keys::MOQT_REVAL),
        ];
        for (js, core) in pairs {
            assert_eq!(js as i32, core, "{js:?}");
        }
    }

    #[test]
    fn value_codes_match_core() {
        let pairs = [
            (UriComponent::Scheme as i32, uri_components::SCHEME),
            (UriComponent::Host as i32, uri_components::HOST),
            (UriComponent::Port as i32, uri_components::PORT),
            (UriComponent::Path as i32, uri_components::PATH),
            (UriComponent::Query as i32, uri_components::QUERY),
            (UriComponent::ParentPath as i32, uri_components::PARENT_PATH),
            (UriComponent::Filename as i32, uri_components::FILENAME),
            (UriComponent::Stem as i32, uri_components::STEM),
            (UriComponent::Extension as i32, uri_components::EXTENSION),
            (MatchType::Exact as i32, match_types::EXACT),
            (MatchType::Prefix as i32, match_types::PREFIX),
            (MatchType::Suffix as i32, match_types::SUFFIX),
            (MatchType::Contains as i32, match_types::CONTAINS),
            (MatchType::Regex as i32, match_types::REGEX),
            (MatchType::Sha256 as i32, match_types::SHA256),
            (MatchType::Sha512_256 as i32, match_types::SHA512_256),
            (ReplayValue::Permitted as i32, replay_values::PERMITTED),
            (ReplayValue::Prohibited as i32, replay_values::PROHIBITED),
            (
                ReplayValue::ReuseDetection as i32,
                replay_values::REUSE_DETECTION,
            ),
            (RenewalType::Automatic as i32, renewal_types::AUTOMATIC),
            (RenewalType::Cookie as i32, renewal_types::COOKIE),
            (RenewalType::Header as i32, renewal_types::HEADER),
            (RenewalType::Redirect as i32, renewal_types::REDIRECT),
            (RenewalParam::Type as i32, renewal_params::TYPE),
            (RenewalParam::ExpAdd as i32, renewal_params::EXPADD),
            (RenewalParam::Deadline as i32, renewal_params::DEADLINE),
            (RenewalParam::CookieName as i32, renewal_params::COOKIE_NAME),
            (RenewalParam::HeaderName as i32, renewal_params::HEADER_NAME),
            (
                RenewalParam::CookieParams as i32,
                renewal_params::COOKIE_PARAMS,
            ),
            (
                RenewalParam::HeaderParams as i32,
                renewal_params::HEADER_PARAMS,
            ),
            (RenewalParam::StatusCode as i32, renewal_params::STATUS_CODE),
            (
                NetprintParam::FingerprintType as i32,
                netprint_params::FINGERPRINT_TYPE,
            ),
            (
                NetprintParam::FingerprintValue as i32,
                netprint_params::FINGERPRINT_VALUE,
            ),
        ];
        for (i, (js, core)) in pairs.into_iter().enumerate() {
            assert_eq!(js, core, "pair {i}");
        }
    }

    #[test]
    fn moqt_actions_match_core() {
        let pairs = [
            (MoqtAction::Setup, moqt_actions::SETUP),
            (
                MoqtAction::PublishNamespace,
                moqt_actions::PUBLISH_NAMESPACE,
            ),
            (
                MoqtAction::SubscribeNamespace,
                moqt_actions::SUBSCRIBE_NAMESPACE,
            ),
            (MoqtAction::Subscribe, moqt_actions::SUBSCRIBE),
            (MoqtAction::RequestUpdate, moqt_actions::REQUEST_UPDATE),
            (MoqtAction::Publish, moqt_actions::PUBLISH),
            (MoqtAction::Fetch, moqt_actions::FETCH),
            (MoqtAction::TrackStatus, moqt_actions::TRACK_STATUS),
            (MoqtAction::SubscribeTracks, moqt_actions::SUBSCRIBE_TRACKS),
        ];
        for (js, core) in pairs {
            assert_eq!(js as i64, core, "{js:?}");
            assert!(cat::MoqtAction::from_code(core).is_some(), "{js:?}");
        }
        assert!(
            cat::MoqtAction::from_code(10).is_none(),
            "core added an action"
        );
    }

    #[test]
    fn fingerprint_types_match_core() {
        for code in 0..=12i64 {
            let core = cat::FingerprintType::from_i64(code).expect("core knows 0..=12");
            assert_eq!(core as i64, code);
        }
        assert!(
            cat::FingerprintType::from_i64(13).is_none(),
            "core added a type"
        );
        assert_eq!(FingerprintType::JA4D6 as i64, 12);
    }
}
