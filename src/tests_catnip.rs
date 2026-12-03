//! CATNIP verification (CTA-5007-B 4.6.9): the client must be in one of the
//! listed IP prefixes or ASNs, and the claim must use only the forms the spec
//! allows in an unencrypted token.

use std::net::IpAddr;

use crate::cat_claims::catnip::{self, NetworkIdentifier};
use crate::VerificationOptions;
use crate::{cat_keys, header::Algorithm, token::TokenBuilder, CborValue, Error, Token};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn prefix(addr: &str, len: u8) -> NetworkIdentifier {
    NetworkIdentifier::prefix(ip(addr), len).unwrap()
}

fn with_catnip(entries: Vec<CborValue>) -> Token {
    let built = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_array(cat_keys::CATNIP, entries)
        .sign(KEY)
        .unwrap();
    Token::from_bytes(&built.to_bytes().unwrap()).unwrap()
}

fn networks(ids: &[NetworkIdentifier]) -> Token {
    with_catnip(catnip::from_identifiers(ids).unwrap())
}

fn check() -> VerificationOptions {
    VerificationOptions::new().verify_catnip(true)
}

#[test]
fn a_client_in_a_listed_network_is_accepted() {
    let token = networks(&[
        prefix("203.0.113.0", 24),
        prefix("10.0.0.0", 8),
        prefix("2001:db8:1200::", 40),
        NetworkIdentifier::Asn(64512),
    ]);
    for client in [
        "203.0.113.7",
        "10.200.0.1",
        "2001:db8:12ab::1",
        "::ffff:10.1.2.3",
    ] {
        token
            .verify_claims(&check().client_ip(ip(client)))
            .unwrap_or_else(|e| panic!("{client}: {e}"));
    }
    token
        .verify_claims(&check().client_ip(ip("192.0.2.1")).client_asn(64512))
        .expect("ASN matches");
    token
        .verify_claims(&check().client_asn(64512))
        .expect("ASN alone");
}

#[test]
fn a_client_outside_every_listed_network_is_rejected() {
    let token = networks(&[prefix("203.0.113.0", 24), NetworkIdentifier::Asn(64512)]);
    for options in [
        check().client_ip(ip("203.0.114.1")).client_asn(64513),
        check().client_ip(ip("2001:db8::1")).client_asn(1),
    ] {
        assert!(matches!(
            token.verify_claims(&options),
            Err(Error::InvalidNetworkClaim(_))
        ));
    }
    // With only prefixes listed, an IP alone decides.
    let prefixes_only = networks(&[prefix("203.0.113.0", 24)]);
    assert!(matches!(
        prefixes_only.verify_claims(&check().client_ip(ip("198.51.100.1"))),
        Err(Error::InvalidNetworkClaim(_))
    ));
}

#[test]
fn networks_that_need_missing_context_leave_the_claim_unverified() {
    let asns_only = networks(&[NetworkIdentifier::Asn(64512)]);
    match asns_only.verify_claims(&check().client_ip(ip("203.0.113.7"))) {
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("client_asn"), "{m}"),
        other => panic!("{other:?}"),
    }
    let mixed = networks(&[prefix("203.0.113.0", 24), NetworkIdentifier::Asn(64512)]);
    match mixed.verify_claims(&check().client_ip(ip("198.51.100.1"))) {
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("client_asn"), "{m}"),
        other => panic!("{other:?}"),
    }
    match mixed.verify_claims(&check().client_asn(1)) {
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("client_ip"), "{m}"),
        other => panic!("{other:?}"),
    }
    // A match on the context that was given is enough.
    mixed
        .verify_claims(&check().client_ip(ip("203.0.113.7")))
        .unwrap();
}

#[test]
fn forms_the_spec_forbids_make_the_token_invalid() {
    for (id, what) in [
        (
            NetworkIdentifier::Address(ip("203.0.113.7")),
            "full address",
        ),
        (
            NetworkIdentifier::Address(ip("2001:db8::1")),
            "full address",
        ),
        (prefix("203.0.113.0", 25), "longer than /24"),
        (prefix("203.0.113.7", 32), "longer than /24"),
        (prefix("2001:db8::", 57), "longer than /56"),
        (NetworkIdentifier::AsnRange(64512, 64768), "ASN range"),
        (NetworkIdentifier::Asn(0), "ASN 0"),
    ] {
        // Rejected even when the client would match.
        let token = networks(&[id, prefix("0.0.0.0", 0)]);
        match token.verify_claims(&check().client_ip(ip("203.0.113.7")).client_asn(64600)) {
            Err(Error::InvalidNetworkClaim(m)) => assert!(m.contains(what), "{what}: {m}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    // The longest allowed prefixes are fine.
    networks(&[prefix("203.0.113.0", 24), prefix("2001:db8:0:1200::", 56)])
        .verify_claims(&check().client_ip(ip("2001:db8:0:12ff::1")))
        .unwrap();
    for malformed in [
        CborValue::Integer(-1),
        CborValue::Text("10.0.0.0/8".into()),
        CborValue::Tag(52, Box::new(CborValue::Bytes(vec![10, 0, 0]))),
    ] {
        let token = with_catnip(vec![malformed.clone()]);
        assert!(
            matches!(
                token.verify_claims(&check().client_ip(ip("10.0.0.1"))),
                Err(Error::InvalidNetworkClaim(_))
            ),
            "{malformed:?}"
        );
    }
}

#[test]
fn the_check_needs_client_context_and_is_opt_in() {
    let token = networks(&[prefix("203.0.113.0", 24)]);
    assert!(matches!(
        token.verify_claims(&check()),
        Err(Error::InvalidClaimValue(_))
    ));
    // Not requested: the claim isn't checked.
    token.verify_claims(&VerificationOptions::new()).unwrap();
    // No claim: nothing to check.
    let bare = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .sign(KEY)
        .unwrap();
    bare.verify_claims(&check().client_ip(ip("192.0.2.1")))
        .unwrap();
}

#[test]
fn the_c4m_vector_decodes_but_isnt_a_valid_cta_claim() {
    // draft-ietf-moq-c4m-02 Appendix A.2 (cbor_network_identifiers): a full
    // address, a /8 prefix, an ASN and an ASN range.
    let claim = CborValue::Array(vec![
        NetworkIdentifier::Address(ip("192.168.1.100"))
            .to_cbor()
            .unwrap(),
        prefix("10.0.0.0", 8).to_cbor().unwrap(),
        CborValue::Integer(64512),
        NetworkIdentifier::AsnRange(64512, 64768).to_cbor().unwrap(),
    ]);
    assert_eq!(catnip::parse(&claim).unwrap().len(), 4);
    assert!(matches!(
        catnip::parse_strict(&claim),
        Err(Error::InvalidNetworkClaim(_))
    ));
}
