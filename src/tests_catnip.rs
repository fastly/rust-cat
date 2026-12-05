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

/// A token listing these entries, encoded directly: these tests include
/// forms the claim builders refuse, to check that verifiers reject them too.
fn networks(ids: &[NetworkIdentifier]) -> Token {
    with_catnip(ids.iter().map(|id| id.to_cbor().unwrap()).collect())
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
            Err(Error::MalformedClaim { claim, reason: m }) if claim == "catnip" => {
                assert!(m.contains(what), "{what}: {m}")
            }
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
                Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
            ),
            "{malformed:?}"
        );
    }
}

#[test]
fn the_check_needs_client_context() {
    let token = networks(&[prefix("203.0.113.0", 24)]);
    assert!(matches!(
        token.verify_claims(&check()),
        Err(Error::UnverifiedClaim(m)) if m.contains("No client IP or ASN")
    ));
    // No client context: the claim can't be judged, so the token fails
    // closed unless the claim is declared not relevant.
    assert!(matches!(
        token.verify_claims(&VerificationOptions::new()),
        Err(Error::UnverifiedClaim(_))
    ));
    token
        .verify_claims(&VerificationOptions::new().not_relevant([cat_keys::CATNIP]))
        .unwrap();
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
        Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
    ));
}

#[test]
fn cta_5007_b_a5_prefix_with_a_trailing_zero_byte_is_accepted() {
    // CTA-5007-B A.5's catnip example encodes 10.0.0.0/16 with the address
    // bytes 0a 00. RFC 9164 4.2 has encoders omit trailing zero bytes (the
    // canonical form is [16, h'0a']) and 4.3 has decoders check for them,
    // but this crate accepts them, deliberately, for interoperability with
    // the spec's own example: no bit past the prefix length is set, so the
    // meaning is unambiguous.
    let v4 = |len: i64, bytes: Vec<u8>| {
        CborValue::Tag(
            catnip::TAG_IPV4,
            Box::new(CborValue::Array(vec![
                CborValue::Integer(len),
                CborValue::Bytes(bytes),
            ])),
        )
    };
    for bytes in [vec![0x0a, 0x00], vec![0x0a]] {
        with_catnip(vec![v4(16, bytes.clone())])
            .verify_claims(&check().client_ip(ip("10.0.1.2")))
            .unwrap_or_else(|e| panic!("{bytes:02x?}: {e}"));
    }
    // h'0a01' is 10.1.0.0/16: its second byte is within the prefix.
    with_catnip(vec![v4(16, vec![0x0a, 0x01])])
        .verify_claims(&check().client_ip(ip("10.1.2.3")))
        .unwrap();
    // Still rejected: a one bit past the prefix length, and address bytes
    // longer than an IPv4 address.
    for (bytes, what) in [
        (vec![0x0a, 0x00, 0x01], "host bits"),
        (vec![0x0a, 0, 0, 0, 0], "too long"),
    ] {
        match with_catnip(vec![v4(16, bytes)]).verify_claims(&check().client_ip(ip("10.0.1.2"))) {
            Err(Error::MalformedClaim { claim, reason: m }) if claim == "catnip" => {
                assert!(m.contains(what), "{what}: {m}")
            }
            other => panic!("{what}: {other:?}"),
        }
    }
}

#[test]
fn ipv4_mapped_addresses_match_both_families() {
    let mapped = ip("::ffff:192.0.2.1");
    // As IPv4, against IPv4 prefixes and addresses.
    assert!(prefix("192.0.2.0", 24).contains(Some(mapped), None));
    assert!(NetworkIdentifier::Address(ip("192.0.2.1")).contains(Some(mapped), None));
    // As itself, against IPv6 prefixes.
    assert!(prefix("::", 0).contains(Some(mapped), None));
    assert!(prefix("::ffff:192.0.2.0", 120).contains(Some(mapped), None));
    assert!(!prefix("2001:db8::", 32).contains(Some(mapped), None));
    // A stored mapped address matches the same client in either form.
    let stored = NetworkIdentifier::Address(mapped);
    assert!(stored.contains(Some(mapped), None));
    assert!(stored.contains(Some(ip("192.0.2.1")), None));
    // A plain IPv4 client isn't in an IPv6 prefix.
    assert!(!prefix("::", 0).contains(Some(ip("192.0.2.1")), None));
}

#[test]
fn precise_entries_need_the_non_conformant_opt_in() {
    // draft-ietf-moq-c4m-02's token_hmac_full lists the full address
    // 203.0.113.50 (52(h'cb007132')).
    let full = NetworkIdentifier::Address(ip("203.0.113.50"));
    let precise = networks(&[full, prefix("2001:db8::", 64), prefix("198.51.100.7", 32)]);
    let allow = || check().allow_unencrypted_precise_catnip(true);
    assert!(matches!(
        precise.verify_claims(&check().client_ip(ip("203.0.113.50"))),
        Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
    ));
    for client in ["203.0.113.50", "2001:db8::1", "198.51.100.7"] {
        precise
            .verify_claims(&allow().client_ip(ip(client)))
            .unwrap_or_else(|e| panic!("{client}: {e}"));
    }
    // It only relaxes the precision rule: matching still applies...
    assert!(matches!(
        precise.verify_claims(&allow().client_ip(ip("203.0.113.51"))),
        Err(Error::InvalidNetworkClaim(_))
    ));
    // ...and entries CTA-5007-B doesn't define stay invalid.
    for id in [NetworkIdentifier::AsnRange(1, 2), NetworkIdentifier::Asn(0)] {
        assert!(matches!(
            networks(&[id]).verify_claims(&allow().client_asn(1)),
            Err(Error::MalformedClaim { claim, .. }) if claim == "catnip"
        ));
    }
    assert!(!VerificationOptions::new().allow_unencrypted_precise_catnip);
    // A full address needs the client's IP like a prefix does: with only an
    // ASN given, the claim is unverified, not a mismatch.
    let address_only = networks(&[NetworkIdentifier::Address(ip("203.0.113.50"))]);
    match address_only.verify_claims(&allow().client_asn(64512)) {
        Err(Error::UnverifiedClaim(m)) => assert!(m.contains("client_ip"), "{m}"),
        other => panic!("{other:?}"),
    }
}
