//! Fuzz `MoqtClaim::from_cbor` and scope matching.
//!
//! Run with `cargo +nightly fuzz run moqt_claim`. Besides panics, it checks
//! that a claim that parses survives `to_cbor` unchanged, so what a relay
//! re-encodes means what the issuer signed, and that the re-encoded claim
//! permits exactly the same requests.
#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use common_access_token::{MoqtAction, MoqtClaim, MoqtRequest};
use common_access_token_fuzz::value;
use libfuzzer_sys::fuzz_target;

fn request(u: &mut Unstructured<'_>) -> Result<MoqtRequest> {
    let action = MoqtAction::from_code(u.int_in_range(1..=9)?).expect("codes 1-9 exist");
    let namespace: Vec<Vec<u8>> = (0..u.int_in_range(0..=4)?)
        .map(|_| {
            Ok(if bool::arbitrary(u)? {
                u.choose(&[&b"example"[..], b"com", b"live", b""])?.to_vec()
            } else {
                Vec::<u8>::arbitrary(u)?
            })
        })
        .collect::<Result<_>>()?;
    Ok(match u.int_in_range(0..=2)? {
        0 => MoqtRequest::session(action),
        1 => MoqtRequest::namespace(action, namespace),
        _ => MoqtRequest::track(action, namespace, Vec::<u8>::arbitrary(u)?),
    })
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(cbor) = value(&mut u, 5) else {
        return;
    };
    let Ok(claim) = MoqtClaim::from_cbor(&cbor) else {
        return;
    };
    let reencoded = MoqtClaim::from_cbor(&claim.to_cbor())
        .expect("a claim that parsed must parse again after to_cbor");
    assert_eq!(reencoded, claim);
    while let Ok(request) = request(&mut u) {
        assert_eq!(
            claim.permits(&request),
            reencoded.permits(&request),
            "{request:?}"
        );
        for scope in claim.scopes() {
            let _ = scope.matches_name(&request.namespace, request.track.as_deref());
        }
        if u.is_empty() {
            break;
        }
    }
});
