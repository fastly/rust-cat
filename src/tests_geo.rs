//! The `catgeocoord` and `catgeoalt` claims (CTA-5007-B 4.6.15, 4.6.17),
//! checked against the client's location
//! (`VerificationOptions::client_location`, `client_altitude`)

use crate::cat_claims::catgeocoord::{geodesic_distance, Location};
use crate::constants::cat_keys;
use crate::{
    catgeoalt, catgeocoord, header::Algorithm, token::TokenBuilder, CborValue, Error, Token,
    VerificationOptions,
};

const KEY: &[u8] = b"test-key-for-hmac-sha256-algorithm";

fn token(key: i32, claim: CborValue) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .custom_cbor(key, claim)
        .sign(KEY)
        .unwrap()
}

fn circles(locations: &[(f64, f64, u64)]) -> Token {
    let claim = catgeocoord::create(
        locations
            .iter()
            .map(|&(lat, lon, r)| Location::new(lat, lon, r)),
    )
    .unwrap();
    token(cat_keys::CATGEOCOORD, claim)
}

/// Options locating the client, accepting the unencrypted claim
fn at(latitude: f64, longitude: f64) -> VerificationOptions {
    VerificationOptions::new()
        .allow_unencrypted_catgeocoord(true)
        .client_location(latitude, longitude)
}

#[track_caller]
fn geo_message(result: Result<(), Error>) -> String {
    match result {
        Err(Error::InvalidGeoClaim(msg)) => msg,
        other => panic!("expected InvalidGeoClaim, got {other:?}"),
    }
}

fn dms(degrees: f64, minutes: f64, seconds: f64) -> f64 {
    degrees.signum() * (degrees.abs() + minutes / 60.0 + seconds / 3600.0)
}

#[test]
fn geodesic_distances_on_wgs84() {
    // Vincenty (1975)'s worked example: Flinders Peak to Buninyong
    let d = geodesic_distance(
        dms(-37.0, 57.0, 3.72030),
        dms(144.0, 25.0, 29.52440),
        dms(-37.0, 39.0, 10.15610),
        dms(143.0, 55.0, 35.38390),
    )
    .unwrap();
    assert!((d - 54_972.271).abs() < 0.001, "{d}");
    // A degree of longitude on the equator: a·π/180
    let d = geodesic_distance(0.0, 0.0, 0.0, 1.0).unwrap();
    assert!((d - 111_319.490_8).abs() < 0.001, "{d}");
    // Equator to pole: the WGS84 quarter meridian
    let d = geodesic_distance(0.0, 0.0, 90.0, 0.0).unwrap();
    assert!((d - 10_001_965.729).abs() < 0.001, "{d}");
    // Across the antimeridian
    let d = geodesic_distance(0.0, 179.9, 0.0, -179.9).unwrap();
    assert!((d - 22_263.898).abs() < 0.001, "{d}");
    assert_eq!(geodesic_distance(51.5, -0.12, 51.5, -0.12), Some(0.0));
    // Nearly antipodal points, where the formula doesn't converge
    assert_eq!(geodesic_distance(0.0, 0.0, 0.5, 179.7), None);
}

#[test]
fn the_client_must_be_within_a_circle() {
    // 50 km around central San Francisco, and 10 km around London
    let t = circles(&[(37.7749, -122.4194, 50_000), (51.5074, -0.1278, 10_000)]);
    t.verify_claims(&at(37.8044, -122.2712)).unwrap(); // Oakland
    t.verify_claims(&at(51.5007, -0.1246)).unwrap(); // Westminster
    assert_eq!(
        geo_message(t.verify_claims(&at(37.3382, -121.8863))), // San Jose
        "catgeocoord: the client isn't within any of the token's locations"
    );
    // A well-formed claim: the failure is the client's
    t.check_well_formed(&at(37.3382, -121.8863)).unwrap();
}

#[test]
fn the_radius_is_inclusive() {
    let d = geodesic_distance(0.0, 0.0, 0.0, 1.0).unwrap();
    circles(&[(0.0, 0.0, d.ceil() as u64)])
        .verify_claims(&at(0.0, 1.0))
        .unwrap();
    geo_message(circles(&[(0.0, 0.0, d.floor() as u64)]).verify_claims(&at(0.0, 1.0)));
    circles(&[(10.0, 20.0, 0)])
        .verify_claims(&at(10.0, 20.0))
        .unwrap();
}

#[test]
fn nearly_antipodal_clients_fail_closed() {
    geo_message(circles(&[(0.0, 0.0, 19_000_000)]).verify_claims(&at(0.5, 179.7)));
    // A circle bigger than any geodesic covers everything: the longest is
    // half a meridian (20,003,931.46 m), not half the equator
    for radius in [20_003_932, 20_010_000] {
        circles(&[(0.0, 0.0, radius)])
            .verify_claims(&at(0.5, 179.7))
            .unwrap();
    }
    let half_meridian = geodesic_distance(90.0, 0.0, -90.0, 0.0).unwrap();
    assert!(
        (half_meridian - 20_003_931.459).abs() < 0.001,
        "{half_meridian}"
    );
}

#[test]
fn every_longitude_at_a_pole_is_the_same_point() {
    for pole in [90.0, -90.0] {
        for lon in [0.0, 90.0, -180.0, 180.0, 37.5] {
            assert_eq!(
                geodesic_distance(pole, 0.0, pole, lon),
                Some(0.0),
                "({pole}, {lon})"
            );
            circles(&[(pole, 0.0, 0)])
                .verify_claims(&at(pole, lon))
                .unwrap();
        }
    }
    // From a pole, the longitude is the other point's: a quarter meridian to
    // anywhere on the equator
    for lon in [0.0, 123.0] {
        let d = geodesic_distance(90.0, -45.0, 0.0, lon).unwrap();
        assert!((d - 10_001_965.729).abs() < 0.001, "{d}");
    }
}

#[test]
fn without_the_location_the_claim_is_ignored() {
    // Recipients MAY support catgeocoord (4.6.15), and 4.5 has them ignore
    // claims they don't, encrypted or not
    let t = circles(&[(37.7749, -122.4194, 50_000)]);
    t.verify_claims(&VerificationOptions::new()).unwrap();
    t.check_well_formed(&VerificationOptions::new()).unwrap();
}

#[test]
fn an_unencrypted_claim_is_malformed_without_the_opt_out() {
    let t = circles(&[(37.7749, -122.4194, 50_000)]);
    let options = VerificationOptions::new().client_location(37.7749, -122.4194);
    for result in [t.verify_claims(&options), t.check_well_formed(&options)] {
        let msg = Error::malformed_reason(result, "catgeocoord");
        assert!(msg.contains("allow_unencrypted_catgeocoord"), "{msg}");
    }
}

#[test]
fn a_claim_in_another_crs_or_of_the_wrong_shape_is_malformed() {
    let wgs84 = catgeocoord::create([Location::new(1.0, 2.0, 3)]).unwrap();
    let wrapped = token(
        cat_keys::CATGEOCOORD,
        CborValue::Tag(
            279,
            Box::new(CborValue::Array(vec![CborValue::Integer(4326), wgs84])),
        ),
    );
    let msg = Error::malformed_reason(wrapped.verify_claims(&at(1.0, 2.0)), "catgeocoord");
    assert!(msg.contains("CRS wrapper"), "{msg}");
    for bad in [
        CborValue::Array(vec![]),
        CborValue::Array(vec![CborValue::Array(vec![
            CborValue::Integer(91),
            CborValue::Integer(0),
            CborValue::Integer(1),
        ])]),
        CborValue::Text("here".into()),
    ] {
        Error::malformed_reason(
            token(cat_keys::CATGEOCOORD, bad).check_well_formed(&at(0.0, 0.0)),
            "catgeocoord",
        );
    }
}

#[test]
fn an_impossible_location_is_an_invalid_option() {
    let t = circles(&[(0.0, 0.0, 1)]);
    for (lat, lon) in [
        (90.5, 0.0),
        (0.0, -180.5),
        (f64::NAN, 0.0),
        (0.0, f64::INFINITY),
    ] {
        assert!(
            matches!(
                t.verify_claims(&at(lat, lon)),
                Err(Error::InvalidOptions(_))
            ),
            "({lat}, {lon})"
        );
    }
}

fn altitude(alt: f64, deviation: f64) -> Token {
    token(
        cat_keys::CATGEOALT,
        catgeoalt::create(alt, deviation).unwrap(),
    )
}

fn at_altitude(meters: f64) -> VerificationOptions {
    VerificationOptions::new().client_altitude(meters)
}

#[test]
fn the_client_altitude_must_be_within_the_range() {
    // 0 m to 400 m
    let t = altitude(200.0, 200.0);
    for ok in [0.0, 150.5, 400.0] {
        t.verify_claims(&at_altitude(ok)).unwrap();
    }
    for out in [-0.1, 400.1] {
        assert_eq!(
            geo_message(t.verify_claims(&at_altitude(out))),
            "catgeoalt: the client's altitude isn't within 200 m of 200 m"
        );
    }
    // Below the datum
    altitude(-400.0, 10.0)
        .verify_claims(&at_altitude(-405.0))
        .unwrap();
    // A deviation of 0 allows one altitude
    altitude(10.0, 0.0)
        .verify_claims(&at_altitude(10.0))
        .unwrap();
    geo_message(altitude(10.0, 0.0).verify_claims(&at_altitude(10.5)));
}

#[test]
fn catgeoalt_is_ignored_without_the_altitude_and_needs_no_opt_out() {
    let t = altitude(200.0, 200.0);
    t.verify_claims(&VerificationOptions::new()).unwrap();
    // Unlike catgeocoord, it isn't required to be encrypted
    t.check_well_formed(&at_altitude(0.0)).unwrap();
}

#[test]
fn a_malformed_catgeoalt_claim_or_altitude_is_rejected() {
    let wrapped = token(
        cat_keys::CATGEOALT,
        CborValue::Tag(
            279,
            Box::new(CborValue::Array(vec![
                CborValue::Integer(4326),
                catgeoalt::create(1.0, 1.0).unwrap(),
            ])),
        ),
    );
    let msg = Error::malformed_reason(wrapped.check_well_formed(&at_altitude(1.0)), "catgeoalt");
    assert!(msg.contains("CRS wrapper"), "{msg}");
    let negative = token(
        cat_keys::CATGEOALT,
        CborValue::Array(vec![CborValue::Integer(1), CborValue::Integer(-1)]),
    );
    Error::malformed_reason(negative.verify_claims(&at_altitude(1.0)), "catgeoalt");
    assert!(matches!(
        altitude(0.0, 1.0).verify_claims(&at_altitude(f64::NAN)),
        Err(Error::InvalidOptions(_))
    ));
}
