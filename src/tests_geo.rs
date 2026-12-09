//! The `catgeocoord`, `geohash` and `catgeoalt` claims (CTA-5007-B 4.6.15
//! to 4.6.17), checked against the client's location
//! (`VerificationOptions::client_location`, `client_altitude`)

use crate::cat_claims::catgeocoord::{geodesic_distance, Location};
use crate::cat_claims::geohash::{self, encode, MAX_ENCODED_LEN};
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

// --- geohash, from the client's location

/// A token with a `geohash` claim, signed with the non-conformant opt-out
/// so members may be longer than 4 characters
fn geohashes(members: &[&str]) -> Token {
    TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .allow_unencrypted_precise_geohash(true)
        .custom_cbor(
            cat_keys::GEOHASH,
            geohash::create_allowing_precise(members).unwrap(),
        )
        .sign(KEY)
        .unwrap()
}

/// Options locating the client, without `catgeocoord`'s opt-out, which
/// `geohash` doesn't need
fn located(latitude: f64, longitude: f64) -> VerificationOptions {
    VerificationOptions::new().client_location(latitude, longitude)
}

/// Options locating the client, accepting geohashes longer than 4
/// characters
fn located_precisely(latitude: f64, longitude: f64) -> VerificationOptions {
    located(latitude, longitude).allow_unencrypted_precise_geohash(true)
}

/// The latitude and longitude cell indexes a geohash's bits spell out
fn cell_indexes(hash: &str) -> (u64, u64) {
    const ALPHABET: &str = "0123456789bcdefghjkmnpqrstuvwxyz";
    let (mut lat, mut lon, mut is_longitude) = (0, 0, true);
    for c in hash.chars() {
        let digit = ALPHABET.find(c).unwrap() as u64;
        for shift in (0..5).rev() {
            let bit = (digit >> shift) & 1;
            if is_longitude {
                lon = lon << 1 | bit;
            } else {
                lat = lat << 1 | bit;
            }
            is_longitude = !is_longitude;
        }
    }
    (lat, lon)
}

#[test]
fn geohash_encoding_matches_published_vectors() {
    // The examples of the original geohash description and its common
    // references
    assert_eq!(encode(57.64911, 10.40744, 11), "u4pruydqqvj");
    assert_eq!(encode(42.6, -5.6, 5), "ezs42");
    // Checked against an encoder in exact rational arithmetic
    assert_eq!(encode(37.7749, -122.4194, 6), "9q8yyk");
    assert_eq!(encode(37.7749, -122.4194, 18), "9q8yyk8ytpxr8wwhcg");
    assert_eq!(encode(48.8566, 2.3522, 6), "u09tvw");
    assert_eq!(encode(40.7128, -74.006, 4), "dr5r");
    // Shorter encodings are prefixes of longer ones
    let longest = encode(57.64911, 10.40744, MAX_ENCODED_LEN);
    for len in 0..=MAX_ENCODED_LEN {
        assert_eq!(encode(57.64911, 10.40744, len), longest[..len]);
    }
}

#[test]
fn a_point_on_a_cell_edge_is_in_the_cell_to_its_north_or_east() {
    // 9q8y spans latitudes 37.6171875 to 37.79296875 and longitudes
    // -122.6953125 to -122.34375: its south-west corner is in it, its
    // north-east corner isn't
    let (south, west, north, east) = (37.6171875, -122.6953125, 37.79296875, -122.34375);
    assert_eq!(encode(south, west, 4), "9q8y");
    assert_eq!(encode(north, east, 4), "9q9p");
    assert_eq!(
        encode(f64::next_down(north), f64::next_down(east), 4),
        "9q8y"
    );
    assert_eq!(encode(f64::next_down(south), west, 4), "9q8v");
    assert_eq!(encode(37.7, f64::next_down(west), 4), "9q8w");
    // The origin is the corner of four cells
    assert_eq!(encode(0.0, 0.0, 2), "s0");
    assert_eq!(encode(-0.0, -0.0, 2), "s0");
    let below_zero = f64::next_down(0.0);
    assert_eq!(encode(below_zero, 0.0, 2), "kp");
    assert_eq!(encode(0.0, below_zero, 2), "eb");
    assert_eq!(encode(below_zero, below_zero, 2), "7z");
}

#[test]
fn geohash_encoding_is_exact_at_the_longest_length() {
    // Every edge between 18-character cells, a multiple of 180 / 2^45
    // degrees of latitude or 360 / 2^45 of longitude, is an f64, so a point
    // on one must land in the cell above it, and the f64 just below it in
    // the cell below
    let bits = 5 * MAX_ENCODED_LEN as i32 / 2;
    let (lat_step, lon_step) = (180.0 / 2f64.powi(bits), 360.0 / 2f64.powi(bits));
    let top = 1u64 << bits;
    let mut indexes = vec![1, 2, top / 2 - 1, top / 2, top / 2 + 1, top - 1];
    let mut seed = 0u64;
    for _ in 0..2000 {
        // SplitMix64
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        indexes.push(1 + (z ^ (z >> 31)) % (top - 1));
    }
    for j in indexes {
        let lat = -90.0 + j as f64 * lat_step;
        let lon = -180.0 + j as f64 * lon_step;
        let on_edge = encode(lat, lon, MAX_ENCODED_LEN);
        assert_eq!(cell_indexes(&on_edge), (j, j), "{lat}, {lon}");
        let below = encode(f64::next_down(lat), f64::next_down(lon), MAX_ENCODED_LEN);
        assert_eq!(cell_indexes(&below), (j - 1, j - 1), "{lat}, {lon}");
    }
}

#[test]
fn the_poles_and_the_antimeridian_are_in_edge_cells() {
    // No cell lies beyond latitude 90 or longitude 180, so they're in the
    // top and rightmost cells, and -180, the same meridian, in the leftmost
    assert_eq!(encode(90.0, 180.0, 18), "zzzzzzzzzzzzzzzzzz");
    assert_eq!(encode(-90.0, -180.0, 18), "000000000000000000");
    assert_eq!(encode(90.0, -180.0, 18), "bpbpbpbpbpbpbpbpbp");
    assert_eq!(encode(-90.0, 180.0, 18), "pbpbpbpbpbpbpbpbpb");
    let top = (1u64 << 45) - 1;
    assert_eq!(cell_indexes(&encode(90.0, 180.0, 18)), (top, top));
    assert_eq!(cell_indexes(&encode(-90.0, -180.0, 18)), (0, 0));

    // Either side of the antimeridian, just north of the equator: x to the
    // west of it, 8 to the east
    assert_eq!(encode(0.5, 179.99, 1), "x");
    assert_eq!(encode(0.5, 180.0, 1), "x");
    assert_eq!(encode(0.5, -180.0, 1), "8");
    assert_eq!(encode(0.5, -179.99, 1), "8");
    let west = geohashes(&["x"]);
    west.verify_claims(&located(0.5, 179.99)).unwrap();
    west.verify_claims(&located(0.5, 180.0)).unwrap();
    geo_message(west.verify_claims(&located(0.5, -179.99)));
    let both = geohashes(&["x", "8"]);
    both.verify_claims(&located(0.5, 179.99)).unwrap();
    both.verify_claims(&located(0.5, -179.99)).unwrap();
    // And the poles, as a claim sees them
    let poles = geohashes(&["zzzz", "0000"]);
    poles.verify_claims(&located(90.0, 180.0)).unwrap();
    poles.verify_claims(&located(-90.0, -180.0)).unwrap();
    geo_message(poles.verify_claims(&located(90.0, -180.0)));
}

#[test]
fn geohash_is_checked_against_the_location() {
    // Around San Francisco
    let t = geohashes(&["9q8y"]);
    t.verify_claims(&located(37.7749, -122.4194)).unwrap();
    t.check_well_formed(&located(37.7749, -122.4194)).unwrap();
    // San Jose is in 9q9k, and Oakland in 9q9p, just across 9q8y's
    // north-east corner
    let msg = geo_message(t.verify_claims(&located(37.3382, -121.8863)));
    assert!(msg.contains("location"), "{msg}");
    geo_message(t.verify_claims(&located(37.8044, -122.2712)));
    // Ignored with neither a geohash nor a location
    t.verify_claims(&VerificationOptions::new()).unwrap();
    // A single geohash, not in an array, in either case
    let single = token(cat_keys::GEOHASH, CborValue::Text("9Q8Y".to_string()));
    single.verify_claims(&located(37.7749, -122.4194)).unwrap();
    // Out-of-range locations are still refused
    assert!(matches!(
        t.verify_claims(&located(90.5, 0.0)),
        Err(Error::InvalidOptions(_))
    ));
    assert!(matches!(
        t.verify_claims(&located(0.0, f64::NAN)),
        Err(Error::InvalidOptions(_))
    ));
}

#[test]
fn geohash_members_of_different_lengths_are_each_matched() {
    // A continent-sized cell, a city-sized one and a precise one: the
    // location is encoded as long as the longest, and each member compared
    // with its own prefix
    let t = geohashes(&["d", "u09t", "9q8yyk"]);
    let at = |lat, lon| t.verify_claims(&located_precisely(lat, lon));
    at(40.7128, -74.006).unwrap(); // New York, in d
    at(48.8566, 2.3522).unwrap(); // Paris, in u09t
    at(37.7749, -122.4194).unwrap(); // San Francisco, in 9q8yyk
    geo_message(at(37.7849, -122.4094)); // 1.4 km away, in 9q8yyw
    geo_message(at(35.6762, 139.6503)); // Tokyo, in xn76
}

#[test]
fn an_explicit_client_geohash_wins_over_the_location() {
    let t = geohashes(&["9q8y"]);
    // In Paris by location, in San Francisco by geohash
    t.verify_claims(&located(48.8566, 2.3522).client_geohash("9q8yyk"))
        .unwrap();
    // And the reverse
    let msg = geo_message(t.verify_claims(&located(37.7749, -122.4194).client_geohash("u09tvw")));
    assert!(msg.contains("geohash isn't within"), "{msg}");
}

#[test]
fn the_precise_geohash_rules_apply_to_a_location() {
    // Longer than 4 characters: malformed without the opt-out, from either
    // check
    let precise = geohashes(&["9q8yy"]);
    let sf = located(37.7749, -122.4194);
    Error::malformed_reason(precise.verify_claims(&sf), "geohash");
    Error::malformed_reason(precise.check_well_formed(&sf), "geohash");
    precise
        .verify_claims(&located_precisely(37.7749, -122.4194))
        .unwrap();
    geo_message(precise.verify_claims(&located_precisely(37.8044, -122.2712)));

    // At 18 characters the encoding is still exact; beyond, a member
    // matches no location, though a shorter member still can
    let exact = encode(37.7749, -122.4194, MAX_ENCODED_LEN);
    geohashes(&[exact.as_str()])
        .verify_claims(&located_precisely(37.7749, -122.4194))
        .unwrap();
    let longer = exact + "0";
    geo_message(
        geohashes(&[longer.as_str()]).verify_claims(&located_precisely(37.7749, -122.4194)),
    );
    geohashes(&[longer.as_str(), "9q8y"])
        .verify_claims(&located_precisely(37.7749, -122.4194))
        .unwrap();

    // A CRS wrapper is still malformed
    let wrapped = token(
        cat_keys::GEOHASH,
        CborValue::Tag(
            279,
            Box::new(CborValue::Array(vec![
                CborValue::Integer(4326),
                CborValue::Text("9q8y".to_string()),
            ])),
        ),
    );
    let msg = Error::malformed_reason(wrapped.verify_claims(&sf), "geohash");
    assert!(msg.contains("CRS wrapper"), "{msg}");
}

#[test]
fn check_well_formed_reads_geohash_with_a_location() {
    let wrapped = token(
        cat_keys::GEOHASH,
        CborValue::Array(vec![CborValue::Tag(
            279,
            Box::new(CborValue::Text("9q8y".to_string())),
        )]),
    );
    let not_a_geohash = token(
        cat_keys::GEOHASH,
        CborValue::Array(vec![CborValue::Text("9qa".to_string())]),
    );
    let sf = located(37.7749, -122.4194);
    for t in [&wrapped, &not_a_geohash] {
        // Ignored without a geohash or a location, as verify_claims does
        t.check_well_formed(&VerificationOptions::new()).unwrap();
        t.verify_claims(&VerificationOptions::new()).unwrap();
        Error::malformed_reason(t.check_well_formed(&sf), "geohash");
        Error::malformed_reason(t.verify_claims(&sf), "geohash");
    }
}

#[test]
fn one_location_checks_geohash_and_catgeocoord_together() {
    // Within 50 km of central San Francisco, and in 9q8y or 9q9p
    let claim = catgeocoord::create([Location::new(37.7749, -122.4194, 50_000)]).unwrap();
    let t = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .allow_unencrypted_catgeocoord(true)
        .custom_cbor(cat_keys::CATGEOCOORD, claim)
        .custom_cbor(
            cat_keys::GEOHASH,
            geohash::create(["9q8y", "9q9p"]).unwrap(),
        )
        .sign(KEY)
        .unwrap();
    t.verify_claims(&at(37.7749, -122.4194)).unwrap(); // San Francisco
    t.verify_claims(&at(37.8044, -122.2712)).unwrap(); // Oakland
                                                       // San Jose is in neither
    geo_message(t.verify_claims(&at(37.3382, -121.8863)));
    // 26 km from San Francisco, in the circle but in 9q9j
    geo_message(t.verify_claims(&at(37.55, -122.3)));
}
