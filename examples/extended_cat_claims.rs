//! Example demonstrating the extended CAT claim helpers
//!
//! This example shows how to use:
//! - CATNIP (Network IP restrictions)
//! - CATGEOISO3166 (Country restrictions)
//! - CATV (Version)
//!
//! Some CAT claims have no builder in this crate, because the earlier
//! builders produced values of the wrong shape. Most can be built by hand
//! with `custom_cbor`, following the CTA-5007-B section listed at the end;
//! cath and catif need text map keys, which aren't supported yet.

use common_access_token::{
    cat_keys, catgeoiso3166, catnip, catv, current_timestamp, Algorithm, KeyId, RegisteredClaims,
    TokenBuilder,
};

fn main() {
    let key = b"my-secret-key-for-hmac-sha256";
    let now = current_timestamp();

    println!("=== Extended CAT Claims Example ===\n");

    // Example 1: Token with network IP restrictions (CATNIP)
    println!("1. Creating token with CATNIP (IP restrictions)");
    let token_with_catnip = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .protected_key_id(KeyId::string("key-1"))
        .registered_claims(
            RegisteredClaims::new()
                .with_issuer("example-issuer")
                .with_expiration(now + 3600),
        )
        .custom_array(
            cat_keys::CATNIP,
            catnip::create(vec!["192.168.1.0/24", "10.0.0.0/8"]).expect("valid catnip entries"),
        )
        .sign(key)
        .expect("Failed to sign token");

    println!("   ✓ Token created with CATNIP: 192.168.1.0/24, 10.0.0.0/8\n");

    // Example 2: Token with a country restriction (CATGEOISO3166)
    println!("2. Creating token with CATGEOISO3166 (country restriction)");
    let token_with_geo = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .protected_key_id(KeyId::string("key-2"))
        .registered_claims(
            RegisteredClaims::new()
                .with_issuer("example-issuer")
                .with_expiration(now + 3600),
        )
        .custom_array(
            cat_keys::CATGEOISO3166,
            catgeoiso3166::create(vec!["US", "CA"]).expect("valid country codes"),
        )
        .sign(key)
        .expect("Failed to sign token");

    println!("   ✓ Token created with CATGEOISO3166: US, CA\n");

    // Example 3: Comprehensive token with multiple CAT claims
    println!("3. Creating comprehensive token with multiple CAT claims");
    let comprehensive_token = TokenBuilder::new()
        .algorithm(Algorithm::HmacSha256)
        .protected_key_id(KeyId::string("comprehensive-key"))
        .registered_claims(
            RegisteredClaims::new()
                .with_issuer("secure-service")
                .with_subject("user-12345")
                .with_audience("api.example.com")
                .with_expiration(now + 7200),
        )
        .custom_cbor(cat_keys::CATV, catv::create())
        .custom_array(
            cat_keys::CATNIP,
            catnip::single("203.0.113.0/24").expect("valid catnip entry"),
        )
        .custom_array(
            cat_keys::CATGEOISO3166,
            catgeoiso3166::create(vec!["US"]).expect("valid country code"),
        )
        .sign(key)
        .expect("Failed to sign token");

    println!("   ✓ Comprehensive token created with:");
    println!("     - CATV: version 1");
    println!("     - CATNIP: 203.0.113.0/24");
    println!("     - CATGEOISO3166: US");

    // Verify all tokens can be encoded
    println!("\n=== Verification ===");
    let tokens = vec![
        ("CATNIP", &token_with_catnip),
        ("CATGEOISO3166", &token_with_geo),
        ("Comprehensive", &comprehensive_token),
    ];

    for (name, token) in tokens {
        let token_bytes = token.to_bytes().expect("Failed to encode token");
        println!("✓ {} token encoded ({} bytes)", name, token_bytes.len());
    }

    println!("\n=== Claims without a builder (build with custom_cbor) ===");
    for (claim, section) in [
        ("catpor", "4.6.7"),
        ("catalpn", "4.6.12"),
        ("catgeocoord", "4.6.15"),
        ("catgeoalt", "4.6.17"),
        ("cattpk", "4.6.18"),
        ("catifdata", "4.7.3"),
    ] {
        println!("  {claim}: see CTA-5007-B {section}");
    }
    println!("  cath (4.6.13) and catif (4.9.1): need text map keys, not yet supported");

    println!("\n=== All Extended CAT Claims Examples Completed Successfully ===");
}
