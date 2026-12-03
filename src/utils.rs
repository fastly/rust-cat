//! Utility functions for Common Access Token

use crate::error::Error;
use hmac_sha256::HMAC;

/// Compute HMAC-SHA256 signature
pub fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    HMAC::mac(data, key).to_vec()
}

/// Verify HMAC-SHA256 signature
pub fn verify_hmac_sha256(key: &[u8], data: &[u8], signature: &[u8]) -> Result<(), Error> {
    let computed_mac = HMAC::mac(data, key);

    if ct_codecs::verify(&computed_mac, signature) {
        Ok(())
    } else {
        Err(Error::SignatureVerification)
    }
}

/// Compute an ES256 (ECDSA P-256 + SHA-256) signature over `data`.
///
/// `key` must be a PKCS#8 DER-encoded P-256 private key. The returned signature
/// is the fixed-length 64-byte COSE representation (`r || s`), as required by the
/// COSE specification (RFC 9053 §2.1).
///
/// The signature is normalized to "low-S" form. ECDSA signatures are malleable:
/// for any valid `(r, s)`, the pair `(r, n - s)` is an equally valid signature
/// over the same message. Emitting only low-S signatures yields a canonical
/// encoding for the tokens this crate issues, and interoperates with strict
/// verifiers that reject high-S. `verify_es256` itself accepts both forms.
pub fn compute_es256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey;

    let signing_key = SigningKey::from_pkcs8_der(key)
        .map_err(|e| Error::InvalidKey(format!("Invalid ES256 private key: {e}")))?;
    // ECDSA signing with the RustCrypto `ecdsa` crate is deterministic (RFC 6979),
    // so no RNG is required here.
    let signature: Signature = signing_key.sign(data);
    // Normalize to low-S (a no-op if the signature is already low-S).
    let signature = signature.normalize_s();
    Ok(signature.to_bytes().to_vec())
}

/// Verify an ES256 (ECDSA P-256 + SHA-256) signature over `data`.
///
/// `key` must be an SPKI DER-encoded P-256 public key. `signature` must be the
/// fixed-length 64-byte COSE representation (`r || s`).
///
/// Both low-S and high-S signatures are accepted. COSE (RFC 9053 §2.1) does not
/// require low-S, and many signers emit unnormalized RFC 6979 output. One
/// example is the `token_es256` test vector in draft-ietf-moq-c4m-02.
/// Rejecting high-S would reject about half of such issuers' tokens.
///
/// ECDSA signatures are malleable: if `(r, s)` is valid, so is `(r, n - s)`.
/// Anyone can therefore derive a second valid signature for an unchanged
/// token without the private key. That doesn't let them change the claims,
/// but the signature bytes are **not** a unique identity for a token. Use the
/// `cti` claim, or a hash of the payload, for replay or deduplication keys.
pub fn verify_es256(key: &[u8], data: &[u8], signature: &[u8]) -> Result<(), Error> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;

    let verifying_key = VerifyingKey::from_public_key_der(key)
        .map_err(|e| Error::InvalidKey(format!("Invalid ES256 public key: {e}")))?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::SignatureVerification)?;
    verifying_key
        .verify(data, &signature)
        .map_err(|_| Error::SignatureVerification)
}

/// Minimum accepted RSA modulus size, in bits.
///
/// RSA moduli below 2048 bits are considered too weak to provide meaningful
/// security (NIST SP 800-57 deprecated 1024-bit RSA, and 512-bit moduli are
/// factorable on commodity hardware). Neither the `rsa` crate's DER decoders
/// nor PSS verification impose any size floor, so without this check a token
/// signed under a tiny key would be accepted and could be forged by an
/// attacker. We enforce the floor on both the signing and verification paths.
const MIN_RSA_KEY_BITS: u32 = 2048;

/// PS256 salt length: RFC 8230 §2 fixes it to the hash output size (32 bytes
/// for SHA-256). Set explicitly rather than relying on the `rsa` default.
const PS256_SALT_LEN: usize = 32;

/// Reject an RSA modulus smaller than [`MIN_RSA_KEY_BITS`].
///
/// Shared by `compute_ps256` and `verify_ps256` so the floor policy (and its
/// error message) cannot drift between the signing and verification paths.
fn ensure_rsa_key_bits(key_bits: u32) -> Result<(), Error> {
    if key_bits < MIN_RSA_KEY_BITS {
        return Err(Error::InvalidKey(format!(
            "PS256 RSA key is too small: {key_bits} bits (minimum {MIN_RSA_KEY_BITS})"
        )));
    }
    Ok(())
}

/// Compute a PS256 (RSASSA-PSS with SHA-256 and MGF1-SHA-256) signature over `data`.
///
/// `key` must be a PKCS#8 DER-encoded RSA private key whose modulus is at least
/// 2048 bits. PSS uses a random salt, drawn from the OS RNG
/// (WASM-friendly via `getrandom`).
pub fn compute_ps256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, Error> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::pss::SigningKey;
    use rsa::sha2::Sha256;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::traits::PublicKeyParts;
    use rsa::PrivateKey;

    let private_key = PrivateKey::from_pkcs8_der(key)
        .map_err(|e| Error::InvalidKey(format!("Invalid PS256 private key: {e}")))?;
    ensure_rsa_key_bits(private_key.n().bit_width())?;
    let signing_key = SigningKey::<Sha256>::new_with_salt_len(private_key, PS256_SALT_LEN);
    let signature = signing_key
        .try_sign(data)
        .map_err(|e| Error::Other(format!("PS256 signing failed: {e}")))?;
    Ok(signature.to_vec())
}

/// Verify a PS256 (RSASSA-PSS with SHA-256 and MGF1-SHA-256) signature over `data`.
///
/// `key` must be an SPKI DER-encoded RSA public key whose modulus is at least
/// 2048 bits; smaller keys are rejected as insecure. Keys larger than 8192
/// bits are rejected by the `rsa` crate.
pub fn verify_ps256(key: &[u8], data: &[u8], signature: &[u8]) -> Result<(), Error> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::pss::{Signature, VerifyingKey};
    use rsa::sha2::Sha256;
    use rsa::signature::Verifier;
    use rsa::traits::PublicKeyParts;
    use rsa::PublicKey;

    let public_key = PublicKey::from_public_key_der(key)
        .map_err(|e| Error::InvalidKey(format!("Invalid PS256 public key: {e}")))?;
    ensure_rsa_key_bits(public_key.n().bit_width())?;
    // Only the RFC 8230 salt length is accepted; other lengths fail.
    let verifying_key = VerifyingKey::<Sha256>::new_with_salt_len(public_key, PS256_SALT_LEN);
    let signature = Signature::try_from(signature).map_err(|_| Error::SignatureVerification)?;
    verifying_key
        .verify(data, &signature)
        .map_err(|_| Error::SignatureVerification)
}

/// Get current timestamp in seconds since Unix epoch
///
/// On `wasm32-unknown-unknown` with the `js` feature this reads `Date.now()`,
/// because `SystemTime::now()` panics on that target.
#[cfg(all(target_family = "wasm", target_os = "unknown", feature = "js"))]
pub fn current_timestamp() -> u64 {
    // Date.now() is whole milliseconds as an f64. A negative value (a clock
    // set before 1970) saturates to 0, as `as` casts do.
    (js_sys::Date::now() / 1000.0) as u64
}

/// Get current timestamp in seconds since Unix epoch
#[cfg(not(all(target_family = "wasm", target_os = "unknown", feature = "js")))]
pub fn current_timestamp() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_secs()
}

/// Minimum HMAC-SHA256 key length: RFC 7518 §3.2 requires a key at least as
/// long as the hash output (256 bits).
pub(crate) const MIN_HMAC_SHA256_KEY_BYTES: usize = 32;

/// Check that `key` is a valid SPKI DER-encoded P-256 public key.
pub(crate) fn check_es256_public_key(key: &[u8]) -> Result<(), Error> {
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    VerifyingKey::from_public_key_der(key)
        .map(|_| ())
        .map_err(|e| Error::InvalidKey(format!("Invalid ES256 public key: {e}")))
}

/// Check that `key` is a valid SPKI DER-encoded RSA public key of at least
/// [`MIN_RSA_KEY_BITS`] bits.
pub(crate) fn check_ps256_public_key(key: &[u8]) -> Result<(), Error> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;

    let public_key = rsa::PublicKey::from_public_key_der(key)
        .map_err(|e| Error::InvalidKey(format!("Invalid PS256 public key: {e}")))?;
    ensure_rsa_key_bits(public_key.n().bit_width())
}
