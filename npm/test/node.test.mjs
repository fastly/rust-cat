// Node.js tests for the built package (run `npm run build` first). They import
// the package by name, so they exercise the "node" export condition.

import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  CatifReplace,
  ClaimKey,
  FingerprintType,
  MatchType,
  MoqtAction,
  ReplayValue,
  UriComponent,
  base64UrlDecode,
  base64UrlEncode,
  claimLabel,
  claimName,
  currentTimestamp,
  decodeToken,
  headerParamLabel,
  headerParamName,
  pemToDer,
  replayValueFromName,
  replayValueName,
  signToken,
  verifyToken,
} from "@fastly/common-access-token";

// Throwaway test keys, the same ones src/tests.rs uses.
const ES256_PRIVATE_KEY_B64 = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg7BOlgwBOMKscTUCaG3RmlSCgUznDdxMn+9Pvoqp4pUOhRANCAARWMcvR3DnF1U15IvgcOyAxr3pJPfOHcF7ESuY+H+ya3LCH03PC1d99/XgN1ldF+wmMxVhY0w9iop10N6tNZDTg";
const ES256_PUBLIC_KEY_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVjHL0dw5xdVNeSL4HDsgMa96ST3zh3BexErmPh/smtywh9NzwtXfff14DdZXRfsJjMVYWNMPYqKddDerTWQ04A==";
const PS256_PRIVATE_KEY_B64 = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCHjA5iauwvo2sRB529iV1c+p+WuGFzk5EUGFFLYoIHxAwo/rSmZ2/D00epwb4WzOxA4c8+1QA+0rZIN35Fti9Wiunt0b1DgC0tuSglNzpEE5gjhTDcAWZOBPOCMt9pKEuuQC4eqBRxPoG5Y14dVi46/aQOQSqU5I0T3cbeLliTzjXkrvdqySFXMGpM9/I469SZRxZbDgB8wUcB2nTIuwOokjN/Vp+BpMM5QmR66J6aFNi8LqCmQv3grUI1kM1fqrC3az/YcyXcDvjinagyXsGYgW2ZpXIf2760UXv/bASAOO01sgI8zxbIDdG6Vd+7iPhr4b/v6QIj6rpuURFfns2LAgMBAAECggEAH9CdXbdYCZRzYHNnsGGqEtVWmQNdCEo2Lr/IcQfFmnoHGqYyE67Kmm2gb/VkHyjpOQ9nXAmVvakqlMfFsSoicU84uhPVNx9CO22uwRF18R2iQ5ATGEiR0TUzTLeRHbcSEGvLB3IPHkd8Hl327K7aOglntNrR2lHM1UFkWKkLLGHObPoLBSTQLjX5JkvtpUuBgnPVlfBUc5al9+CH+m/SiC4BvVWo4hiHEKCQgMIQ/Dh8UtS9Vk91FIizqKpqBXE6+PNmAnn9ZwRjZoRNBSLn0paAyiEXXdr5rV8zeYU0ktY40J9qWEFOJmTYII4pUK1U8tukrQ0w4LUm17f8zMkufQKBgQC7MGcSrbFWVjlEwA760sG6NKOZb5sL+2etIVAJyfSoGrwr8H4aQA1WFP+pmmlCWsLZj8qfTYSyocwfT/p9aY9Na7ftyks+q1QSsDF+D7frgxmITJeCSwiPa7jnOTrmReqAEOyPn8IlytHIhJbaPxzDxPf572QIAIBgsWhdygn21QKBgQC5X9agS0u2Joypz36ZIilbgbtgmSvFAE/22U0il+3GgXQbjmxPCip1UZm1cBgmLhq12bxU1xYxJpGVPWhEsmkIrOkEfNf/RYlSvVLzbuZLQxeB1g5FDrFb1EbaegrFznv/rFonyXMeRyJ7PHtDttfN5jxNTxTiV3BQ4uobgsai3wKBgFEiW6q26mSXnt7zuApzi1CgPEDnJPb+kyNxivWTOZ4baHBLHv1VwfILy/zBVtpR6J7QOmzt9pROmOEBk3sEY/6Ur/Y7dn3FWP14rRsMyRUlj82KFSl+SEmR0WU3YxYoO8oii8Z84nPrAx68iX4zWM5p82m7n0nwnbRLcQcl6Ue5AoGACjVN42viEnjS/DLx/MrVzjU5tVsZ/vJCdQyIY+RL8seENlREgKHFrso8lbJDki6tx9/isCVcEn7WO4qzKD1O7WxgNKAPYP5aTpUgcUllIzXhoIPCK2lguPbapANefoAdcfnyyQgd78fpDTJKc3MpNSx9m6BEPSalh77HN5afC68CgYBSHR2vz1GuUzHSgU+3xKqGSc+jlroetJ1dC5913Z+9eawW7QrRfmSod+JfEiJSw8eS+5/rGYjKihMtNPyqzadRvZtp0QGZrrm1k1/vqqeeH5Uq6AgH/2Djql4tUvC3gmgpHjY7RyPDv6v+u+L9C6MP0Nu5vVfQwpAmX9bsjn/Tjw==";
const PS256_PUBLIC_KEY_B64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAh4wOYmrsL6NrEQedvYldXPqflrhhc5ORFBhRS2KCB8QMKP60pmdvw9NHqcG+FszsQOHPPtUAPtK2SDd+RbYvVorp7dG9Q4AtLbkoJTc6RBOYI4Uw3AFmTgTzgjLfaShLrkAuHqgUcT6BuWNeHVYuOv2kDkEqlOSNE93G3i5Yk8415K73askhVzBqTPfyOOvUmUcWWw4AfMFHAdp0yLsDqJIzf1afgaTDOUJkeuiemhTYvC6gpkL94K1CNZDNX6qwt2s/2HMl3A744p2oMl7BmIFtmaVyH9u+tFF7/2wEgDjtNbICPM8WyA3RulXfu4j4a+G/7+kCI+q6blERX57NiwIDAQAB";

// draft-ietf-moq-c4m-02 Appendix A.7 tokens (also in src/tests_moqt.rs). Their
// HMAC key is bytes 0x00..0x1f (Appendix A.1), and they're valid at 1700003600.
const VALID_BASIC_HEX = "d18448a201051063434154a05845a401781868747470733a2f2f617574682e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f6d041a65554280051a6553f1005820fdf4bdf10d865c1a2ccb998cc3de6178f3f105aea820e5cb34ad190550e3fc62";
const INVALID_WRONG_AUDIENCE_HEX = "d18448a201051063434154a05845a301781868747470733a2f2f617574682e6578616d706c652e636f6d0381781f68747470733a2f2f6f746865722d72656c61792e6578616d706c652e636f6d041a655542805820e78224924d02468d1c106439d7121555ca34d8f40fc19d1a42e63ab888076a57";
const INVALID_TAMPERED_SIGNATURE_HEX = "d18448a201051063434154a0583fa301781868747470733a2f2f617574682e6578616d706c652e636f6d0381781968747470733a2f2f72656c61792e6578616d706c652e636f6d041a655542805820e9ca16a2d4e2476528ae858d91b00f257a507fe57284bfb13d7d6ca1f065e230";
const DRAFT_KEY = Uint8Array.from({ length: 32 }, (_, i) => i);
const DRAFT_TIME = 1_700_003_600;

const HMAC_KEY = new TextEncoder().encode("node-test-hmac-key-at-least-32-bytes");
const fromB64 = (b64) => new Uint8Array(Buffer.from(b64, "base64"));
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
const pem = (label, b64) =>
  `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;

const ES256 = { priv: fromB64(ES256_PRIVATE_KEY_B64), pub: fromB64(ES256_PUBLIC_KEY_B64) };
const PS256 = { priv: fromB64(PS256_PRIVATE_KEY_B64), pub: fromB64(PS256_PUBLIC_KEY_B64) };

/** Asserts that `fn` throws a CatError with this code. */
/**
 * An HS256 token (an untagged-CWT COSE_Mac0) around a hand-encoded payload,
 * for claims that signToken refuses to sign because verifiers reject them.
 */
function macToken(payloadHex, key = HMAC_KEY) {
  const bstr = (b) => Buffer.concat([Buffer.from(b.length < 24 ? [0x40 + b.length] : [0x58, b.length]), b]);
  const protectedHeader = bstr(Buffer.from("a10105", "hex")); // {1: 5}, HS256
  const payload = bstr(Buffer.from(payloadHex, "hex"));
  // MAC_structure: ["MAC0", protected, external_aad h'', payload]
  const structure = Buffer.concat([Buffer.from("84644d414330", "hex"), protectedHeader, Buffer.from([0x40]), payload]);
  const tag = crypto.createHmac("sha256", key).update(structure).digest();
  return new Uint8Array(Buffer.concat([Buffer.from("d184", "hex"), protectedHeader, Buffer.from([0xa0]), payload, bstr(tag)]));
}

// A minimal CBOR encoder (unsigned and negative integers, text, bytes,
// arrays, maps), for claims signToken refuses to sign. Object keys that look
// like integers are encoded as integers.
function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
    if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  };
  if (typeof value === "number") return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === "string") {
    const b = Buffer.from(value, "utf8");
    return Buffer.concat([head(3, b.length), b]);
  }
  if (value instanceof Uint8Array) return Buffer.concat([head(2, value.length), Buffer.from(value)]);
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  const entries =
    value instanceof Map
      ? [...value]
      : Object.entries(value).map(([k, v]) => [/^-?\d+$/.test(k) ? Number(k) : k, v]);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, v]) => [cbor(k), cbor(v)])]);
}

// An HS256 token whose claims are encoded by hand, bypassing signToken's checks
const macClaims = (claims) => macToken(cbor(claims).toString("hex"));

// Asserts `fn` throws a CatError with `code`; for "MalformedClaim", `claim`
// is the claim it names, and every other code has no `claim`.
function throwsCat(fn, code, claim) {
  assert.throws(fn, (e) => {
    assert.equal(e.name, "CatError", `expected a CatError, got ${e}`);
    assert.equal(e.code, code, e.message);
    assert.equal(e.claim, code === "MalformedClaim" ? claim : undefined, e.message);
    assert.ok(e instanceof Error);
    return true;
  });
}

// --- Minimal CBOR reading, to rebuild the COSE signing input independently.

function readHead(bytes, at) {
  const major = bytes[at] >> 5;
  const info = bytes[at] & 0x1f;
  if (info < 24) return { major, value: info, next: at + 1 };
  if (info === 24) return { major, value: bytes[at + 1], next: at + 2 };
  if (info === 25) return { major, value: (bytes[at + 1] << 8) | bytes[at + 2], next: at + 3 };
  throw new Error(`unsupported CBOR head ${bytes[at].toString(16)}`);
}

function readBstr(bytes, at) {
  const head = readHead(bytes, at);
  assert.equal(head.major, 2, "expected a byte string");
  return { value: bytes.subarray(head.next, head.next + head.value), next: head.next + head.value };
}

function bstrHead(length) {
  if (length < 24) return [0x40 | length];
  if (length < 256) return [0x58, length];
  return [0x59, length >> 8, length & 0xff];
}

/**
 * Splits a tagged COSE_Sign1/COSE_Mac0 token (with an empty unprotected
 * header) and returns its RFC 9052 Sig_structure / MAC_structure bytes.
 */
function coseParts(token, context) {
  let at = 0;
  assert.deepEqual([...token.subarray(0, 2)], [0xd8, 0x3d], "CWT tag");
  at = 2;
  assert.ok(token[at] === 0xd2 || token[at] === 0xd1, "COSE_Sign1 or COSE_Mac0 tag");
  assert.equal(token[at + 1], 0x84, "4-element array");
  at += 2;
  const prot = readBstr(token, at);
  assert.equal(token[prot.next], 0xa0, "empty unprotected header");
  const payload = readBstr(token, prot.next + 1);
  const sig = readBstr(token, payload.next);
  const ctx = new TextEncoder().encode(context);
  const toBeSigned = Uint8Array.from([
    0x84,
    0x60 | ctx.length,
    ...ctx,
    ...bstrHead(prot.value.length),
    ...prot.value,
    0x40,
    ...bstrHead(payload.value.length),
    ...payload.value,
  ]);
  return { toBeSigned, signature: sig.value, signatureAt: payload.next };
}

// --- Signing and verifying

test("HS256 round trip with registered and custom claims", () => {
  const now = currentTimestamp();
  const bytes = signToken(
    {
      alg: "HS256",
      kid: "key-1",
      iss: "issuer",
      sub: "subject",
      aud: "audience",
      exp: now + 60,
      nbf: now,
      iat: now,
      cti: Uint8Array.of(1, 2, 3),
      claims: { 100: "custom", 101: 42 },
    },
    HMAC_KEY,
  );
  assert.ok(bytes instanceof Uint8Array);

  const token = verifyToken(bytes, "HS256", HMAC_KEY, { issuer: "issuer", audience: "audience" });
  assert.equal(token.algorithm, "HS256");
  // A string kid is written as UTF-8 bytes, as COSE requires.
  assert.deepEqual(token.keyId, new TextEncoder().encode("key-1"));
  assert.equal(token.keyIdText, "key-1");
  assert.equal(token.issuer, "issuer");
  assert.equal(token.subject, "subject");
  assert.equal(token.audience, "audience");
  assert.deepEqual(token.audiences, ["audience"]);
  assert.equal(token.expiration, now + 60);
  assert.equal(token.notBefore, now);
  assert.equal(token.issuedAt, now);
  assert.deepEqual(token.cti, Uint8Array.of(1, 2, 3));
  assert.equal(token.claim(100), "custom");
  assert.equal(token.claim(101), 42);
  assert.equal(token.claim(999), undefined);
  assert.deepEqual(token.claims(), new Map([[100, "custom"], [101, 42]]));
  assert.equal(token.isExpired(), false);
  assert.deepEqual(token.toBytes(), bytes);
  assert.equal(token.signature.length, 32);
});

test("cwtTag: false leaves out the CWT tag (61)", () => {
  for (const [alg, priv, pub, structure] of [
    ["HS256", HMAC_KEY, HMAC_KEY, 0xd1],
    ["ES256", ES256.priv, ES256.pub, 0xd2],
  ]) {
    const tagged = signToken({ alg, iss: "i" }, priv);
    assert.deepEqual([...tagged.subarray(0, 3)], [0xd8, 0x3d, structure]);
    assert.deepEqual(signToken({ alg, iss: "i", cwtTag: true }, priv), tagged);

    const untagged = signToken({ alg, iss: "i", cwtTag: false }, priv);
    assert.deepEqual([...untagged.subarray(0, 2)], [structure, 0x84]);
    if (alg === "HS256") assert.deepEqual(untagged, tagged.subarray(2));
    const token = verifyToken(untagged, alg, pub);
    assert.equal(token.issuer, "i");
    // Re-encoding a decoded token writes the tag
    assert.deepEqual(token.toBytes(), verifyToken(tagged, alg, pub).toBytes());
  }
  assert.throws(() => signToken({ alg: "HS256", cwtTag: 0 }, HMAC_KEY), TypeError);
});

test("ES256 and PS256 round trips with PEM keys", () => {
  for (const [alg, keys] of [["ES256", ES256], ["PS256", PS256]]) {
    const priv = pemToDer(pem("PRIVATE KEY", Buffer.from(keys.priv).toString("base64")));
    const pub = pemToDer(pem("PUBLIC KEY", Buffer.from(keys.pub).toString("base64")));
    assert.deepEqual(priv, keys.priv);
    assert.deepEqual(pub, keys.pub);
    const bytes = signToken({ alg, kid: Uint8Array.of(7), iss: "i", expiresIn: 60 }, priv);
    const token = verifyToken(bytes, alg, pub);
    assert.equal(token.algorithm, alg);
    assert.deepEqual(token.keyId, Uint8Array.of(7));
    assert.ok(Math.abs(token.expiration - (currentTimestamp() + 60)) <= 1);
  }
});

test("PS256 signatures use fresh randomness", () => {
  const sign = () => decodeToken(signToken({ alg: "PS256", iss: "i" }, PS256.priv)).signature;
  assert.notDeepEqual(sign(), sign());
});

test("verification failures throw CatErrors with codes", () => {
  const now = currentTimestamp();
  const bytes = signToken({ alg: "HS256", iss: "issuer", aud: "a", exp: now + 60 }, HMAC_KEY);

  const otherKey = new TextEncoder().encode("a-different-hmac-key-of-32-bytes!!");
  throwsCat(() => verifyToken(bytes, "HS256", otherKey), "SignatureVerification");
  throwsCat(() => verifyToken(bytes, "ES256", ES256.pub), "InvalidAlgorithm");
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY, { now: now + 61 }), "Expired");
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY, { issuer: "other" }), "InvalidIssuer");
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY, { audience: "b" }), "InvalidAudience");
  throwsCat(() => decodeToken(Uint8Array.of(1, 2, 3)), "CborDecode");
  // HMAC keys must be at least 32 bytes, for signing and verifying alike.
  throwsCat(() => signToken({ alg: "HS256" }, HMAC_KEY.subarray(0, 31)), "InvalidKey");
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY.subarray(0, 31)), "InvalidKey");
  throwsCat(() => signToken({ alg: "ES256" }, Uint8Array.of(1, 2, 3)), "InvalidKey");
  const es256 = signToken({ alg: "ES256" }, ES256.priv);
  throwsCat(() => verifyToken(es256, "ES256", Uint8Array.of(1, 2, 3)), "InvalidKey");

  // The same checks one step at a time.
  const token = decodeToken(bytes);
  token.verifySignature("HS256", HMAC_KEY);
  token.verifyClaims({ issuer: "issuer", audience: "a" });
  throwsCat(() => token.verifySignature("HS256", otherKey), "SignatureVerification");
  throwsCat(() => token.verifyClaims({ now: now + 61 }), "Expired");
  // exp is only checked when present, unless required.
  const noExp = verifyToken(signToken({ alg: "HS256" }, HMAC_KEY), "HS256", HMAC_KEY);
  throwsCat(() => noExp.verifyClaims({ requireExp: true }), "MissingClaim");
});

test("CatErrors carry a category for choosing a response", () => {
  const now = currentTimestamp();
  const bytes = signToken({ alg: "HS256", iss: "issuer", exp: now + 60 }, HMAC_KEY);
  const otherKey = new TextEncoder().encode("a-different-hmac-key-of-32-bytes!!");
  const throwsCategory = (fn, code, category) =>
    assert.throws(fn, (e) => {
      assert.equal(e.name, "CatError", `expected a CatError, got ${e}`);
      assert.equal(e.code, code, e.message);
      assert.equal(e.category, category, e.message);
      return true;
    });

  throwsCategory(() => decodeToken(Uint8Array.of(1, 2, 3)), "CborDecode", "Malformed");
  throwsCategory(() => verifyToken(macClaims({ 310: "1" }), "HS256", HMAC_KEY), "MalformedClaim", "Malformed");
  throwsCategory(() => verifyToken(bytes, "HS256", otherKey), "SignatureVerification", "Untrusted");
  throwsCategory(() => verifyToken(bytes, "ES256", ES256.pub), "InvalidAlgorithm", "Untrusted");
  throwsCategory(() => verifyToken(bytes, "HS256", HMAC_KEY, { issuer: "other" }), "InvalidIssuer", "Unauthorized");
  throwsCategory(() => verifyToken(bytes, "HS256", HMAC_KEY, { now: now + 61 }), "Expired", "Expired");
  const later = signToken({ alg: "HS256", nbf: now + 100 }, HMAC_KEY);
  throwsCategory(() => verifyToken(later, "HS256", HMAC_KEY), "NotYetValid", "NotYetValid");
  // A catu claim checked without the request's URI
  const catu = signToken({ alg: "HS256", claims: { [ClaimKey.Catu]: { [UriComponent.Host]: { [MatchType.Exact]: "cdn.example.com" } } } }, HMAC_KEY);
  throwsCategory(() => verifyToken(catu, "HS256", HMAC_KEY), "UnverifiedClaim", "Unverifiable");
  throwsCategory(() => verifyToken(bytes, "HS256", HMAC_KEY.subarray(0, 31)), "InvalidKey", "Recipient");
});

test("an expected issuer or audience requires the claim", () => {
  const bare = signToken({ alg: "HS256" }, HMAC_KEY);
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { issuer: "issuer" }), "MissingClaim");
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { audience: "a" }), "MissingClaim");
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { requireIss: true }), "MissingClaim");
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { requireAud: true }), "MissingClaim");
  verifyToken(bare, "HS256", HMAC_KEY);
});

test("a key ID can't be in both headers", () => {
  assert.throws(
    () => signToken({ alg: "HS256", kid: "a", unprotectedKid: "b" }, HMAC_KEY),
    (e) => e.name === "CatError",
  );
});

test("a present aud must list an audience the verifier names (CTA-5007-B 4.6.2)", () => {
  const forOther = signToken({ alg: "HS256", aud: "someone-else" }, HMAC_KEY);
  throwsCat(() => verifyToken(forOther, "HS256", HMAC_KEY), "UnverifiedClaim");
  throwsCat(() => verifyToken(forOther, "HS256", HMAC_KEY, { requireAud: true }), "UnverifiedClaim");
  throwsCat(() => verifyToken(forOther, "HS256", HMAC_KEY, { audience: "me" }), "InvalidAudience");
  verifyToken(forOther, "HS256", HMAC_KEY, { audience: "someone-else" });
  // Several names: any one matching is enough.
  verifyToken(forOther, "HS256", HMAC_KEY, { audience: ["me", "someone-else"] });
  throwsCat(() => verifyToken(forOther, "HS256", HMAC_KEY, { audience: ["me", "you"] }), "InvalidAudience");
  // An empty array lists no recipient.
  const empty = signToken({ alg: "HS256", aud: [] }, HMAC_KEY);
  throwsCat(() => verifyToken(empty, "HS256", HMAC_KEY), "UnverifiedClaim");
  throwsCat(() => verifyToken(empty, "HS256", HMAC_KEY, { audience: "me" }), "InvalidAudience");
  // No aud is fine unless one is expected or required.
  const bare = signToken({ alg: "HS256" }, HMAC_KEY);
  verifyToken(bare, "HS256", HMAC_KEY);
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { audience: "me" }), "MissingClaim");
  assert.throws(() => verifyToken(bare, "HS256", HMAC_KEY, { audience: 42 }), TypeError);
});

test("checkWellFormed separates a malformed claim from a request it excludes", () => {
  const withCatnip = (entry) =>
    signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catnip, [entry]]]) }, HMAC_KEY);
  const opts = { clientIp: "198.51.100.7" };
  // A well-formed ASN, but no clientAsn to check it against.
  const asn = withCatnip(64496);
  decodeToken(asn).checkWellFormed(opts);
  throwsCat(() => decodeToken(asn).verifyClaims(opts), "UnverifiedClaim");
  // A full address is malformed in an unencrypted token (CTA-5007-B 4.6.9).
  // signToken refuses it, so the token is encoded by hand:
  // {311: [52(h'cb007132')]}, 203.0.113.50.
  const full = decodeToken(macToken("a119013781d83444cb007132"));
  throwsCat(() => full.checkWellFormed(opts), "MalformedClaim", "catnip");
  throwsCat(() => full.verifyClaims(opts), "MalformedClaim", "catnip");
  full.checkWellFormed({ ...opts, allowUnencryptedPreciseCatnip: true });
  // Not checked when declared not relevant, as verifyClaims skips it.
  full.checkWellFormed({ notRelevant: [ClaimKey.Catnip] });
});

test("allowMissingAud checks only a present aud", () => {
  const opts = { audience: "me", allowMissingAud: true };
  verifyToken(signToken({ alg: "HS256" }, HMAC_KEY), "HS256", HMAC_KEY, opts);
  verifyToken(signToken({ alg: "HS256", aud: "me" }, HMAC_KEY), "HS256", HMAC_KEY, opts);
  throwsCat(
    () => verifyToken(signToken({ alg: "HS256", aud: "someone-else" }, HMAC_KEY), "HS256", HMAC_KEY, opts),
    "InvalidAudience",
  );
  assert.throws(
    () => verifyToken(signToken({ alg: "HS256" }, HMAC_KEY), "HS256", HMAC_KEY, { ...opts, requireAud: true }),
    (e) => e instanceof TypeError && /allowMissingAud and requireAud/.test(e.message),
  );
});

test("skipAudienceCheck is an explicit, non-conformant opt-out", () => {
  const forOther = signToken({ alg: "HS256", aud: "someone-else" }, HMAC_KEY);
  verifyToken(forOther, "HS256", HMAC_KEY, { skipAudienceCheck: true });
  verifyToken(signToken({ alg: "HS256", aud: [] }, HMAC_KEY), "HS256", HMAC_KEY, { skipAudienceCheck: true });
  // Naming an audience and skipping the check contradict each other: a bad
  // argument, whatever the token.
  for (const token of [forOther, signToken({ alg: "HS256", exp: 1000 }, HMAC_KEY)]) {
    assert.throws(
      () => verifyToken(token, "HS256", HMAC_KEY, { skipAudienceCheck: true, audience: "me" }),
      (e) => e instanceof TypeError && /skipAudienceCheck and audience/.test(e.message),
    );
  }
  // requireAud still requires presence.
  throwsCat(
    () => verifyToken(signToken({ alg: "HS256" }, HMAC_KEY), "HS256", HMAC_KEY, { skipAudienceCheck: true, requireAud: true }),
    "MissingClaim",
  );
});

test("catv must be 1 unless skipCatvCheck is set", () => {
  // signToken refuses a catv other than 1, so these are encoded by hand.
  const withCatv = (value) => macClaims(new Map([[ClaimKey.Catv, value]]));
  throwsCat(() => signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catv, 2]]) }, HMAC_KEY), "UnsupportedVersion");
  // A token without catv is version 1.
  verifyToken(signToken({ alg: "HS256" }, HMAC_KEY), "HS256", HMAC_KEY);
  verifyToken(withCatv(1), "HS256", HMAC_KEY);
  throwsCat(() => verifyToken(withCatv(2), "HS256", HMAC_KEY), "UnsupportedVersion");
  throwsCat(() => verifyToken(withCatv("1"), "HS256", HMAC_KEY), "MalformedClaim", "catv");
  // The version is checked before exp.
  const expired = macClaims(new Map([[4, 1000], [ClaimKey.Catv, 2]]));
  throwsCat(() => verifyToken(expired, "HS256", HMAC_KEY), "UnsupportedVersion");
  // Skipping ignores catv entirely, and leaves the other checks in place.
  verifyToken(withCatv(2), "HS256", HMAC_KEY, { skipCatvCheck: true });
  verifyToken(withCatv("1"), "HS256", HMAC_KEY, { skipCatvCheck: true });
  throwsCat(() => verifyToken(expired, "HS256", HMAC_KEY, { skipCatvCheck: true }), "Expired");
});

test("not-yet-valid tokens are rejected until nbf", () => {
  const now = currentTimestamp();
  const bytes = signToken({ alg: "HS256", nbf: now + 100 }, HMAC_KEY);
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY), "NotYetValid");
  verifyToken(bytes, "HS256", HMAC_KEY, { now: now + 100 });
  verifyToken(bytes, "HS256", HMAC_KEY, { verifyNbf: false });
});

test("array audiences", () => {
  const bytes = signToken({ alg: "HS256", aud: ["a", "b"] }, HMAC_KEY);
  const token = verifyToken(bytes, "HS256", HMAC_KEY, { audience: "b" });
  // audience is the encoded form; audiences treats both forms alike.
  assert.deepEqual(token.audience, ["a", "b"]);
  assert.deepEqual(token.audiences, ["a", "b"]);
  throwsCat(() => token.verifyClaims({ audience: "c" }), "InvalidAudience");
  // A one-entry array stays an array; a string stays a string.
  const one = decodeToken(signToken({ alg: "HS256", aud: ["a"] }, HMAC_KEY));
  assert.deepEqual(one.audience, ["a"]);
  assert.deepEqual(one.payload().get(3), ["a"]);
  const text = decodeToken(signToken({ alg: "HS256", aud: "a" }, HMAC_KEY));
  assert.equal(text.audience, "a");
  assert.deepEqual(text.audiences, ["a"]);
});

test("CAT claims are checked against the request context", () => {
  const bytes = signToken(
    {
      alg: "HS256",
      claims: new Map([
        [
          ClaimKey.Catu,
          {
            [UriComponent.Scheme]: { [MatchType.Exact]: "https" },
            [UriComponent.Host]: { [MatchType.Suffix]: ".example.com" },
          },
        ],
        [ClaimKey.Catm, ["GET", "HEAD"]],
        [ClaimKey.Catreplay, ReplayValue.Prohibited],
        [ClaimKey.Catnetprint, { 0: FingerprintType.JA4, 1: "t13d1516h2_8daaf6152771_b186095e22b6" }],
      ]),
    },
    HMAC_KEY,
  );
  const ok = {
    uri: "https://cdn.example.com/video.m3u8",
    method: "GET",
    tokenSeenBefore: false,
    fingerprint: { type: FingerprintType.JA4, value: "t13d1516h2_8daaf6152771_b186095e22b6" },
  };
  verifyToken(bytes, "HS256", HMAC_KEY, ok);
  throwsCat(
    () => verifyToken(bytes, "HS256", HMAC_KEY, { ...ok, uri: "https://evil.test/" }),
    "InvalidUriClaim",
  );
  throwsCat(
    () => verifyToken(bytes, "HS256", HMAC_KEY, { ...ok, method: "POST" }),
    "InvalidMethodClaim",
  );
  throwsCat(
    () => verifyToken(bytes, "HS256", HMAC_KEY, { ...ok, tokenSeenBefore: true }),
    "ReplayViolation",
  );
  throwsCat(
    () =>
      verifyToken(bytes, "HS256", HMAC_KEY, {
        ...ok,
        fingerprint: { type: FingerprintType.JA4, value: "other" },
      }),
    "InvalidNetworkFingerprintClaim",
  );
  // Without the context, the restrictive claims can't be judged, so the token
  // is rejected, unless they're declared not relevant.
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY), "UnverifiedClaim");
  verifyToken(bytes, "HS256", HMAC_KEY, {
    tokenSeenBefore: false,
    notRelevant: [ClaimKey.Catu, ClaimKey.Catm, ClaimKey.Catnetprint],
  });
});

test("catu is typed by component name and reads back the same way", () => {
  const sha = new Uint8Array(32).fill(7);
  const bytes = signToken(
    {
      alg: "HS256",
      catu: {
        scheme: { exact: "https" },
        host: { suffix: ".example.com" },
        path: [{ prefix: "/videos/" }, { contains: "/hd/" }],
        filename: { regex: "^seg-([0-9]+)\\.ts$", groups: [null] },
        query: { sha256: sha },
        stem: { sha512_256: sha },
      },
    },
    HMAC_KEY,
  );
  const token = decodeToken(bytes);
  const claim = token.catuClaim();
  assert.deepEqual(claim, {
    scheme: [{ exact: "https" }],
    host: [{ suffix: ".example.com" }],
    path: [{ prefix: "/videos/" }, { contains: "/hd/" }],
    query: [{ sha256: sha }],
    filename: [{ regex: "^seg-([0-9]+)\\.ts$", groups: [null] }],
    stem: [{ sha512_256: sha }],
  });
  // The same claim as raw CBOR, by integer code.
  assert.deepEqual(
    token.claim(ClaimKey.Catu).get(UriComponent.Path),
    new Map([
      [MatchType.Prefix, "/videos/"],
      [MatchType.Contains, "/hd/"],
    ]),
  );
  // A decoded claim signs again to the same bytes.
  const again = signToken({ alg: "HS256", catu: claim }, HMAC_KEY);
  assert.deepEqual(decodeToken(again).claim(ClaimKey.Catu), token.claim(ClaimKey.Catu));
  assert.equal(decodeToken(signToken({ alg: "HS256" }, HMAC_KEY)).catuClaim(), undefined);
});

test("a typed catu claim is checked against the uri", () => {
  const bytes = signToken(
    {
      alg: "HS256",
      catu: {
        scheme: { exact: "https" },
        host: { suffix: ".example.com" },
        path: [{ prefix: "/videos/" }, { suffix: ".m3u8" }],
      },
    },
    HMAC_KEY,
  );
  verifyToken(bytes, "HS256", HMAC_KEY, { uri: "https://cdn.example.com/videos/a.m3u8" });
  for (const uri of [
    "http://cdn.example.com/videos/a.m3u8",
    "https://cdn.example.org/videos/a.m3u8",
    "https://cdn.example.com/audio/a.m3u8",
    "https://cdn.example.com/videos/a.ts",
  ]) {
    throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY, { uri }), "InvalidUriClaim");
  }
  throwsCat(() => verifyToken(bytes, "HS256", HMAC_KEY), "UnverifiedClaim");

  // Text group values are representable, but signToken refuses them and
  // verifiers reject them, so this token is encoded by hand.
  const spec = { alg: "HS256", catu: { path: { regex: "^/(a)", groups: ["a"] } } };
  throwsCat(() => signToken(spec, HMAC_KEY), "MalformedClaim", "catu");
  const grouped = macClaims(
    new Map([[ClaimKey.Catu, new Map([[UriComponent.Path, new Map([[MatchType.Regex, ["^/(a)", "a"]]])]])]]),
  );
  assert.deepEqual(decodeToken(grouped).catuClaim(), { path: [{ regex: "^/(a)", groups: ["a"] }] });
  assert.throws(
    () => verifyToken(grouped, "HS256", HMAC_KEY, { uri: "https://x.example/a" }),
    (e) => e.code === "MalformedClaim" && e.claim === "catu" && /group constraint/.test(e.message),
  );
});

test("maxRegexes limits the catu and cath regexes in a token", () => {
  const cathOf = (n) => Object.fromEntries([...Array(n).keys()].map((i) => [`x-${i}`, { regex: "^v$" }]));
  const headersOf = (n) => Object.fromEntries([...Array(n).keys()].map((i) => [`x-${i}`, "v"]));
  // 32 is the default, so signToken accepts 32 and refuses 33
  const bytes = signToken({ alg: "HS256", cath: cathOf(32) }, HMAC_KEY);
  verifyToken(bytes, "HS256", HMAC_KEY, { headers: headersOf(32) });
  throwsCat(() => signToken({ alg: "HS256", cath: cathOf(33) }, HMAC_KEY), "MalformedClaim", "cath");
  // A lower limit rejects the token, before compiling its regexes
  assert.throws(
    () => verifyToken(bytes, "HS256", HMAC_KEY, { headers: headersOf(32), maxRegexes: 31 }),
    (e) => e.code === "MalformedClaim" && e.claim === "cath" && /more than the 31 .*\(maxRegexes\)/.test(e.message),
  );
  const token = decodeToken(bytes);
  throwsCat(() => token.checkWellFormed({ headers: headersOf(32), maxRegexes: 0 }), "MalformedClaim", "cath");
  assert.throws(() => token.verifyClaims({ maxRegexes: -1 }), TypeError);
});

test("regexes with undefined repetition are rejected", () => {
  // CTA-5007-B cites IEEE Std 1003.1-2017 ERE, which leaves a repetition
  // operator straight after another, or with nothing to repeat, undefined.
  for (const pattern of ["^/a+?", "^/a**", "^/a{1,2}?", "*a"]) {
    throwsCat(() => signToken({ alg: "HS256", catu: { path: { regex: pattern } } }, HMAC_KEY), "MalformedClaim", "catu");
    const bytes = macClaims(
      new Map([[ClaimKey.Catu, new Map([[UriComponent.Path, new Map([[MatchType.Regex, [pattern]]])]])]]),
    );
    assert.throws(
      () => verifyToken(bytes, "HS256", HMAC_KEY, { uri: "https://x.example/aa" }),
      (e) => e.code === "MalformedClaim" && e.claim === "catu" && /repetition operator/.test(e.message),
    );
  }
});

test("catuClaim throws a CatError for a malformed claim", () => {
  for (const raw of [
    "https",
    { 9: { [MatchType.Exact]: "x" } },
    { [UriComponent.Host]: { 5: "x" } },
    { [UriComponent.Host]: { [MatchType.Exact]: new Uint8Array(1) } },
  ]) {
    const claims = new Map([[ClaimKey.Catu, raw]]);
    throwsCat(() => signToken({ alg: "HS256", claims }, HMAC_KEY), "MalformedClaim", "catu");
    const token = decodeToken(macClaims(claims));
    throwsCat(() => token.catuClaim(), "MalformedClaim", "catu");
  }
});

test("catu specs are checked when signing", () => {
  const sign = (catu, claims) => () => signToken({ alg: "HS256", catu, claims }, HMAC_KEY);
  // catu is claim 312: it can't also be set in claims.
  assert.throws(sign({ host: { exact: "a" } }, { [ClaimKey.Catu]: {} }), {
    name: "TypeError",
    message: /spec\.catu: label 312 is also set in spec\.claims/,
  });
  assert.throws(sign({ host: { exact: "a" } }, new Map([[ClaimKey.Catu, {}]])), TypeError);
  // A moqt label of 312 collides with catu, and the message names spec.catu.
  assert.throws(
    () => signToken({ alg: "HS256", catu: { host: { exact: "a" } }, moqtReval: 5, moqtLabels: { reval: ClaimKey.Catu } }, HMAC_KEY),
    { name: "TypeError", message: /^spec\.moqtReval: label 312 is also set in spec\.catu$/ },
  );
  for (const [catu, message] of [
    [{ hostname: { exact: "a" } }, /unknown option "hostname"/],
    [{ Host: { exact: "a" } }, /unknown option "Host"/],
    [{ [UriComponent.Host]: { exact: "a" } }, /unknown option "1"/],
    [{ host: { equals: "a" } }, /unknown option "equals"/],
    [{ host: {} }, /exactly one of/],
    [{ host: { prefix: undefined } }, /exactly one of/],
    [{ host: { exact: "a", prefix: "b" } }, /exactly one of/],
    [{ host: [{ exact: "a" }, { exact: "b" }] }, /more than one exact match/],
    [{ host: { exact: 1 } }, /spec\.catu\.host\.exact: must be a string/],
    [{ host: { sha256: "00" } }, /must be a Uint8Array/],
    [{ host: { exact: "a", groups: [] } }, /only a regex match has groups/],
    [{ path: { regex: "^/", groups: [1] } }, /groups\[0\]: must be a string or null/],
    [{ path: { regex: "^/", groups: "a" } }, /must be an array/],
    [{ path: "/a" }, /plain object/],
    ["https", /plain object/],
  ]) {
    assert.throws(sign(catu), (e) => e instanceof TypeError && message.test(e.message), JSON.stringify(catu));
  }

  // Each match is read once: a getter can't pass the check with one value
  // and be converted with another (here undefined, which once became "",
  // a prefix matching every path).
  let reads = 0;
  const flaky = {
    get prefix() {
      reads += 1;
      return reads === 1 ? "/private/" : undefined;
    },
  };
  const token = decodeToken(signToken({ alg: "HS256", catu: { path: flaky } }, HMAC_KEY));
  assert.equal(reads, 1);
  assert.deepEqual(token.catuClaim(), { path: [{ prefix: "/private/" }] });
  // A getter that throws isn't treated as unset.
  const throwing = {
    get prefix() {
      throw new Error("getter failed");
    },
  };
  assert.throws(sign({ path: throwing }), /getter failed/);
});

test("an empty component round-trips through catuClaim and signToken", () => {
  // {312: {3: {}}}: a component with no match restricts nothing, and is
  // kept, so the claim signs back to the same bytes.
  const raw = decodeToken(signToken({ alg: "HS256", claims: { [ClaimKey.Catu]: { [UriComponent.Path]: {} } } }, HMAC_KEY));
  assert.deepEqual(raw.catuClaim(), { path: [] });
  const again = decodeToken(signToken({ alg: "HS256", catu: raw.catuClaim() }, HMAC_KEY));
  assert.deepEqual(again.payload(), raw.payload());
  const typed = decodeToken(signToken({ alg: "HS256", catu: { host: { exact: "a.example" }, path: [] } }, HMAC_KEY));
  assert.deepEqual(typed.catuClaim(), { host: [{ exact: "a.example" }], path: [] });
  verifyToken(signToken({ alg: "HS256", catu: { path: [] } }, HMAC_KEY), "HS256", HMAC_KEY, { uri: "https://a.example/x" });
});

// A CBOR text string's hex, for hand-built payloads (shorter than 24 bytes).
const cborText = (s) => {
  const bytes = Buffer.from(s);
  assert.ok(bytes.length < 24);
  return Buffer.concat([Buffer.from([0x60 + bytes.length]), bytes]).toString("hex");
};

test("cath is typed by header name and reads back the same way", () => {
  const sha = new Uint8Array(32).fill(7);
  const spec = {
    "User-Agent": { contains: "Mozilla" },
    "My-Example-Header": { exact: "CustomValue" },
    "X-Tenant": [{ prefix: "t-" }, { regex: "^t-([0-9]+)$", groups: [null] }],
    "X-Digest": { sha256: sha },
    "X-Present": [],
  };
  const bytes = signToken({ alg: "HS256", cath: spec }, HMAC_KEY);
  // The same claim as raw CBOR, by match type code, signs to the same bytes.
  const raw = {
    "User-Agent": { [MatchType.Contains]: "Mozilla" },
    "My-Example-Header": { [MatchType.Exact]: "CustomValue" },
    "X-Tenant": { [MatchType.Prefix]: "t-", [MatchType.Regex]: ["^t-([0-9]+)$", null] },
    "X-Digest": { [MatchType.Sha256]: sha },
    "X-Present": {},
  };
  assert.deepEqual(bytes, signToken({ alg: "HS256", claims: { [ClaimKey.Cath]: raw } }, HMAC_KEY));

  const token = decodeToken(bytes);
  const claim = token.cathClaim();
  assert.deepEqual(claim, {
    "User-Agent": [{ contains: "Mozilla" }],
    "My-Example-Header": [{ exact: "CustomValue" }],
    "X-Tenant": [{ prefix: "t-" }, { regex: "^t-([0-9]+)$", groups: [null] }],
    "X-Digest": [{ sha256: sha }],
    "X-Present": [],
  });
  // A decoded claim signs again to the same bytes.
  assert.deepEqual(signToken({ alg: "HS256", cath: claim }, HMAC_KEY), bytes);
  assert.equal(decodeToken(signToken({ alg: "HS256" }, HMAC_KEY)).cathClaim(), undefined);

  const headers = {
    "User-Agent": "Mozilla/5.0",
    "My-Example-Header": "CustomValue",
    "X-Tenant": "t-42",
    "X-Digest": "x",
    "X-Present": "1",
  };
  const digest = crypto.createHash("sha256").update("x").digest();
  const withDigest = signToken({ alg: "HS256", cath: { ...spec, "X-Digest": { sha256: digest } } }, HMAC_KEY);
  verifyToken(withDigest, "HS256", HMAC_KEY, { headers });
  throwsCat(() => verifyToken(withDigest, "HS256", HMAC_KEY, { headers: { ...headers, "X-Tenant": "t-x" } }), "InvalidHeaderClaim");
  const { "X-Present": _, ...absent } = headers;
  throwsCat(() => verifyToken(withDigest, "HS256", HMAC_KEY, { headers: absent }), "InvalidHeaderClaim");

  // A header named __proto__ is an own property, not the prototype.
  const proto = decodeToken(signToken({ alg: "HS256", cath: { ["__proto__"]: { exact: "x" } } }, HMAC_KEY)).cathClaim();
  assert.equal(Object.getPrototypeOf(proto), Object.prototype);
  assert.deepEqual(Object.entries(proto), [["__proto__", [{ exact: "x" }]]]);
});

test("cathClaim throws a CatError for a malformed claim, quoting no pattern", () => {
  const authorization = cborText("Authorization");
  for (const payload of [
    // {315: "x"}
    `a119013b${cborText("x")}`,
    // {315: {"Authorization": "x"}}
    `a119013ba1${authorization}${cborText("x")}`,
    // {315: {"Authorization": {4: ["s3cr3t-("]}}}: a regex that won't compile
    `a119013ba1${authorization}a10481${cborText("s3cr3t-(")}`,
    // {315: {"Authorization": {0: "s3cr3t"}, "authorization": {}}}
    `a119013ba2${authorization}a100${cborText("s3cr3t")}${cborText("authorization")}a0`,
    // {315: {"Authorization": {4: ["(.*)", ["Bearer s3cr3t"]]}}}: a group
    // value that isn't text or null
    `a119013ba1${authorization}a10482${cborText("(.*)")}81${cborText("Bearer s3cr3t")}`,
    // {315: {"Authorization": {"Bearer s3cr3t": "x"}}}: a text match key
    `a119013ba1${authorization}a1${cborText("Bearer s3cr3t")}${cborText("x")}`,
  ]) {
    const token = decodeToken(macToken(payload));
    throwsCat(() => token.cathClaim(), "MalformedClaim", "cath");
    assert.throws(() => token.cathClaim(), (e) => !e.message.includes("s3cr3t"), payload);
    // Verification reads the claim with the same parser.
    const headers = { Authorization: "Bearer s3cr3t" };
    for (const check of [() => token.checkWellFormed({ headers }), () => token.verifyClaims({ headers })]) {
      assert.throws(check, (e) => e.code === "MalformedClaim" && e.claim === "cath" && !e.message.includes("s3cr3t"), payload);
    }
  }
  const grouped = decodeToken(
    macToken(`a119013ba1${authorization}a10482${cborText("(.*)")}81${cborText("Bearer s3cr3t")}`),
  );
  assert.throws(() => grouped.cathClaim(), {
    message: "Malformed cath claim: Malformed CATH regex group value for header Authorization: expected text or null, got an array",
  });
});

test("a cath key that isn't a header name is malformed, with or without headers", () => {
  // {315: {"Bad Name": {0: "x"}}}: RFC 9110 field names are tokens, so no
  // request has this header. signToken refuses it, so it's encoded by hand.
  const token = decodeToken(macToken(`a119013ba1${cborText("Bad Name")}a100${cborText("x")}`));
  const message = "Malformed cath claim: a CATH claim key (8 bytes) isn't a valid header name: byte 4 isn't allowed in one";
  for (const options of [{ headers: { "X-Other": "x" } }, {}]) {
    throwsCat(() => token.checkWellFormed(options), "MalformedClaim", "cath");
    throwsCat(() => token.verifyClaims(options), "MalformedClaim", "cath");
    assert.throws(() => token.verifyClaims(options), { message });
  }
  throwsCat(() => token.cathClaim(), "MalformedClaim", "cath");
  // An empty cath is well-formed ({ * text => match }), though signToken
  // won't sign one: it restricts nothing.
  const empty = decodeToken(macToken("a119013ba0"));
  empty.checkWellFormed({});
  assert.deepEqual(empty.cathClaim(), {});
});

test("cath specs are checked when signing", () => {
  const sign = (cath, claims) => () => signToken({ alg: "HS256", cath, claims }, HMAC_KEY);
  assert.throws(sign({ A: { exact: "a" } }, { [ClaimKey.Cath]: { A: {} } }), {
    name: "TypeError",
    message: /^spec\.cath: label 315 is also set in spec\.claims$/,
  });
  assert.throws(
    () => signToken({ alg: "HS256", cath: { A: { exact: "a" } }, moqtReval: 5, moqtLabels: { reval: ClaimKey.Cath } }, HMAC_KEY),
    { name: "TypeError", message: /^spec\.moqtReval: label 315 is also set in spec\.cath$/ },
  );
  for (const [cath, message] of [
    ["User-Agent", /spec\.cath: must be a plain object/],
    [new Map([["A", { exact: "a" }]]), /spec\.cath: must be a plain object/],
    [{ A: "a" }, /spec\.cath\["A"\]: must be a plain object/],
    [{ A: { equals: "a" } }, /unknown option "equals"/],
    [{ A: {} }, /exactly one of/],
    [{ A: [{ exact: "a" }, { exact: "b" }] }, /spec\.cath\["A"\]: more than one exact match; a header holds/],
    [{ A: { exact: 1 } }, /^spec\.cath\["A"\]\.exact: must be a string$/],
    [{ A: { sha256: "00" } }, /must be a Uint8Array/],
    [{ A: { prefix: "a", groups: [] } }, /only a regex match has groups/],
    [{ A: { prefix: "s3cr3t\ud800" } }, /lone surrogate/],
  ]) {
    assert.throws(
      sign(cath),
      (e) => e instanceof TypeError && message.test(e.message) && !e.message.includes("s3cr3t"),
      String(cath),
    );
  }
  // What cath::create refuses is a CatError, as in claims, and its messages
  // quote no value or pattern.
  for (const cath of [
    {},
    { "User Agent": { exact: "s3cr3t" } },
    { "X-A": { exact: "s3cr3t" }, "x-a": { exact: "y" } },
    { Authorization: { regex: "^Bearer s3cr3t\\d+$" } },
    // A POSIX class name, and an escape, which the syntax check could quote
    { Authorization: { regex: "^Bearer [[:s3cr3t:]]" } },
    { Authorization: { regex: "^Bearer \\s3cr3t" } },
    { "Authorization: Bearer s3cr3t": { exact: "x" } },
    { Authorization: { regex: "^Bearer (s3cr3t)$", groups: ["s3cr3t"] } },
    { Authorization: { regex: "s3cr3t-(" } },
    { Authorization: { sha256: new Uint8Array(31) } },
  ]) {
    throwsCat(sign(cath), "MalformedClaim", "cath");
    // Not even an escaped character: the old message quoted "\\s".
    assert.throws(sign(cath), (e) => !e.message.includes("s3cr3t") && !e.message.includes("\\"), JSON.stringify(cath));
  }
  // The escape case gives exactly this, with no part of the pattern.
  assert.throws(
    sign({ Authorization: { regex: "^Bearer \\s3cr3t" } }),
    (e) =>
      e.message ===
      "Malformed cath claim: Unsupported CATH regex syntax for header Authorization: the pattern uses syntax outside POSIX ERE",
  );
});

test("catif is typed and reads back the same way", () => {
  const labelSet = [ClaimKey.Catnip, ClaimKey.Catgeoiso3166];
  // CTA-5007-B 4.9.1.2's example, plus an action for each optional shape
  const spec = new Map([
    [
      ClaimKey.Exp,
      {
        status: 307,
        headers: {
          Location: ["https://auth.example.net/?CAT=", { token: { [ClaimKey.Iss]: null, [ClaimKey.Iat]: null } }],
        },
        kid: "abc123",
      },
    ],
    [labelSet, { status: 451, headers: { "X-Reason": [CatifReplace.RejectedLabels], "X-Text": "plain" } }],
    [ClaimKey.Catu, { status: 403 }],
    [ClaimKey.Catm, { status: 405, headers: {} }],
    [ClaimKey.Cath, { status: 400, kid: "k2" }],
    ["note", { status: 418, headers: { "X-Private": [-7, 2n ** 60n] } }],
  ]);
  const bytes = signToken({ alg: "HS256", catif: spec }, HMAC_KEY);
  const raw = new Map([
    [ClaimKey.Exp, [307, { Location: ["https://auth.example.net/?CAT=", { 1: null, 6: null }] }, "abc123"]],
    [labelSet, [451, { "X-Reason": [2], "X-Text": "plain" }]],
    [ClaimKey.Catu, [403]],
    [ClaimKey.Catm, [405, {}]],
    [ClaimKey.Cath, [400, {}, "k2"]],
    ["note", [418, { "X-Private": [-7, 2n ** 60n] }]],
  ]);
  assert.deepEqual(bytes, signToken({ alg: "HS256", claims: { [ClaimKey.Catif]: raw } }, HMAC_KEY));

  const token = decodeToken(bytes);
  const claim = token.catifClaim();
  assert.ok(claim instanceof Map);
  assert.deepEqual(
    claim,
    new Map([
      [
        ClaimKey.Exp,
        {
          status: 307,
          headers: { Location: ["https://auth.example.net/?CAT=", { token: new Map([[1, null], [6, null]]) }] },
          kid: "abc123",
        },
      ],
      [labelSet, { status: 451, headers: { "X-Reason": [2], "X-Text": "plain" } }],
      [ClaimKey.Catu, { status: 403 }],
      [ClaimKey.Catm, { status: 405, headers: {} }],
      [ClaimKey.Cath, { status: 400, headers: {}, kid: "k2" }],
      ["note", { status: 418, headers: { "X-Private": [-7, 2n ** 60n] } }],
    ]),
  );
  // Array keys are frozen, as in claims().
  assert.ok([...claim.keys()].filter(Array.isArray).every(Object.isFrozen));
  // A decoded claim signs again to the same bytes.
  assert.deepEqual(signToken({ alg: "HS256", catif: claim }, HMAC_KEY), bytes);
  // Integral floats in a token's claims, however nested, read back as
  // { float } and sign back to the same bytes; others are plain numbers.
  for (const [claims, decoded] of [
    [{ 100: { float: 2 } }, new Map([[100, { float: 2 }]])],
    [{ 100: { float: 2 ** 60 } }, new Map([[100, { float: 2 ** 60 }]])],
    [{ 100: { float: -0 } }, new Map([[100, { float: -0 }]])],
    [
      { 100: [{ float: 3 }, 1.5, { tag: 1, value: { float: 1700000000 } }, { 0: { float: 4 } }] },
      new Map([[100, [{ float: 3 }, 1.5, { tag: 1, value: { float: 1700000000 } }, new Map([[0, { float: 4 }]])]]]),
    ],
  ]) {
    const floats = signToken({ alg: "HS256", catif: { [ClaimKey.Exp]: { status: 307, headers: { A: [{ token: claims }] } } } }, HMAC_KEY);
    const read = decodeToken(floats).catifClaim();
    assert.deepEqual(read.get(ClaimKey.Exp).headers.A[0].token, decoded);
    assert.deepEqual(signToken({ alg: "HS256", catif: read }, HMAC_KEY), floats, JSON.stringify(claims));
  }
  // A plain object takes integer keys.
  assert.deepEqual(
    decodeToken(signToken({ alg: "HS256", catif: { [ClaimKey.Exp]: { status: 401 } } }, HMAC_KEY)).catifClaim(),
    new Map([[ClaimKey.Exp, { status: 401 }]]),
  );
  // verifyClaims ignores catif: acting on it is up to the recipient.
  verifyToken(bytes, "HS256", HMAC_KEY);
  assert.equal(decodeToken(signToken({ alg: "HS256" }, HMAC_KEY)).catifClaim(), undefined);
});

test("catifClaim throws a CatError for a malformed claim", () => {
  for (const payload of [
    // {322: "x"}
    `a1190142${cborText("x")}`,
    // {322: {4: [99]}}
    "a1190142a104811863",
    // {322: {4: [307, {"Location": 1}]}}
    `a1190142a10482190133a1${cborText("Location")}01`,
  ]) {
    throwsCat(() => decodeToken(macToken(payload)).catifClaim(), "MalformedClaim", "catif");
  }
});

test("catif specs are checked when signing", () => {
  const sign = (catif, claims) => () => signToken({ alg: "HS256", catif, claims }, HMAC_KEY);
  const at = (action) => ({ [ClaimKey.Exp]: action });
  const location = (value) => at({ status: 307, headers: { Location: value } });
  assert.throws(sign(at({ status: 401 }), { [ClaimKey.Catif]: {} }), {
    name: "TypeError",
    message: /^spec\.catif: label 322 is also set in spec\.claims$/,
  });
  for (const [catif, message] of [
    ["x", /^spec\.catif: must be a Map or a plain object$/],
    [[[4, { status: 401 }]], /must be a Map or a plain object/],
    [at("x"), /spec\.catif\[4\]: must be a plain object/],
    [at({ status: 307, header: {} }), /unknown option "header"/],
    [at({ headers: {} }), /spec\.catif\[4\]\.status: must be an HTTP status code/],
    [at({ status: "307" }), /status: must be an HTTP status code/],
    [at({ status: 307.5 }), /status: must be an HTTP status code/],
    [at({ status: 70000 }), /status: must be an HTTP status code/],
    [at({ status: 307, kid: 1 }), /kid: must be a string/],
    [at({ status: 307, headers: new Map() }), /headers: must be a plain object/],
    [location(1), /\["Location"\]: must be a string or an array of parts/],
    [location([true]), /\["Location"\]\[0\]: a part is a string, an integer or \{ token \}/],
    [location([1.5]), /\[0\]: must be an integer/],
    [location([2 ** 60]), /pass a bigint/],
    [location([{ tokens: {} }]), /unknown option "tokens"/],
    [location([{}]), /token: a claim map is required/],
    [location([{ token: 1 }]), /token: must be a Map or a plain object/],
    [location([{ token: { tag: 1, value: 2 } }]), /token: must be a Map or a plain object/],
    [new Map([[4, { status: 401 }], [4n, { status: 403 }]]), /duplicate map key 4/],
    [new Map([[{}, { status: 401 }]]), /map key/],
  ]) {
    assert.throws(sign(catif), (e) => e instanceof TypeError && message.test(e.message), String(message));
  }
  // What the catif builder refuses is a CatError, as in claims.
  for (const catif of [
    at({ status: 99 }),
    at({ status: 600 }),
    location("https://a/\r\nSet-Cookie: x=1"),
    location([]),
    location(new Array(50).fill(0)),
    location([{ token: { [ClaimKey.Catu]: null } }]),
    location([{ token: { [ClaimKey.Catreplay]: 7 } }]),
    at({ status: 307, headers: { "Bad Name": "x" } }),
    at({ status: 307, headers: { "X-A": "x", "x-a": "y" } }),
    at({ status: 307, kid: "k\n1" }),
    new Map([[[], { status: 403 }]]),
  ]) {
    assert.throws(
      sign(catif),
      (e) => e.name === "CatError" && e.code === "MalformedClaim" && e.claim === "catif" && e.message.includes("Malformed catif claim: "),
      String(catif),
    );
  }
  // 49 array elements across an action's headers are fine.
  sign(location(new Array(49).fill(0)))();
});

test("catnetprint uses a provisional key that verifiers can override", () => {
  assert.equal(ClaimKey.Catnetprint, -66000);
  const ja4 = "t13d1516h2_8daaf6152771_b186095e22b6";
  const elsewhere = signToken(
    { alg: "HS256", claims: new Map([[-70000, { 0: FingerprintType.JA4, 1: ja4 }]]) },
    HMAC_KEY,
  );
  const other = { fingerprint: { type: FingerprintType.JA4, value: "other" } };
  // Under the default key there's no fingerprint claim to check.
  verifyToken(elsewhere, "HS256", HMAC_KEY, other);
  throwsCat(
    () => verifyToken(elsewhere, "HS256", HMAC_KEY, { ...other, catnetprintLabel: -70000 }),
    "InvalidNetworkFingerprintClaim",
  );
  verifyToken(elsewhere, "HS256", HMAC_KEY, {
    fingerprint: { type: FingerprintType.JA4, value: ja4 },
    catnetprintLabel: -70000,
  });
  // The label only applies to the fingerprint check, and can't be a registered claim.
  assert.throws(() => verifyToken(elsewhere, "HS256", HMAC_KEY, { catnetprintLabel: -70000 }), TypeError);
  assert.throws(() => verifyToken(elsewhere, "HS256", HMAC_KEY, { ...other, catnetprintLabel: 4 }), TypeError);
});

test("catnetprint is checked against the clientFingerprints of its type", () => {
  const ja3 = "e7d705a3286e19ea42f587b344ee6865";
  const ja4 = "t13d1516h2_8daaf6152771_b186095e22b6";
  const sign = (type, value, label = ClaimKey.Catnetprint) =>
    signToken({ alg: "HS256", claims: new Map([[label, { 0: type, 1: value }]]) }, HMAC_KEY);
  const verify = (token, options) => verifyToken(token, "HS256", HMAC_KEY, options);
  const client = { clientFingerprints: { [FingerprintType.JA3]: ja3, [FingerprintType.JA4]: ja4 } };

  verify(sign(FingerprintType.JA4, ja4), client);
  verify(sign(FingerprintType.JA3, ja3.toUpperCase()), client); // case-insensitive
  verify(signToken({ alg: "HS256" }, HMAC_KEY), client); // no claim
  throwsCat(() => verify(sign(FingerprintType.JA3, ja4), client), "InvalidNetworkFingerprintClaim");
  // A type that wasn't given can't be checked.
  throwsCat(() => verify(sign(FingerprintType.JA4H, "x"), client), "UnverifiedClaim");
  assert.throws(
    () => verify(sign(FingerprintType.JA4H, "x"), client),
    (e) => /JA4H fingerprint, but none was given in clientFingerprints/.test(e.message),
  );
  // {} is the same as leaving it out.
  throwsCat(() => verify(sign(FingerprintType.JA4, ja4), { clientFingerprints: {} }), "UnverifiedClaim");
  verify(sign(FingerprintType.JA4, ja4), { clientFingerprints: {}, notRelevant: [ClaimKey.Catnetprint] });
  // catnetprintLabel applies to it too.
  const elsewhere = sign(FingerprintType.JA4, ja4, -70000);
  verify(elsewhere, { ...client, catnetprintLabel: -70000 });
  throwsCat(
    () => verify(elsewhere, { clientFingerprints: { [FingerprintType.JA4]: "other" }, catnetprintLabel: -70000 }),
    "InvalidNetworkFingerprintClaim",
  );

  const token = sign(FingerprintType.JA4, ja4);
  assert.throws(
    () => verify(token, { ...client, fingerprint: { type: FingerprintType.JA4, value: ja4 } }),
    (e) => e instanceof TypeError && /fingerprint and clientFingerprints can't both be set/.test(e.message),
  );
  assert.throws(() => verify(token, { clientFingerprints: { JA4: ja4 } }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: { 99: ja4 } }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: { "02": ja4 } }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: { [FingerprintType.JA4]: 1 } }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: new Map([[FingerprintType.JA4, ja4]]) }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: [ja3, ja4] }), TypeError);
  assert.throws(() => verify(token, { clientFingerprints: {}, catnetprintLabel: -70000 }), TypeError);
});

// --- Argument checking

test("misspelled or mistyped options are rejected", () => {
  const bytes = signToken({ alg: "HS256" }, HMAC_KEY);
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, { expectedIssuer: "x" }), {
    name: "TypeError",
    message: /unknown option "expectedIssuer"/,
  });
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, { now: "soon" }), TypeError);
  assert.throws(() => verifyToken(bytes, "HS512", HMAC_KEY), TypeError);
  assert.throws(() => signToken({ alg: "HS256", issuer: "x" }, HMAC_KEY), /unknown option "issuer"/);
  assert.throws(() => signToken({ alg: "HS256", exp: 1, expiresIn: 1 }, HMAC_KEY), TypeError);
  assert.throws(() => signToken({ alg: "HS256", claims: { 1: "iss" } }, HMAC_KEY), /registered claim/);
  assert.throws(() => signToken(undefined, HMAC_KEY), TypeError);
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, { fingerprint: { type: 99, value: "" } }), TypeError);
  // Options must be plain objects: a Map's entries would otherwise be ignored,
  // skipping the checks they ask for.
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, new Map([["issuer", "x"]])), /plain object/);
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, new (class Options { issuer = "x"; })()), /plain object/);
  assert.throws(() => signToken(new Map([["alg", "HS256"]]), HMAC_KEY), /plain object/);
  assert.throws(() => verifyToken(bytes, "HS256", HMAC_KEY, []), /plain object/);
});

test("CAT claims are validated as verifiers check them before signing", () => {
  const sign = (spec) => signToken({ alg: "HS256", ...spec }, HMAC_KEY);
  // catreplay must be 0, 1 or 2.
  throwsCat(() => sign({ claims: { [ClaimKey.Catreplay]: 7 } }), "MalformedClaim", "catreplay");
  throwsCat(() => sign({ claims: { 308: "1" } }), "MalformedClaim", "catreplay");
  // Under MoQ, catreplay 1 (single connection) needs cti and exp, whatever
  // label the moqt claim is written under.
  const moqt = [{ actions: [1] }];
  const single = { [ClaimKey.Catreplay]: ReplayValue.Prohibited };
  for (const extra of [{}, { moqtLabels: { moqt: -70000 } }, { cti: Uint8Array.of(1) }, { expiresIn: 60 }]) {
    assert.throws(
      () => sign({ moqt, claims: single, ...extra }),
      (e) => e.code === "MalformedClaim" && e.claim === "catreplay" && /requires both cti and exp/.test(e.message),
      JSON.stringify(Object.keys(extra)),
    );
  }
  throwsCat(() => sign({ claims: { ...single, [ClaimKey.Moqt]: { 0: [[[1]]] } } }), "MalformedClaim", "catreplay");
  // Malformed catm, catr, catdpop and catnip.
  throwsCat(() => sign({ claims: { [ClaimKey.Catm]: [] } }), "MalformedClaim", "catm");
  throwsCat(() => sign({ claims: { [ClaimKey.Catm]: "GET" } }), "MalformedClaim", "catm");
  throwsCat(() => sign({ claims: { [ClaimKey.Catm]: ["GET", 1] } }), "MalformedClaim", "catm");
  throwsCat(() => sign({ claims: { [ClaimKey.Catr]: { 0: 0 } } }), "MalformedClaim", "catr");
  throwsCat(() => sign({ claims: { [ClaimKey.Catdpop]: { [-1]: [7] } } }), "MalformedClaim", "catdpop");
  throwsCat(
    () => sign({ claims: { [ClaimKey.Catnip]: [{ tag: 52, value: new Uint8Array([203, 0, 113, 50]) }] } }),
    "MalformedClaim",
    "catnip",
  );
  throwsCat(() => sign({ claims: { [ClaimKey.Catnip]: [0] } }), "MalformedClaim", "catnip");
  // Malformed catif: a bad status, an injected header line, too many parts.
  for (const catif of [
    { 4: [99] },
    { 4: [307, { Location: "https://a/\r\nSet-Cookie: x=1" }] },
    { 4: [307, { "Bad Name": "x" }] },
    { 4: [307, { A: new Array(50).fill(0) }] },
    { 4: [307, { A: [{ [ClaimKey.Catu]: null }] }] },
    new Map([[[], [403]]]),
  ]) {
    assert.throws(
      () => sign({ claims: { [ClaimKey.Catif]: catif } }),
      (e) => e.code === "MalformedClaim" && e.claim === "catif" && e.message.includes("Malformed catif claim: "),
      String(catif),
    );
  }

  // The MAY claims' shapes: catpor, catalpn, catgeocoord (never signed: it
  // must be encrypted), catgeoalt, cattpk and catifdata.
  for (const [label, value] of [
    [ClaimKey.Catpor, [2, Uint8Array.of(1)]],
    [ClaimKey.Catpor, [0.5, 7]], // refers to a cti the token doesn't have
    [ClaimKey.Catalpn, [new TextEncoder().encode("h2"), new TextEncoder().encode("h2")]],
    [ClaimKey.Catalpn, []],
    [ClaimKey.Catgeocoord, [[39.95, -75.16, 5000]]],
    [ClaimKey.Catgeoalt, [100, -1]],
    [ClaimKey.Cattpk, Uint8Array.of(1, 2, 3)],
    [ClaimKey.Catifdata, [1]],
  ]) {
    throwsCat(() => sign({ claims: new Map([[label, value]]) }), "MalformedClaim", claimName(label));
  }
  // catgeocoord signs only with the non-conformant opt-in.
  const geo = new Map([[ClaimKey.Catgeocoord, [[39.95, -75.16, 5000]]]]);
  sign({ claims: geo, allowUnencryptedCatgeocoord: true });
  throwsCat(() => sign({ claims: geo, allowUnencryptedCatgeocoord: false }), "MalformedClaim", "catgeocoord");
  throwsCat(
    () => sign({ claims: new Map([[ClaimKey.Catgeocoord, [[91, 0, 1]]]]), allowUnencryptedCatgeocoord: true }),
    "MalformedClaim",
    "catgeocoord",
  );
  assert.throws(() => sign({ claims: geo, allowUnencryptedCatgeocoord: "yes" }), TypeError);
  decodeToken(
    sign({
      cti: Uint8Array.of(9),
      claims: new Map([
        [ClaimKey.Catpor, [0.00005, 7, 1700000000]],
        [ClaimKey.Catalpn, [new TextEncoder().encode("h2")]],
        [ClaimKey.Catgeoalt, [-12.5, 30]],
      ]),
    }),
  );

  // catifdata only in a token issued in response to a catif claim
  const ifdata = new Map([[ClaimKey.Catifdata, ["https://content.example.net/some/content"]]]);
  throwsCat(() => sign({ claims: ifdata }), "MalformedClaim", "catifdata");
  sign({ claims: ifdata, catifResponse: true });
  throwsCat(() => sign({ claims: new Map([[ClaimKey.Catifdata, [1]]]), catifResponse: true }), "MalformedClaim", "catifdata");
  assert.throws(() => sign({ claims: ifdata, catifResponse: 1 }), TypeError);

  // Valid claims still sign.
  const token = decodeToken(
    sign({
      moqt,
      cti: Uint8Array.of(1),
      expiresIn: 60,
      claims: {
        [ClaimKey.Catreplay]: ReplayValue.Prohibited,
        [ClaimKey.Catm]: ["GET", "HEAD"],
        [ClaimKey.Catr]: { 0: 0, 1: 300 },
        [ClaimKey.Catdpop]: { 0: 30, 1: 1 },
        [ClaimKey.Catnip]: [{ tag: 52, value: [24, new Uint8Array([203, 0, 113])] }, 64512],
        // CTA-5007-B A.2's catif, plus an action keyed by an array of claim keys
        [ClaimKey.Catif]: new Map([
          [4, [307, { Location: ["https://brand.example.com/auth?return=", 0] }]],
          [[ClaimKey.Catnip, ClaimKey.Catgeoiso3166], [451, { "X-Reason": [2] }, "k1"]],
        ]),
      },
    }),
  );
  assert.deepEqual(token.payload().get(ClaimKey.Catm), ["GET", "HEAD"]);
  for (const value of [ReplayValue.Permitted, ReplayValue.Prohibited, ReplayValue.ReuseDetection]) {
    sign({ claims: { [ClaimKey.Catreplay]: value } });
  }
  // Outside MoQ, catreplay 1 needs neither cti nor exp.
  sign({ claims: single });
});

// --- CBOR values

test("claim values round-trip through CBOR", () => {
  const values = new Map([
    [200, 0],
    [201, -1],
    [202, Number.MAX_SAFE_INTEGER],
    [203, 9007199254740993n],
    [204, -9223372036854775808n],
    [205, 1.5],
    [206, "text"],
    [207, Uint8Array.of(0, 255)],
    [208, null],
    [209, [1, "two", [3]]],
    [210, new Map([[-1, "neg"], [1, new Map([[2, "nested"]])]])],
    [211, { tag: 52, value: Uint8Array.of(192, 0, 2, 1) }],
    [212, { tag: 2n ** 64n - 1n, value: "big tag" }],
    [213, { float: 2 }],
    [214, Buffer.from("buffer")],
  ]);
  const token = decodeToken(signToken({ alg: "HS256", claims: values }, HMAC_KEY));
  const claims = token.claims();
  assert.equal(claims.get(202), Number.MAX_SAFE_INTEGER);
  assert.equal(claims.get(203), 9007199254740993n);
  assert.equal(claims.get(204), -9223372036854775808n);
  assert.equal(claims.get(205), 1.5);
  assert.deepEqual(claims.get(207), Uint8Array.of(0, 255));
  assert.equal(claims.get(208), null);
  assert.deepEqual(claims.get(209), [1, "two", [3]]);
  assert.deepEqual(claims.get(210), new Map([[-1, "neg"], [1, new Map([[2, "nested"]])]]));
  assert.deepEqual(claims.get(211), { tag: 52, value: Uint8Array.of(192, 0, 2, 1) });
  assert.deepEqual(claims.get(212), { tag: 2n ** 64n - 1n, value: "big tag" });
  // A float decodes to a plain number, so an integral one reads back as 2.
  assert.equal(claims.get(213), 2);
  assert.deepEqual(claims.get(214), new Uint8Array(Buffer.from("buffer")));
  // Plain objects with integer keys are maps too; decoded maps are Maps.
  const fromObject = decodeToken(signToken({ alg: "HS256", claims: { 300: { 1: "a", "-2": "b" } } }, HMAC_KEY));
  assert.deepEqual(fromObject.claim(300), new Map([[-2, "b"], [1, "a"]]));
});

test("nesting is limited exactly where the decoder's limit is", () => {
  // The claim value is at depth 1 below the claims map; the decoder rejects
  // a container or tag at depth 32.
  const nest = (levels, leaf) => {
    let value = leaf;
    for (let i = 0; i < levels; i++) value = [value];
    return value;
  };
  const roundTrip = (value) =>
    decodeToken(signToken({ alg: "HS256", claims: { 100: value } }, HMAC_KEY)).claim(100);
  // 31 levels of arrays sign and decode; a scalar (even a { float }) at depth
  // 32 is fine.
  assert.deepEqual(roundTrip(nest(31, 1)), nest(31, 1));
  assert.deepEqual(roundTrip(nest(31, { float: 1.5 })), nest(31, 1.5));
  assert.deepEqual(roundTrip(nest(30, { tag: 1, value: 0 })), nest(30, { tag: 1, value: 0 }));
  // A 32nd container, map or tag is rejected before signing.
  const tooDeep = /nested at most 31 levels/;
  assert.throws(() => roundTrip(nest(32, 1)), tooDeep);
  assert.throws(() => roundTrip(nest(31, new Map([[1, 2]]))), tooDeep);
  assert.throws(() => roundTrip(nest(31, { 1: 2 })), tooDeep);
  assert.throws(() => roundTrip(nest(31, { tag: 1, value: 0 })), tooDeep);
});

test("booleans round-trip as CBOR booleans", () => {
  const token = decodeToken(signToken({ alg: "HS256", claims: { 100: true, 101: [false, { 1: true }] } }, HMAC_KEY));
  assert.equal(token.claim(100), true);
  assert.deepEqual(token.claim(101), [false, new Map([[1, true]])]);
});

test("payload() has every claim as encoded", () => {
  const now = currentTimestamp();
  const token = decodeToken(
    signToken({ alg: "HS256", iss: "i", aud: ["a", "b"], exp: now + 60, cti: Uint8Array.of(9), claims: { 100: "x" } }, HMAC_KEY),
  );
  assert.deepEqual(
    token.payload(),
    new Map([
      [1, "i"],
      [3, ["a", "b"]],
      [4, now + 60],
      [7, Uint8Array.of(9)],
      [100, "x"],
    ]),
  );
  // claims() leaves out the registered ones.
  assert.deepEqual(token.claims(), new Map([[100, "x"]]));
  // A single-string aud stays a string.
  assert.equal(decodeToken(signToken({ alg: "HS256", aud: "a" }, HMAC_KEY)).payload().get(3), "a");
});

test("a text-string kid from another issuer reads back as text", () => {
  // Protected header {1: 5, 4: "abc"}: alg HMAC, kid as a text string.
  const protectedHeader = Uint8Array.of(0xa2, 0x01, 0x05, 0x04, 0x63, 0x61, 0x62, 0x63);
  const payload = Uint8Array.of(0xa1, 0x01, 0x61, 0x69); // {1: "i"}
  const macInput = Uint8Array.of(0x84, 0x64, ...new TextEncoder().encode("MAC0"), 0x48, ...protectedHeader, 0x40, 0x44, ...payload);
  const tag = crypto.createHmac("sha256", HMAC_KEY).update(macInput).digest();
  const token = verifyToken(
    Uint8Array.of(0xd1, 0x84, 0x48, ...protectedHeader, 0xa0, 0x44, ...payload, 0x58, 0x20, ...tag),
    "HS256",
    HMAC_KEY,
  );
  assert.equal(token.keyId, "abc");
  assert.equal(token.keyIdText, "abc");
  // A byte-string kid that isn't UTF-8 has no text form.
  assert.equal(decodeToken(signToken({ alg: "HS256", kid: Uint8Array.of(0xff) }, HMAC_KEY)).keyIdText, undefined);
});

test("values CBOR can't hold are rejected", () => {
  const sign = (value) => signToken({ alg: "HS256", claims: { 100: value } }, HMAC_KEY);
  assert.throws(() => sign(undefined), /undefined/);
  assert.throws(() => sign(2 ** 53), /bigint/);
  assert.throws(() => sign(2n ** 63n), /64-bit/);
  assert.throws(() => sign({ tag: 1 }), /exactly \{ tag, value \}/);
  assert.throws(() => sign({ simple: 1, x: 2 }), /exactly \{ simple: number \}/);
  assert.throws(() => sign({ simple: 24 }), /24-31 are reserved/);
  assert.throws(() => sign({ simple: 256 }), /24-31 are reserved/);
  assert.throws(() => sign(new Map([[1, "a"], [1n, "b"]])), /duplicate map key 1/);
  assert.throws(() => sign(new Map([[[1, "a"], 1], [[1n, "a"], 2]])), /duplicate map key \[1, "a"\]/);
  assert.throws(() => sign(new Map([[[[1]], 1]])), /can't contain another array/);
  assert.throws(() => sign(new Map([[{}, 1]])), /must be a safe integer, a bigint, a string/);
  assert.throws(() => sign(new Map([[1.5, 1]])), /must be a safe integer/);
  assert.throws(() => sign(new Date()), /can't encode/);
  const cyclic = [];
  cyclic.push(cyclic);
  assert.throws(() => sign(cyclic), /nested at most/);
});

test("strings with a lone surrogate are refused, not altered", () => {
  const sign = (spec) => signToken({ alg: "HS256", ...spec }, HMAC_KEY);
  const lone = /lone surrogate has no UTF-8 form/;
  // Converted to UTF-8, both keys would be "\ufffd", and one claim would vanish
  assert.throws(() => sign({ claims: { 900: { "\ud800": 1, "\ufffd": 2 } } }), lone);
  assert.throws(() => sign({ claims: new Map([[900, new Map([["\udc00", 1]])]]) }), lone);
  assert.throws(() => sign({ claims: new Map([[900, new Map([[["\ud800"], 1]])]]) }), lone);
  assert.throws(() => sign({ claims: { 900: "a\ud800" } }), lone);
  assert.throws(() => sign({ iss: "\udfff" }), lone);
  assert.throws(() => sign({ catu: { path: { prefix: "/a\ud800" } } }), lone);
  assert.throws(() => sign({ catu: { path: { regex: "^/(a)", groups: ["\udc00"] } } }), lone);
  assert.throws(() => sign({ aud: ["ok", "\ud800"] }), /spec\.aud\[1\]: a string with a lone surrogate/);
  // A well-formed surrogate pair is fine
  const token = decodeToken(sign({ iss: "\ud83d\ude00", claims: { 900: { "\ud83d\ude00": 1 } } }));
  assert.equal(token.issuer, "\u{1F600}");
  assert.deepEqual(token.claims().get(900), new Map([["\u{1F600}", 1]]));
});

test("maps take integer, text and array keys", () => {
  const roundTrip = (value) =>
    decodeToken(signToken({ alg: "HS256", claims: new Map([[900, value]]) }, HMAC_KEY)).claims().get(900);
  // A Map's string keys are text keys, even when they look like integers
  assert.deepEqual(roundTrip(new Map([["one", 1], ["12", 2], [12, 3]])), new Map([[12, 3], ["12", 2], ["one", 1]]));
  // A plain object's canonical integer keys are integers, and the rest text
  assert.deepEqual(
    roundTrip({ 12: 1, "-7": 2, "01": 3, "+1": 4, "-0": 5, name: 6, 9007199254740992: 7 }),
    new Map([[-7, 2], [12, 1], ["+1", 4], ["-0", 5], ["01", 3], ["name", 6], ["9007199254740992", 7]]),
  );
  // Array keys decode as frozen arrays, found by iterating, not Map.get
  const decoded = roundTrip(new Map([[[322, "Location"], "x"]]));
  const [[key, value]] = [...decoded];
  assert.deepEqual(key, [322, "Location"]);
  assert.ok(Object.isFrozen(key));
  assert.equal(value, "x");
  assert.equal(decoded.get([322, "Location"]), undefined);
  // Text and array claim labels
  const token = decodeToken(
    signToken({ alg: "HS256", claims: new Map([["note", "hi"], [["a", 1], 2]]) }, HMAC_KEY),
  );
  assert.equal(token.claim("note"), "hi");
  assert.equal(token.claim(["a", 1]), 2);
  assert.equal(token.claim(["a", 2]), undefined);
  assert.deepEqual([...token.claims().keys()].map(String), ["note", "a,1"]);
});

test("CBOR simple values are { simple: n }", () => {
  const roundTrip = (value) =>
    decodeToken(signToken({ alg: "HS256", claims: { 100: value } }, HMAC_KEY)).claim(100);
  assert.deepEqual(roundTrip({ simple: 0 }), { simple: 0 });
  assert.deepEqual(roundTrip({ simple: 19 }), { simple: 19 });
  assert.deepEqual(roundTrip({ simple: 32 }), { simple: 32 });
  assert.deepEqual(roundTrip({ simple: 255 }), { simple: 255 });
  // 20-23 are false, true, null and undefined
  assert.equal(roundTrip({ simple: 20 }), false);
  assert.equal(roundTrip({ simple: 21 }), true);
  assert.equal(roundTrip({ simple: 22 }), null);
  assert.deepEqual(roundTrip({ simple: 23 }), { simple: 23 });
});

// --- Interop

test("draft-ietf-moq-c4m-02 Appendix A.7 vectors", () => {
  const options = {
    now: DRAFT_TIME,
    issuer: "https://auth.example.com",
    audience: "https://relay.example.com",
  };
  const token = verifyToken(fromHex(VALID_BASIC_HEX), "HS256", DRAFT_KEY, options);
  assert.equal(token.issuer, "https://auth.example.com");
  throwsCat(
    () => verifyToken(fromHex(INVALID_WRONG_AUDIENCE_HEX), "HS256", DRAFT_KEY, options),
    "InvalidAudience",
  );
  throwsCat(
    () => verifyToken(fromHex(INVALID_TAMPERED_SIGNATURE_HEX), "HS256", DRAFT_KEY, options),
    "SignatureVerification",
  );
});

test("node:crypto checks our HS256 MAC and PS256 signature over the RFC 9052 input", () => {
  const mac0 = signToken({ alg: "HS256", iss: "i" }, HMAC_KEY);
  const { toBeSigned: macInput, signature: tag } = coseParts(mac0, "MAC0");
  assert.deepEqual(new Uint8Array(crypto.createHmac("sha256", HMAC_KEY).update(macInput).digest()), tag);

  const sign1 = signToken({ alg: "PS256", iss: "i" }, PS256.priv);
  const { toBeSigned, signature } = coseParts(sign1, "Signature1");
  const publicKey = crypto.createPublicKey({ key: Buffer.from(PS256.pub), format: "der", type: "spki" });
  assert.ok(
    crypto.verify("sha256", toBeSigned, { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, signature),
  );
});

// node:crypto (like WebCrypto) doesn't normalize ECDSA signatures, so about
// half are high-S. COSE doesn't require low-S and this library accepts both,
// so tokens other ES256 signers produce verify either way.
test("ES256 tokens signed by node:crypto verify, low-S and high-S", () => {
  const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const template = signToken({ alg: "ES256", iss: "node" }, ES256.priv);
  const { toBeSigned, signatureAt } = coseParts(template, "Signature1");
  const privateKey = crypto.createPrivateKey({ key: Buffer.from(ES256.priv), format: "der", type: "pkcs8" });

  const seen = { low: 0, high: 0 };
  for (let i = 0; i < 64 && (seen.low === 0 || seen.high === 0); i++) {
    const signature = crypto.sign("sha256", toBeSigned, { key: privateKey, dsaEncoding: "ieee-p1363" });
    const s = BigInt(`0x${signature.subarray(32).toString("hex")}`);
    seen[s > n / 2n ? "high" : "low"]++;
    const token = Uint8Array.from(template);
    token.set(signature, signatureAt + 2); // after the 2-byte bstr head
    assert.equal(verifyToken(token, "ES256", ES256.pub).issuer, "node");
  }
  assert.ok(seen.low > 0 && seen.high > 0, `expected both kinds: ${JSON.stringify(seen)}`);
});

// --- Helpers

test("base64url helpers", () => {
  const bytes = Uint8Array.of(0xfb, 0xff, 0x00, 0x10);
  const text = base64UrlEncode(bytes);
  assert.equal(text, "-_8AEA");
  assert.deepEqual(base64UrlDecode(text), bytes);
  assert.deepEqual(base64UrlDecode(`${text}==`), bytes);
  assert.throws(() => base64UrlDecode("not base64!"), TypeError);
});

test("pemToDer rejects key formats the library can't use", () => {
  assert.throws(() => pemToDer("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----"), /PKCS#1\/SEC1/);
  assert.throws(() => pemToDer("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"), /unsupported PEM type/);
  assert.throws(() => pemToDer("no pem here"), TypeError);
});

test("CommonJS require works too", async () => {
  const { createRequire } = await import("node:module");
  const cat = createRequire(import.meta.url)("@fastly/common-access-token");
  assert.equal(typeof cat.signToken, "function");
  assert.equal(cat.ClaimKey.Catu, 312);
});

// --- 0.6.0 conformance: cnf, catnip, catm, catreplay under MoQ, notRelevant

test("a cnf-bound token needs a verified proof of possession", () => {
  const bound = (jkt) =>
    signToken({ alg: "HS256", claims: new Map([[ClaimKey.Cnf, { 323: jkt }]]) }, HMAC_KEY);
  const token = bound(new Uint8Array(32).fill(7));
  throwsCat(() => verifyToken(token, "HS256", HMAC_KEY), "UnverifiedClaim");
  verifyToken(token, "HS256", HMAC_KEY, { dpopVerified: true });
  // A jkt that isn't a 32-byte thumbprint is malformed either way:
  // signToken refuses it, and verifiers reject a token encoded by hand.
  throwsCat(() => bound(new Uint8Array(31)), "MalformedClaim", "cnf");
  const short = macClaims(new Map([[ClaimKey.Cnf, new Map([[323, new Uint8Array(31)]])]]));
  throwsCat(() => verifyToken(short, "HS256", HMAC_KEY, { dpopVerified: true }), "MalformedClaim", "cnf");
});

test("catdpop settings are exposed for the proof verifier", () => {
  const token = decodeToken(
    signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catdpop, { 0: 30, 1: 1 }]]) }, HMAC_KEY),
  );
  assert.deepEqual(token.dpopSettings(), { window: 30, jti: "mayDetectReplay" });
  assert.equal(decodeToken(signToken({ alg: "HS256" }, HMAC_KEY)).dpopSettings(), undefined);
  // signToken won't sign a critical setting verifiers don't understand, so
  // the token is encoded by hand: {321: {-1: [7]}}.
  throwsCat(
    () => signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catdpop, { [-1]: [7] }]]) }, HMAC_KEY),
    "MalformedClaim",
    "catdpop",
  );
  const critical = decodeToken(macToken("a1190141a1208107"));
  throwsCat(() => critical.dpopSettings(), "MalformedClaim", "catdpop");
});

test("catnip is checked against the client's IP and ASN", () => {
  const nip = (entries) =>
    signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catnip, entries]]) }, HMAC_KEY);
  const prefix24 = { tag: 52, value: [24, new Uint8Array([203, 0, 113])] };
  const token = nip([prefix24, 64512]);
  verifyToken(token, "HS256", HMAC_KEY, { clientIp: "203.0.113.7" });
  verifyToken(token, "HS256", HMAC_KEY, { clientAsn: 64512 });
  throwsCat(
    () => verifyToken(token, "HS256", HMAC_KEY, { clientIp: "198.51.100.1", clientAsn: 1 }),
    "InvalidNetworkClaim",
  );
  // No context: unverified. Declared not relevant: accepted.
  throwsCat(() => verifyToken(token, "HS256", HMAC_KEY), "UnverifiedClaim");
  verifyToken(token, "HS256", HMAC_KEY, { notRelevant: [ClaimKey.Catnip] });
  // A full address is invalid in an unencrypted token, unless opted in.
  // signToken refuses it, so the token is encoded by hand:
  // {311: [52(h'cb007132')]}, 203.0.113.50.
  throwsCat(() => nip([{ tag: 52, value: new Uint8Array([203, 0, 113, 50]) }]), "MalformedClaim", "catnip");
  const full = macToken("a119013781d83444cb007132");
  assert.deepEqual(decodeToken(full).payload().get(ClaimKey.Catnip), [
    { tag: 52, value: new Uint8Array([203, 0, 113, 50]) },
  ]);
  throwsCat(() => verifyToken(full, "HS256", HMAC_KEY, { clientIp: "203.0.113.50" }), "MalformedClaim", "catnip");
  verifyToken(full, "HS256", HMAC_KEY, { clientIp: "203.0.113.50", allowUnencryptedPreciseCatnip: true });
  assert.throws(() => verifyToken(token, "HS256", HMAC_KEY, { clientIp: "not-an-ip" }), TypeError);

  // signToken signs precise entries only with the matching opt-in, and only
  // verifiers that also opt in accept the token.
  const precise = (entries, allow) =>
    signToken(
      { alg: "HS256", claims: new Map([[ClaimKey.Catnip, entries]]), allowUnencryptedPreciseCatnip: allow },
      HMAC_KEY,
    );
  const address = { tag: 52, value: new Uint8Array([203, 0, 113, 50]) };
  const prefix25 = { tag: 52, value: [25, new Uint8Array([203, 0, 113, 0])] };
  for (const entry of [address, prefix25]) {
    throwsCat(() => precise([entry], false), "MalformedClaim", "catnip");
    const signed = precise([entry], true);
    throwsCat(() => verifyToken(signed, "HS256", HMAC_KEY, { clientIp: "203.0.113.50" }), "MalformedClaim", "catnip");
    verifyToken(signed, "HS256", HMAC_KEY, { clientIp: "203.0.113.50", allowUnencryptedPreciseCatnip: true });
  }
  assert.deepEqual(decodeToken(precise([address], true)).payload(), decodeToken(full).payload());
  // ASN 0 and ASN ranges are refused even then.
  throwsCat(() => precise([0], true), "MalformedClaim", "catnip");
  throwsCat(() => precise([[64512, 64768]], true), "MalformedClaim", "catnip");
  assert.throws(() => precise([address], "yes"), TypeError);
});

test("cath is checked against the request headers", () => {
  // CTA-5007-B 4.6.13.1's example: header names are text keys.
  const token = signToken(
    {
      alg: "HS256",
      claims: {
        [ClaimKey.Cath]: {
          "User-Agent": { [MatchType.Contains]: "Mozilla" },
          "My-Example-Header": { [MatchType.Exact]: "CustomValue" },
        },
      },
    },
    HMAC_KEY,
  );
  const verify = (headers) => verifyToken(token, "HS256", HMAC_KEY, { headers });
  // Every accepted form: a fetch Headers object, a Map, pairs, a record.
  verify(new Headers({ "user-agent": "Mozilla/5.0", "my-example-header": "CustomValue" }));
  verify(new Map([["USER-AGENT", "Mozilla/5.0"], ["My-Example-Header", "CustomValue"]]));
  verify([["User-Agent", "Mozilla/5.0"], ["My-Example-Header", "CustomValue"]]);
  verify({ "User-Agent": "Mozilla/5.0", "My-Example-Header": ["CustomValue"] });

  throwsCat(() => verify({ "User-Agent": "curl/8", "My-Example-Header": "CustomValue" }), "InvalidHeaderClaim");
  assert.throws(
    () => verify({ "User-Agent": "Mozilla/5.0" }),
    (e) => e.code === "InvalidHeaderClaim" && e.message.includes("header My-Example-Header is missing"),
  );
  // Missing or empty never matches; passing headers, even none, says so.
  throwsCat(() => verify({ "User-Agent": "Mozilla/5.0", "My-Example-Header": "" }), "InvalidHeaderClaim");
  throwsCat(() => verify([]), "InvalidHeaderClaim");
  // Repeated field lines combine in order with ", ".
  const accept = signToken(
    { alg: "HS256", claims: { [ClaimKey.Cath]: { Accept: { [MatchType.Exact]: "a, b" } } } },
    HMAC_KEY,
  );
  verifyToken(accept, "HS256", HMAC_KEY, { headers: [["Accept", "a"], ["accept", "b"]] });
  verifyToken(accept, "HS256", HMAC_KEY, { headers: { Accept: ["a", "b"] } });
  verifyToken(accept, "HS256", HMAC_KEY, { headers: new Headers([["Accept", "a"], ["Accept", "b"]]) });

  // Without headers the token fails closed, unless cath is declared not relevant.
  assert.throws(
    () => verifyToken(token, "HS256", HMAC_KEY),
    (e) => e.code === "UnverifiedClaim" && /no headers was given/.test(e.message) && /notRelevant/.test(e.message),
  );
  verifyToken(token, "HS256", HMAC_KEY, { notRelevant: [ClaimKey.Cath] });
  assert.throws(
    () => verifyToken(token, "HS256", HMAC_KEY, { notRelevant: [ClaimKey.Cath], headers: [] }),
    (e) => e instanceof TypeError && /notRelevant lists cath, but its headers was given/.test(e.message),
  );

  // An object with Symbol.iterator is read as pairs, not as a record.
  const iterable = {
    *[Symbol.iterator]() {
      yield ["User-Agent", "Mozilla/5.0"];
      yield ["My-Example-Header", "CustomValue"];
    },
  };
  verify(iterable);

  // A fetch Headers object holds byte strings: values are decoded as UTF-8,
  // and a header that isn't UTF-8 is left out, so its member fails.
  const accented = signToken(
    { alg: "HS256", claims: { [ClaimKey.Cath]: { "X-Name": { [MatchType.Exact]: "José" } } } },
    HMAC_KEY,
  );
  const utf8 = (s) => String.fromCharCode(...new TextEncoder().encode(s));
  verifyToken(accented, "HS256", HMAC_KEY, { headers: new Headers([["X-Name", utf8("José")]]) });
  // As a plain pair, the string is taken as it is.
  verifyToken(accented, "HS256", HMAC_KEY, { headers: [["X-Name", "José"]] });
  assert.throws(
    () => verifyToken(accented, "HS256", HMAC_KEY, { headers: new Headers([["X-Name", "\u00ff"]]) }),
    (e) => e.code === "InvalidHeaderClaim" && /header X-Name is missing/.test(e.message),
  );
  // Messages quote neither the request's value nor the claim's.
  assert.throws(
    () => verifyToken(accented, "HS256", HMAC_KEY, { headers: [["X-Name", "secret-value"]] }),
    (e) => e.code === "InvalidHeaderClaim" && !/secret-value|José/.test(e.message),
  );

  // signToken refuses a cath it shouldn't issue.
  for (const cath of [
    {},
    { "User Agent": { [MatchType.Exact]: "x" } },
    new Map([["X-A", { [MatchType.Exact]: "x" }], ["x-a", { [MatchType.Exact]: "y" }]]),
    { "X-A": { [MatchType.Regex]: ["^\\d+$"] } },
  ]) {
    throwsCat(() => signToken({ alg: "HS256", claims: { [ClaimKey.Cath]: cath } }, HMAC_KEY), "MalformedClaim", "cath");
  }

  // Malformed headers are TypeErrors.
  for (const [headers, message] of [
    ["User-Agent: x", /must be a Headers object/],
    [42, /must be a Headers object/],
    [[["User-Agent"]], /options\.headers\[0\]: must be a \[name, value\] pair/],
    [[["User-Agent", 1]], /options\.headers\[0\]\[1\]: must be a string/],
    [{ "User-Agent": 1 }, /must be a string/],
    [{ "User-Agent": ["a", null] }, /\[1\]: must be a string/],
    [{ "User-Agent": "\ud800" }, /lone surrogate/],
  ]) {
    assert.throws(() => verify(headers), (e) => e instanceof TypeError && message.test(e.message), String(headers));
  }
});

test("cattpk is checked against clientCertificateKeys", () => {
  const other = new Uint8Array(
    crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" }),
  );
  const token = signToken({ alg: "HS256", claims: new Map([[ClaimKey.Cattpk, ES256.pub]]) }, HMAC_KEY);
  const verify = (options) => verifyToken(token, "HS256", HMAC_KEY, options);
  verify(); // ignored without the keys
  verify({ clientCertificateKeys: [other, ES256.pub] });
  throwsCat(() => verify({ clientCertificateKeys: [other] }), "InvalidTlsKeyClaim");
  throwsCat(() => verify({ clientCertificateKeys: [] }), "InvalidTlsKeyClaim");
  assert.throws(
    () => verify({ clientCertificateKeys: [new Uint8Array([1, 2])] }),
    (e) => e instanceof TypeError && /^options: clientCertificateKeys: key 0 /.test(e.message),
  );
  assert.throws(() => verify({ clientCertificateKeys: ES256.pub }), TypeError);
  assert.throws(() => verify({ clientCertificateKeys: ["key"] }), TypeError);
  // A malformed claim is malformed once the keys are given
  throwsCat(
    () => signToken({ alg: "HS256", claims: new Map([[ClaimKey.Cattpk, new Uint8Array([1])]]) }, HMAC_KEY),
    "MalformedClaim",
    "cattpk",
  );
  const bad = macClaims(new Map([[ClaimKey.Cattpk, new Uint8Array([1])]]));
  verifyToken(bad, "HS256", HMAC_KEY);
  throwsCat(() => decodeToken(bad).checkWellFormed({ clientCertificateKeys: [other] }), "MalformedClaim", "cattpk");
});

test("catgeocoord and catgeoalt are checked against clientLocation and clientAltitude", () => {
  const sign = (claims) =>
    signToken({ alg: "HS256", claims: new Map(claims), allowUnencryptedCatgeocoord: true }, HMAC_KEY);
  const verify = (token, options) => verifyToken(token, "HS256", HMAC_KEY, options);

  // 50 km around central San Francisco
  const coord = sign([[ClaimKey.Catgeocoord, [[37.7749, -122.4194, 50000]]]]);
  const at = (latitude, longitude) => ({ clientLocation: { latitude, longitude }, allowUnencryptedCatgeocoord: true });
  verify(coord); // ignored without the location
  verify(coord, at(37.8044, -122.2712)); // Oakland
  throwsCat(() => verify(coord, at(37.3382, -121.8863)), "InvalidGeoClaim"); // San Jose
  // Unencrypted, so malformed without the opt-out
  throwsCat(() => verify(coord, { clientLocation: { latitude: 37.8, longitude: -122.3 } }), "MalformedClaim", "catgeocoord");
  assert.throws(
    () => verify(coord, at(91, 0)),
    (e) => e instanceof TypeError && /^options: clientLocation: /.test(e.message),
  );
  assert.throws(() => verify(coord, { clientLocation: { latitude: 1 } }), TypeError);
  assert.throws(() => verify(coord, { clientLocation: { latitude: "1", longitude: 2 } }), TypeError);
  assert.throws(() => verify(coord, { clientLocation: [37, -122] }), TypeError);

  // 0 m to 400 m
  const alt = sign([[ClaimKey.Catgeoalt, [200, 200]]]);
  verify(alt);
  verify(alt, { clientAltitude: 0 });
  verify(alt, { clientAltitude: 400 });
  throwsCat(() => verify(alt, { clientAltitude: 400.5 }), "InvalidGeoClaim");
  assert.throws(() => verify(alt, { clientAltitude: NaN }), TypeError);
  assert.throws(() => verify(alt, { clientAltitude: "10" }), TypeError);
});

test("catalpn, catgeoiso3166 and geohash are checked only when their context is given", () => {
  const enc = (s) => new TextEncoder().encode(s);
  const sign = (claims, extra = {}) => signToken({ alg: "HS256", claims: new Map(claims), ...extra }, HMAC_KEY);
  const verify = (token, options) => verifyToken(token, "HS256", HMAC_KEY, options);

  // catalpn: membership, and unknown or no TLS fail closed
  const alpn = sign([[ClaimKey.Catalpn, [enc("h2"), enc("h3")]]]);
  verify(alpn);
  verify(alpn, { alpn: "h2" });
  verify(alpn, { alpn: enc("h3") });
  throwsCat(() => verify(alpn, { alpn: "http/1.1" }), "InvalidAlpnClaim");
  throwsCat(() => verify(alpn, { alpn: null }), "InvalidAlpnClaim");
  throwsCat(() => verify(alpn, { alpn: false }), "InvalidAlpnClaim");
  assert.throws(() => verify(alpn, { alpn: true }), TypeError);
  assert.throws(() => verify(alpn, { alpn: 2 }), TypeError);

  // catgeoiso3166: a country matches any region; a region needs that region
  const geo = sign([[ClaimKey.Catgeoiso3166, ["fr", "US-CA"]]]);
  verify(geo);
  verify(geo, { clientCountry: "FR" });
  verify(geo, { clientCountry: "us", clientRegion: "ca" });
  throwsCat(() => verify(geo, { clientCountry: "US", clientRegion: "NY" }), "InvalidGeoClaim");
  throwsCat(() => verify(geo, { clientCountry: "US" }), "InvalidGeoClaim");
  assert.throws(
    () => verify(geo, { clientRegion: "CA" }),
    (e) => e instanceof TypeError && /clientRegion needs clientCountry/.test(e.message),
  );
  assert.throws(() => verify(geo, { clientCountry: "ZZ" }), (e) => e instanceof TypeError && /clientCountry/.test(e.message));
  assert.throws(
    () => verify(geo, { clientCountry: "US-CA" }),
    (e) => e instanceof TypeError && /clientCountry: "US-CA" isn't a country code/.test(e.message),
  );

  // geohash: prefix match; longer than 4 characters needs opt-ins on both sides
  const hash = sign([[ClaimKey.Geohash, ["9q8y", "dr5r"]]]);
  verify(hash);
  verify(hash, { clientGeohash: "9q8yyk8yt" });
  throwsCat(() => verify(hash, { clientGeohash: "9q8z" }), "InvalidGeoClaim");
  assert.throws(() => verify(hash, { clientGeohash: "9qa" }), TypeError);
  throwsCat(() => sign([[ClaimKey.Geohash, ["9q8yy"]]]), "MalformedClaim", "geohash");
  const precise = sign([[ClaimKey.Geohash, ["9q8yy"]]], { allowUnencryptedPreciseGeohash: true });
  throwsCat(() => verify(precise, { clientGeohash: "9q8yyk" }), "MalformedClaim", "geohash");
  verify(precise, { clientGeohash: "9q8yyk", allowUnencryptedPreciseGeohash: true });
});

test("refuseUncheckedClaims refuses claims that restrict the request but aren't checked", () => {
  const enc = (s) => new TextEncoder().encode(s);
  const sign = (claims, extra = {}) => signToken({ alg: "HS256", claims: new Map(claims), ...extra }, HMAC_KEY);
  const verify = (token, options) => verifyToken(token, "HS256", HMAC_KEY, options);
  const strict = (extra = {}) => ({ refuseUncheckedClaims: true, ...extra });
  const unverified = (fn, pattern) =>
    assert.throws(fn, (e) => {
      assert.equal(e.code, "UnverifiedClaim", e.message);
      assert.match(e.message, pattern);
      return true;
    });

  const alpn = sign([[ClaimKey.Catalpn, [enc("h2")]]]);
  verify(alpn); // ignored by default
  verify(alpn, { refuseUncheckedClaims: false });
  unverified(
    () => verify(alpn, strict()),
    /^Unverified claim: catalpn: .* no alpn was given \(refuseUncheckedClaims\); pass it, list the claim in supportedClaims .* notRelevant/,
  );
  verify(alpn, strict({ alpn: "h2" }));
  throwsCat(() => verify(alpn, strict({ alpn: "h3" })), "InvalidAlpnClaim");
  verify(alpn, strict({ notRelevant: [ClaimKey.Catalpn] }));
  verify(alpn, strict({ supportedClaims: [ClaimKey.Catalpn] }));
  // Listed not relevant without strict mode, or with its context: a mistake
  assert.throws(() => verify(alpn, { notRelevant: [ClaimKey.Catalpn] }), TypeError);
  assert.throws(
    () => verify(alpn, strict({ alpn: "h2", notRelevant: [ClaimKey.Catalpn] })),
    (e) => e instanceof TypeError && /notRelevant lists catalpn, but its alpn was given/.test(e.message),
  );

  // catreplay names the JavaScript option that checks it
  const replay = sign([[ClaimKey.Catreplay, ReplayValue.Prohibited]]);
  unverified(() => verify(replay, strict()), /^Unverified claim: catreplay: .* no tokenSeenBefore was given .*; pass it/);
  verify(replay, strict({ tokenSeenBefore: false }));
  // 0 permits replay, so it restricts nothing; 2 asks for reuse detection
  verify(sign([[ClaimKey.Catreplay, ReplayValue.Permitted]]), strict());
  unverified(() => verify(sign([[ClaimKey.Catreplay, ReplayValue.ReuseDetection]]), strict()), /catreplay: /);

  // A malformed claim it would refuse is malformed, from checkWellFormed too
  const badReplay = macClaims(new Map([[ClaimKey.Catreplay, 3]]));
  verify(badReplay);
  throwsCat(() => verify(badReplay, strict()), "MalformedClaim", "catreplay");
  throwsCat(() => decodeToken(badReplay).checkWellFormed(strict()), "MalformedClaim", "catreplay");
  verify(badReplay, strict({ notRelevant: [ClaimKey.Catreplay] }));

  // moqt without the moqt option
  const moqt = signToken({ alg: "HS256", moqt: [{ actions: [MoqtAction.Setup] }] }, HMAC_KEY);
  unverified(() => verify(moqt, strict()), /^Unverified claim: moqt: .* no moqt was given .*; pass it, or list the claim in notRelevant/);
  verify(moqt, strict({ moqt: { action: MoqtAction.Setup } }));
  verify(moqt, strict({ notRelevant: [ClaimKey.Moqt] }));
  // moqtLabels says where strict mode looks, without a moqt request
  const moved = signToken({ alg: "HS256", moqt: [{ actions: [MoqtAction.Setup] }], moqtLabels: { moqt: -70001 } }, HMAC_KEY);
  verify(moved, strict()); // unknown under the default labels
  unverified(() => verify(moved, strict({ moqtLabels: { moqt: -70001 } })), /^Unverified claim: moqt: /);
  assert.throws(
    () => verify(moved, { moqtLabels: { moqt: -70001 } }),
    (e) => e instanceof TypeError && /moqtLabels needs options.moqt or refuseUncheckedClaims/.test(e.message),
  );
  assert.throws(
    () => verify(moved, strict({ moqtLabels: { moqt: 327, reval: 327 } })),
    (e) => e instanceof TypeError && /moqt and reval must be different labels/.test(e.message),
  );
  assert.throws(
    () => verify(moved, strict({ moqtRevalidation: 60 })),
    (e) => e instanceof TypeError && /moqtRevalidation needs options.moqt/.test(e.message),
  );

  // Supported and not relevant at once is a contradiction
  assert.throws(
    () => verify(alpn, strict({ supportedClaims: [ClaimKey.Catalpn], notRelevant: [ClaimKey.Catalpn] })),
    (e) => e instanceof TypeError && /notRelevant lists catalpn, but supportedClaims does too/.test(e.message),
  );
  // So is catreplay not relevant to a MoQ check, which reads it
  assert.throws(
    () => verify(moqt, strict({ moqt: { action: MoqtAction.Setup }, notRelevant: [ClaimKey.Catreplay] })),
    (e) =>
      e instanceof TypeError &&
      /^options: notRelevant lists catreplay, but moqt reads it \(.*\); pass tokenSeenBefore instead$/.test(e.message),
  );
  verify(replay, strict({ notRelevant: [ClaimKey.Catreplay] }));

  // catpor is never checked here: only notRelevant or supportedClaims exempt it
  const por = sign([[ClaimKey.Catpor, [0.5, Uint8Array.of(1, 2, 3, 4)]]]);
  verify(por);
  unverified(() => verify(por, strict({ alpn: "h2" })), /^Unverified claim: catpor: /);
  verify(por, strict({ supportedClaims: [ClaimKey.Catpor] }));
  verify(por, strict({ notRelevant: [ClaimKey.Catpor] }));

  // Claims that restrict nothing, and unknown keys, stay ignored
  verify(sign([[ClaimKey.Catifdata, "data"], [-70000, 1]], { catifResponse: true }), strict());
  assert.throws(() => verify(alpn, { refuseUncheckedClaims: 1 }), TypeError);
});

test("geohash is checked against clientLocation without clientGeohash", () => {
  const sign = (claims, extra = {}) => signToken({ alg: "HS256", claims: new Map(claims), ...extra }, HMAC_KEY);
  const verify = (token, options) => verifyToken(token, "HS256", HMAC_KEY, options);
  const at = (latitude, longitude, extra = {}) => ({ clientLocation: { latitude, longitude }, ...extra });

  // San Francisco is in 9q8y, Oakland in 9q9p, Paris in u09t
  const hash = sign([[ClaimKey.Geohash, ["9q8y", "u"]]]);
  verify(hash, at(37.7749, -122.4194));
  verify(hash, at(48.8566, 2.3522));
  throwsCat(() => verify(hash, at(37.8044, -122.2712)), "InvalidGeoClaim");
  // An explicit clientGeohash wins over the location
  verify(hash, at(37.8044, -122.2712, { clientGeohash: "9q8yyk" }));
  throwsCat(() => verify(hash, at(37.7749, -122.4194, { clientGeohash: "9q9p" })), "InvalidGeoClaim");
  // catgeocoord's opt-out isn't needed for geohash
  decodeToken(hash).checkWellFormed(at(37.7749, -122.4194));

  // Precise members still need the opt-out, encoded at their length
  const precise = sign([[ClaimKey.Geohash, ["9q8yyk"]]], { allowUnencryptedPreciseGeohash: true });
  throwsCat(() => verify(precise, at(37.7749, -122.4194)), "MalformedClaim", "geohash");
  throwsCat(() => decodeToken(precise).checkWellFormed(at(37.7749, -122.4194)), "MalformedClaim", "geohash");
  const allow = { allowUnencryptedPreciseGeohash: true };
  verify(precise, at(37.7749, -122.4194, allow));
  throwsCat(() => verify(precise, at(37.7849, -122.4094, allow)), "InvalidGeoClaim");
});

test("catm methods match exactly", () => {
  const token = signToken({ alg: "HS256", claims: new Map([[ClaimKey.Catm, ["GET"]]]) }, HMAC_KEY);
  verifyToken(token, "HS256", HMAC_KEY, { method: "GET" });
  throwsCat(() => verifyToken(token, "HS256", HMAC_KEY, { method: "get" }), "InvalidMethodClaim");
});

test("notRelevant is limited and can't contradict the context", () => {
  const bare = signToken({ alg: "HS256" }, HMAC_KEY);
  for (const key of [ClaimKey.Aud, ClaimKey.Catv, ClaimKey.Cnf, ClaimKey.Catreplay]) {
    assert.throws(() => verifyToken(bare, "HS256", HMAC_KEY, { notRelevant: [key] }), TypeError);
  }
  assert.throws(
    () => verifyToken(bare, "HS256", HMAC_KEY, { uri: "https://a.example/", notRelevant: [ClaimKey.Catu] }),
    TypeError,
  );
  assert.throws(() => verifyToken(bare, "HS256", HMAC_KEY, { notRelevant: ["catu"] }), TypeError);
});

test("ClaimKey.Geohash is the CTA-5009 key", () => {
  assert.equal(ClaimKey.Geohash, 282);
});

// --- CTA-5007-B A.3: the same claims signed three ways, against the Annex B
// keys. The published "ES256" key is on secp256k1 (an erratum); the tokens
// verify with the P-256 key for the same private scalar.

const ANNEX_B_HMAC_KEY_B64 = "i2p+my+r4Cne2k/1E/Isz6yP/RajEXBAtr+kMlbuZOc=";
const ANNEX_B_RSA_SPKI_B64 = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAkbPhQmOQgvp6FOfF5Awu83As7VE2PTbienLi7I82W6XUR4brJhEU5ZB7ihJsGzwVZpn+ZJxmWQmPkuGAmJPYClMXDvkkAxlziVAM8x7T17WUcqpuQYaHgBa8/7gy5bZafCQhfAy7sgE5bv7rEoCb+kwwnEt7fhq0XWd3cyj3xdhu1rpZ5/31ifKgEjgCJM3WRSi/6JmFV6IWLCsqNHc/pF+cAKMv2y3AP4/ql5iGxFiNsNmTqN+VVsuMxvidyXplsnJDD4L5ijICK05pK+5XwLeKFCHsDYwF0/K0VBsVXqzGdfomxGlVhThYt+zcdSbi6gjxSovpNRfB7nGuWxz1hH6E1J5U0VJvl0Z0OGCK1uUzwXAng4mEr09RAkukFRp6kFmUmDpxywByrtfNEBCkWtnlkSkm9IVDzlaH6byBIy434HSem5wwPBDvQ1qGeBPC44VtV1JmvQxDzJC7e7MQo6HL5XEHqaXWPhcYkoX4O5W2ToxlOduTEeimYxhCa/FfAgMBAAE=";
const DERIVED_P256_SPKI_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbg6feR1RyzBApHYf3SCYQlz00+9hNMFTO0w55NgvMqLcuMTM4fI3oJ4tjbLZI7ao6nvqmK7Tk18qr8c0gnOXHg==";
const A3 = [
  ["ES256", "0oRDoQEmoFghogQaZVPxABkBOKEDoQFyL2IwNGM4MGJmNzRmZjAyYjQvWEDVGGAUXf_umBNaCwvXTr6vu9zqIuK-N3Cn8AqMq7gJD9PE9V2NyR7Nswch-Y7tY6dDf6gCKGuUEoJXt1PfNudF", DERIVED_P256_SPKI_B64],
  ["PS256", "0oREoQE4JKBYIaIEGmVT8QAZATihA6EBci9iMDRjODBiZjc0ZmYwMmI0L1kBgAHDw7K6jWc72GXVM9Y0qkShGYZsT7fD6dW3wRKfd7NGM7_ZLizUT3PWOkbpHIOUlKM8XzfFrMO1bfldedskhlb556s2mRNUMwUl-dGYf6yEpcgRsX4vyR1qBuZropgm34-uAot-cdJ2rYibprOITlgVIFskFv_6egRLnPjoEF0hgMBLVAnnP8vqAb_OLGL3FR8WdxLdCom3X1ZpAysYqBMceTC-jdvbx9rNP8mKihlfMQx8zS57tRZNAuLBznPlNEuJjS4kZoIe8URDUYkL9YxU-oU2TX4lj3XSjv7OUaUvAyDNMen2zKCIFzs1m8wE1h1kz2b7JM0E2oFNGy1pBufQI3yjXBjrbwsKhum9tiHbiHeg70abLqWw6PRAVX2agI-YmQ1Fx_c3VZ6GksuUZvd4wOaRYzKSQAhlL7M26mktza6PQxyA5p5ANZrzymK0b4CYWEmgv07reJB_ocEBQ4SU9zEWudcqZle4DUgMRpLU-a-mZ5BAX84do5PTqsBNlQ", ANNEX_B_RSA_SPKI_B64],
  ["HS256", "0YRDoQEFoFghogQaZVPxABkBOKEDoQFyL2IwNGM4MGJmNzRmZjAyYjQvWCDrzYuMLoWS2FuuX2tHdGlm3EZczlfhU3_lNeALlWhE6Q", ANNEX_B_HMAC_KEY_B64],
];

test("CTA-5007-B A.3 tokens verify under every algorithm", () => {
  const uri = "https://cdn.example.com/b04c80bf74ff02b4/manifest.m3u8";
  for (const [alg, token, key] of A3) {
    const bytes = base64UrlDecode(token);
    verifyToken(bytes, alg, fromB64(key), { now: 1699999800, uri });
    throwsCat(() => verifyToken(bytes, alg, fromB64(key), { now: 1700000000, uri }), "Expired");
    throwsCat(
      () => verifyToken(bytes, alg, fromB64(key), { now: 1699999800, uri: "https://cdn.example.com/other/a.m3u8" }),
      "InvalidUriClaim",
    );
  }
});

test("error messages use the JavaScript option names", () => {
  const nip = signToken(
    { alg: "HS256", claims: new Map([[ClaimKey.Catnip, [64512]]]) },
    HMAC_KEY,
  );
  assert.throws(
    () => verifyToken(nip, "HS256", HMAC_KEY, { clientIp: "203.0.113.7", notRelevant: [ClaimKey.Catnip] }),
    (e) => e instanceof TypeError && /notRelevant/.test(e.message) && /clientIp/.test(e.message) && !/_/.test(e.message.replace(/options: /, "")),
  );
  assert.throws(
    () => verifyToken(nip, "HS256", HMAC_KEY),
    (e) => e.code === "UnverifiedClaim" && /clientIp or clientAsn/.test(e.message) && /notRelevant/.test(e.message),
  );
  const bound = signToken(
    { alg: "HS256", claims: new Map([[ClaimKey.Cnf, { 323: new Uint8Array(32) }]]) },
    HMAC_KEY,
  );
  assert.throws(
    () => verifyToken(bound, "HS256", HMAC_KEY),
    (e) => e.code === "UnverifiedClaim" && /dpopVerified/.test(e.message),
  );
});

test("byte arguments must be Uint8Arrays", () => {
  // wasm-bindgen would copy a string as zero bytes: as an HMAC key, a secret
  // anyone could MAC with.
  const zeroKey = new Uint8Array(32);
  const forged = signToken({ alg: "HS256" }, zeroKey);
  const stringKey = "abcdefghijklmnopqrstuvwxyzabcdef";
  for (const call of [
    () => verifyToken(forged, "HS256", stringKey),
    () => decodeToken(forged).verifySignature("HS256", stringKey),
    () => signToken({ alg: "HS256" }, stringKey),
    () => verifyToken(base64UrlEncode(forged), "HS256", zeroKey),
    () => decodeToken(Array.from(forged)),
    () => base64UrlEncode("abc"),
  ]) {
    assert.throws(call, (e) => e instanceof TypeError && /must be a Uint8Array/.test(e.message));
  }
  // A Node.js Buffer is a Uint8Array.
  verifyToken(Buffer.from(forged), "HS256", Buffer.from(zeroKey));
});

test("options that would silently disable a check are rejected", () => {
  const bare = signToken({ alg: "HS256" }, HMAC_KEY);
  assert.throws(() => verifyToken(bare, "HS256", HMAC_KEY, { audience: [] }), TypeError);
  assert.throws(
    () => verifyToken(bare, "HS256", HMAC_KEY, { verifyExp: false, requireExp: true }),
    TypeError,
  );
  throwsCat(() => verifyToken(bare, "HS256", HMAC_KEY, { requireExp: true }), "MissingClaim");
});

// wasm-bindgen enums map names to values and values back to names.
const enumValues = (e) => Object.values(e).filter((v) => typeof v === "number");

test("claimName and claimLabel cover every ClaimKey", () => {
  const names = new Set();
  for (const label of enumValues(ClaimKey)) {
    const name = claimName(label);
    assert.equal(typeof name, "string", `ClaimKey ${label}`);
    assert.equal(claimLabel(name), label, name);
    names.add(name);
  }
  assert.equal(names.size, enumValues(ClaimKey).length, "names are distinct");
  assert.equal(claimName(ClaimKey.Iss), "iss");
  assert.equal(claimName(ClaimKey.Catgeoiso3166), "catgeoiso3166");
  assert.equal(claimName(ClaimKey.Catnetprint), "catnetprint");
  assert.equal(claimName(ClaimKey.Moqt), "moqt");
  assert.equal(claimName(ClaimKey.MoqtReval), "moqt-reval");
  assert.equal(claimLabel("geohash"), ClaimKey.Geohash);
  for (const label of [0, 100, 324, -65539, 312.5, 2 ** 32 + 312, NaN, Infinity]) {
    assert.equal(claimName(label), undefined, String(label));
  }
  for (const name of ["", "Catu", "CATU", "MoqtReval", "moqt_reval", " iss", "alg"]) {
    assert.equal(claimLabel(name), undefined, name);
  }
});

test("claim names label a decoded payload", () => {
  const token = signToken(
    { alg: "HS256", iss: "issuer", exp: 2_000_000_000, moqtReval: 60, claims: { [ClaimKey.Catv]: 1, 900: "x" } },
    HMAC_KEY,
  );
  const named = new Set([...decodeToken(token).payload().keys()].map((label) => claimName(label) ?? label));
  assert.deepEqual(named, new Set(["iss", "exp", "catv", "moqt-reval", 900]));
});

test("header parameter and catreplay value names", () => {
  assert.equal(headerParamName(1), "alg");
  assert.equal(headerParamName(2), "crit");
  assert.equal(headerParamName(4), "kid");
  assert.equal(headerParamName(3), undefined);
  assert.equal(headerParamLabel("kid"), 4);
  assert.equal(headerParamLabel("KID"), undefined);
  const kid = decodeToken(signToken({ alg: "HS256", kid: "k" }, HMAC_KEY));
  assert.deepEqual([...kid.protectedHeader().keys()].map(headerParamName), ["alg", "kid"]);

  for (const value of enumValues(ReplayValue)) {
    assert.equal(replayValueFromName(replayValueName(value)), value);
  }
  assert.equal(replayValueName(ReplayValue.Permitted), "permitted");
  assert.equal(replayValueName(ReplayValue.Prohibited), "prohibited");
  assert.equal(replayValueName(ReplayValue.ReuseDetection), "reuse_detection");
  assert.equal(replayValueName(3), undefined);
  assert.equal(replayValueFromName("reuse-detection"), undefined);
  assert.equal(replayValueFromName("Prohibited"), undefined);
});

test("supportedClaims checks the format of claims verifyClaims doesn't act on", () => {
  // signToken refuses a malformed catr, so this token is encoded by hand.
  const badCatr = decodeToken(macClaims(new Map([[ClaimKey.Catr, 0]])));
  // Ignored by default, as an unsupported claim (CTA-5007-B 4.5).
  badCatr.verifyClaims();
  badCatr.checkWellFormed();
  const supporting = { supportedClaims: [ClaimKey.Catr] };
  throwsCat(() => badCatr.verifyClaims(supporting), "MalformedClaim", "catr");
  throwsCat(() => badCatr.checkWellFormed(supporting), "MalformedClaim", "catr");
  // Only claims verifyClaims doesn't otherwise check can be listed.
  for (const supportedClaims of [[ClaimKey.Catu], [-70000], "catr", [1.5]]) {
    assert.throws(() => badCatr.verifyClaims({ supportedClaims }), TypeError);
  }
  assert.throws(
    () => badCatr.verifyClaims({ supportedClaims: [ClaimKey.Catu] }),
    (e) => e instanceof TypeError && /supportedClaims/.test(e.message),
  );
  // A supported catgeocoord must be encrypted (4.6.15), so it's rejected
  // unless the non-conformant opt-out is set.
  const coord = decodeToken(macClaims(new Map([[ClaimKey.Catgeocoord, [[40, -74, 1000]]]])));
  coord.verifyClaims();
  const geo = { supportedClaims: [ClaimKey.Catgeocoord] };
  throwsCat(() => coord.verifyClaims(geo), "MalformedClaim", "catgeocoord");
  // The message names the JavaScript option, not a Rust one.
  assert.throws(
    () => coord.verifyClaims(geo),
    (e) => /allowUnencryptedCatgeocoord/.test(e.message) && !/::|TokenBuilder|allow_unencrypted/.test(e.message),
  );
  coord.verifyClaims({ ...geo, allowUnencryptedCatgeocoord: true });
});
