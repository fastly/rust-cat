// Compile-only checks of the published TypeScript declarations
// (`npm run test:types`). Lines marked @ts-expect-error must fail to compile.

import {
  ClaimKey,
  FingerprintType,
  MatchType,
  UriComponent,
  decodeToken,
  signToken,
  verifyToken,
  type Algorithm,
  type CatError,
  type CborValue,
  type Token,
  type TokenSpec,
  type VerifyOptions,
} from "@fastly/common-access-token";

const key = new Uint8Array(32);
const alg: Algorithm = "HS256";

const spec: TokenSpec = {
  alg,
  kid: "key-1",
  aud: ["a", "b"],
  expiresIn: 60,
  claims: new Map<number, CborValue>([
    [ClaimKey.Catu, { [UriComponent.Host]: { [MatchType.Suffix]: ".example.com" } }],
    [ClaimKey.Catm, ["GET"]],
    [900, { tag: 52, value: new Uint8Array(4) }],
    [901, { float: 2 }],
    [902, 2n ** 60n],
    [903, null],
  ]),
};
const bytes: Uint8Array = signToken(spec, key);

const options: VerifyOptions = {
  issuer: "iss",
  uri: "https://cdn.example.com/a",
  fingerprint: { type: FingerprintType.JA4, value: "t13d" },
};
const token: Token = verifyToken(bytes, "HS256", key, options);
verifyToken(bytes, "ES256", key); // options are optional
const issuer: string | undefined = token.issuer;
const exp: number | undefined = token.expiration;
const kid: string | Uint8Array | undefined = token.keyId;
const tokenAlg: Algorithm | undefined = token.algorithm;
const claim: CborValue | undefined = token.claim(ClaimKey.Catu);
const claims: Map<number, CborValue> = token.claims();
decodeToken(bytes).verifyClaims();

try {
  verifyToken(bytes, "HS256", key);
} catch (e) {
  const err = e as CatError;
  if (err.code === "Expired" || err.code === "SignatureVerification") {
    console.log(err.message);
  }
}

// @ts-expect-error unknown algorithm
verifyToken(bytes, "HS512", key);
// @ts-expect-error misspelled option
verifyToken(bytes, "HS256", key, { expectedIssuer: "x" });
// @ts-expect-error alg is required
signToken({ iss: "x" }, key);
// @ts-expect-error booleans aren't CBOR claim values here
signToken({ alg, claims: new Map([[900, true]]) }, key);
// @ts-expect-error codes are a closed set
const badCode: CatError["code"] = "Nope";

export { issuer, exp, kid, tokenAlg, claim, claims, badCode };
