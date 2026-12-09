// Compile-only checks of the published TypeScript declarations
// (`npm run test:types`). Lines marked @ts-expect-error must fail to compile.

import {
  CatifReplace,
  ClaimKey,
  FingerprintType,
  MatchType,
  MoqtAction,
  ReplayValue,
  UriComponent,
  claimLabel,
  claimName,
  decodeToken,
  headerParamLabel,
  headerParamName,
  replayValueFromName,
  replayValueName,
  signToken,
  verifyToken,
  type Algorithm,
  type CatError,
  type CatErrorCategory,
  type CborMap,
  type CborValue,
  type CathClaim,
  type CathSpec,
  type CatifAction,
  type CatifActionSpec,
  type CatifClaim,
  type CatifHeaderValue,
  type CatifPart,
  type CatifSpec,
  type CatuClaim,
  type CatuSpec,
  type UriMatch,
  type MapKey,
  type MoqtScope,
  type MoqtScopeSpec,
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
  audience: ["cdn-a", "cdn-b"],
  uri: "https://cdn.example.com/a",
  fingerprint: { type: FingerprintType.JA4, value: "t13d" },
};
const token: Token = verifyToken(bytes, "HS256", key, options);
verifyToken(bytes, "ES256", key); // options are optional
// Request headers for cath: a fetch Headers object, pairs, or a record
verifyToken(bytes, "HS256", key, { headers: new Headers({ "user-agent": "x" }) });
verifyToken(bytes, "HS256", key, { headers: [["Accept", "a"], ["Accept", "b"]] });
verifyToken(bytes, "HS256", key, { headers: new Map([["Accept", "a"]]) });
verifyToken(bytes, "HS256", key, { headers: { Accept: ["a", "b"], "User-Agent": "x" } });
// @ts-expect-error header values are strings
verifyToken(bytes, "HS256", key, { headers: { "Content-Length": 1 } });
const issuer: string | undefined = token.issuer;
const aud: string | string[] | undefined = token.audience;
const exp: number | undefined = token.expiration;
const kid: string | Uint8Array | undefined = token.keyId;
const tokenAlg: Algorithm | undefined = token.algorithm;
const claim: CborValue | undefined = token.claim(ClaimKey.Catu);
const claims: Map<MapKey, CborValue> = token.claims();
const textClaim: CborValue | undefined = token.claim("note");
const labelSetClaim: CborValue | undefined = token.claim([322, "Location"]);
decodeToken(bytes).verifyClaims();
decodeToken(bytes).checkWellFormed({ clientIp: "192.0.2.1" });

// MoQ
const scopes: MoqtScopeSpec[] = [
  { actions: [MoqtAction.Subscribe], namespace: ["live", { prefix: new Uint8Array(1) }], track: { suffix: "-hd" } },
];
const moqtBytes = signToken({ alg, moqt: scopes, moqtReval: 60, moqtLabels: { moqt: -70000 } }, key);
const moqtToken = verifyToken(moqtBytes, "HS256", key, {
  moqt: { action: MoqtAction.Subscribe, namespace: ["live", "a"], track: "x-hd" },
  moqtRevalidation: 60,
  moqtLabels: { moqt: -70000 },
});
const decodedScopes: MoqtScope[] | undefined = moqtToken.moqtClaim(-70000);
const reval: number | undefined = moqtToken.moqtReval();
const deliverable: boolean = moqtToken.moqtMatchesName(MoqtAction.SubscribeTracks, ["live"], "x-hd");
const firstMatch = decodedScopes![0].namespace[0] as { exact: Uint8Array };
const asBytes: Uint8Array = firstMatch.exact;
// @ts-expect-error decoded matches are bytes, not strings
const notAString: string = firstMatch.exact;
// @ts-expect-error a MoQ request needs an action
verifyToken(moqtBytes, "HS256", key, { moqt: { namespace: ["live"] } });

try {
  verifyToken(bytes, "HS256", key);
} catch (e) {
  const err = e as CatError;
  if (err.code === "Expired" || err.code === "SignatureVerification") {
    console.log(err.message);
  }
  // Errors also carry a category, for choosing a response
  if (err.category === "Malformed" || err.category === "Untrusted" || err.category === "Recipient") {
    console.log(err.category);
  }
  // 0.8: a malformed claim has its own code, naming the claim
  if (err.code === "MalformedClaim") {
    const malformed: string | undefined = err.claim;
    console.log(malformed);
  }
}
// @ts-expect-error removed in 0.8: a malformed moqt claim is MalformedClaim
const removedMoqt: CatError["code"] = "InvalidMoqtClaim";
// @ts-expect-error removed in 0.8: a malformed catr claim is MalformedClaim
const removedRenewal: CatError["code"] = "InvalidRenewalClaim";
// @ts-expect-error claim is a string
const numericClaim: CatError["claim"] = 312;

// @ts-expect-error unknown algorithm
verifyToken(bytes, "HS512", key);
verifyToken(bytes, "HS256", key, { skipAudienceCheck: true });
verifyToken(bytes, "HS256", key, { audience: "me", allowMissingAud: true });
const unverified: CatError["code"] = "UnverifiedClaim";
const unsupported: CatError["code"] = "UnsupportedVersion";
verifyToken(bytes, "HS256", key, {
  skipCatvCheck: true,
  fingerprint: { type: FingerprintType.JA4, value: "x" },
  catnetprintLabel: ClaimKey.Catnetprint,
});
verifyToken(bytes, "HS256", key, {
  clientFingerprints: { [FingerprintType.JA3]: "e7d7", [FingerprintType.JA4]: "t13d" },
});
// @ts-expect-error fingerprints are strings
verifyToken(bytes, "HS256", key, { clientFingerprints: { [FingerprintType.JA4]: 1 } });
// @ts-expect-error misspelled option
verifyToken(bytes, "HS256", key, { expectedIssuer: "x" });
// @ts-expect-error alg is required
signToken({ iss: "x" }, key);
signToken({ alg, claims: new Map<number, CborValue>([[900, true]]) }, key);
const payload: Map<MapKey, CborValue> = token.payload();
const kidText: string | undefined = token.keyIdText;
// @ts-expect-error undefined isn't a CBOR claim value
signToken({ alg, claims: new Map([[900, undefined]]) }, key);
// @ts-expect-error codes are a closed set
const badCode: CatError["code"] = "Nope";
const unverifiable: CatErrorCategory = "Unverifiable";
const untrusted: CatErrorCategory = "Untrusted";
// @ts-expect-error categories are a closed set
const badCategory: CatError["category"] = "Forbidden";

export { unverified, issuer, aud, exp, kid, tokenAlg, claim, claims, badCode, reval, deliverable, asBytes, notAString, payload, kidText, removedMoqt, removedRenewal, numericClaim, unverifiable, untrusted, badCategory };

// Map types are keyed number | string, so text keys can be added later.
const textKeyed: CborMap = new Map<MapKey, CborValue>([[1, "a"], ["Location", "b"], [[1, "a"], 2n]]);
const objectTextKeyed: CborMap = { 1: "a", Location: "b" };
const simple: CborValue = { simple: 23 };
const objectKeyed: CborMap = { 1: "a" };

// 0.6.0 verify options and accessors
verifyToken(bytes, "HS256", key, {
  uri: "https://a.example/",
  method: "GET",
  clientIp: "203.0.113.7",
  clientAsn: 64512,
  allowUnencryptedPreciseCatnip: true,
  notRelevant: [ClaimKey.Catnetprint],
  supportedClaims: [ClaimKey.Catr, ClaimKey.Catif],
  dpopVerified: true,
});
// @ts-expect-error renamed to dpopVerified
verifyToken(bytes, "HS256", key, { moqtDpopVerified: true });
// Strict mode, with its exemptions
verifyToken(bytes, "HS256", key, {
  refuseUncheckedClaims: true,
  notRelevant: [ClaimKey.Catalpn],
  supportedClaims: [ClaimKey.Catpor],
});
// @ts-expect-error a boolean
verifyToken(bytes, "HS256", key, { refuseUncheckedClaims: "yes" });
const settings = decodeToken(bytes).dpopSettings();
if (settings) {
  const jti: "ignore" | "mayDetectReplay" = settings.jti;
  const window: number | undefined = settings.window;
}
const network: CatError["code"] = "InvalidNetworkClaim";
const geohash: number = ClaimKey.Geohash;

// Name lookups return undefined for unknown codes and names.
const catuName: string | undefined = claimName(ClaimKey.Catu);
const catuLabel: ClaimKey | undefined = claimLabel("catu");
const anyLabel: number | undefined = claimLabel("catu");
// @ts-expect-error the name may be undefined
const definiteName: string = claimName(1);
// @ts-expect-error the label may be undefined
const definiteLabel: number = claimLabel("iss");
// @ts-expect-error a label is a number
claimName("iss");
// @ts-expect-error a name is a string
claimLabel(1);
const kidName: string | undefined = headerParamName(4);
const kidLabel: number | undefined = headerParamLabel("kid");
const replayName: string | undefined = replayValueName(ReplayValue.ReuseDetection);
const replayValue: ReplayValue | undefined = replayValueFromName("reuse_detection");
// @ts-expect-error the value may be undefined
const definiteReplay: ReplayValue = replayValueFromName("prohibited");
// Typed catu
const catuSpec: CatuSpec = {
  host: { suffix: ".example.com" },
  path: [{ prefix: "/a" }, { regex: "^/a/([0-9]+)$", groups: [null] }],
  parent_path: { sha256: new Uint8Array(32) },
};
const catuToken = decodeToken(signToken({ alg, catu: catuSpec }, key));
const catuClaim: CatuClaim | undefined = catuToken.catuClaim();
const hostMatch = catuClaim?.host?.[0];
// @ts-expect-error unknown URI component
signToken({ alg, catu: { hostname: { exact: "a" } } }, key);
// @ts-expect-error unknown match kind
signToken({ alg, catu: { host: { equals: "a" } } }, key);
// @ts-expect-error hash matches are bytes
signToken({ alg, catu: { host: { sha256: "00" } } }, key);
// Typed cath
const cathSpec: CathSpec = {
  "User-Agent": { contains: "Mozilla" },
  "X-Tenant": [{ prefix: "t-" }, { regex: "^t-([0-9]+)$", groups: [null] }],
  "X-Present": [],
};
const cathToken = decodeToken(signToken({ alg, cath: cathSpec }, key));
const cathClaim: CathClaim | undefined = cathToken.cathClaim();
const agentMatch: UriMatch | undefined = cathClaim?.["User-Agent"]?.[0];
signToken({ alg, cath: cathClaim ?? {} }, key);
// @ts-expect-error unknown match kind
signToken({ alg, cath: { "X-A": { equals: "a" } } }, key);
// @ts-expect-error a header takes matches, not a string
signToken({ alg, cath: { "X-A": "a" } }, key);
// Typed catif
const catifSpec: CatifSpec = new Map<MapKey, CatifActionSpec>([
  [
    ClaimKey.Exp,
    {
      status: 307,
      headers: { Location: ["https://auth.example.net/?CAT=", { token: { [ClaimKey.Iss]: null } }] },
      kid: "abc123",
    },
  ],
  [[ClaimKey.Catnip, ClaimKey.Catgeoiso3166], { status: 451, headers: { "X-Reason": [CatifReplace.RejectedLabels] } }],
]);
signToken({ alg, catif: { [ClaimKey.Exp]: { status: 401, headers: {} } } }, key);
const catifToken = decodeToken(signToken({ alg, catif: catifSpec }, key));
const catifClaim: CatifClaim | undefined = catifToken.catifClaim();
const expAction: CatifAction | undefined = catifClaim?.get(ClaimKey.Exp);
const location: CatifHeaderValue | undefined = expAction?.headers?.Location;
const firstPart: CatifPart | undefined = Array.isArray(location) ? location[0] : undefined;
if (catifClaim) signToken({ alg, catif: catifClaim }, key);
// @ts-expect-error status is required
signToken({ alg, catif: { [ClaimKey.Exp]: { headers: {} } } }, key);
// @ts-expect-error a part is text, an integer or { token }
signToken({ alg, catif: { [ClaimKey.Exp]: { status: 307, headers: { A: [true] } } } }, key);
// @ts-expect-error a kid is text
signToken({ alg, catif: { [ClaimKey.Exp]: { status: 307, kid: new Uint8Array(1) } } }, key);
export { hostMatch, agentMatch, firstPart };
