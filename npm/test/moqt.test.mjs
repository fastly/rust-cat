// Media over QUIC (draft-ietf-moq-c4m-02) tests for the built package.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ClaimKey,
  MoqtAction,
  ReplayValue,
  decodeToken,
  signToken,
  verifyToken,
} from "@fastly/common-access-token";

const KEY = new TextEncoder().encode("moqt-test-hmac-key-at-least-32-bytes");
const DRAFT_KEY = Uint8Array.from({ length: 32 }, (_, i) => i);
const fromHex = (hex) => new Uint8Array(Buffer.from(hex, "hex"));
const bytes = (s) => new TextEncoder().encode(s);

// Asserts `fn` throws a CatError with `code`; for "MalformedClaim", `claim`
// is the claim it names, and every other code has no `claim`.
function throwsCat(fn, code, claim) {
  assert.throws(fn, (e) => {
    assert.equal(e.name, "CatError", `expected a CatError, got ${e}`);
    assert.equal(e.code, code, e.message);
    assert.equal(e.claim, code === "MalformedClaim" ? claim : undefined, e.message);
    return true;
  });
}

/** The request a relay checks for `action`: only the names the action carries. */
function requestFor(action, namespace, track) {
  if (action === MoqtAction.Setup) return { action };
  if ([MoqtAction.PublishNamespace, MoqtAction.SubscribeNamespace, MoqtAction.SubscribeTracks].includes(action)) {
    return { action, namespace };
  }
  return { action, namespace, track };
}

// draft-ietf-moq-c4m-02 Appendix A.5 scope vectors, as in src/tests_moqt.rs:
// [action, namespace, track, expected] per test.
const SCOPE_VECTORS = [
  {
    "id": "moqt_publisher_exact",
    "cose": "d18448a201051063434154a0584aa301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008183820206824b6578616d706c652e636f6d45616c696365820146766964656f2d5820467c57ade72d6be629b745ef33d6e28ec38ba1ca8bd3feb851f3832af94fe686",
    "tests": [
      [
        2,
        [
          "example.com",
          "alice"
        ],
        "video-hd",
        true
      ],
      [
        6,
        [
          "example.com",
          "alice"
        ],
        "video-sd",
        true
      ],
      [
        6,
        [
          "example.com",
          "alice"
        ],
        "audio-main",
        false
      ],
      [
        4,
        [
          "example.com",
          "alice"
        ],
        "video-hd",
        false
      ],
      [
        6,
        [
          "example.com",
          "bob"
        ],
        "video-hd",
        false
      ]
    ]
  },
  {
    "id": "moqt_subscriber_prefix",
    "cose": "d18448a201051063434154a05845a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a10081828303040781820152636f6e666572656e63652e6578616d706c655820e0502202b8c01d5ab61508cd19b7dd943b287be0f26c3d37c12e583ca87a937b",
    "tests": [
      [
        4,
        [
          "conference.example.room1"
        ],
        "audio",
        true
      ],
      [
        7,
        [
          "conference.example.room2"
        ],
        "video",
        true
      ],
      [
        4,
        [
          "other.domain"
        ],
        "audio",
        false
      ],
      [
        6,
        [
          "conference.example.room1"
        ],
        "audio",
        false
      ]
    ]
  },
  {
    "id": "moqt_multi_scope",
    "cose": "d18448a201051063434154a05861a401781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008282820206824c6c6976652e6578616d706c654873747564696f2d61828204078182014c6c6976652e6578616d706c653a0001000119012c5820f1080af59a719fbcb7a036aa6f9714f52ada467b8c1677c87ade0fcfccaaf50f",
    "tests": [
      [
        6,
        [
          "live.example",
          "studio-a"
        ],
        "cam1",
        true
      ],
      [
        4,
        [
          "live.example.studio-b"
        ],
        "cam1",
        true
      ],
      [
        6,
        [
          "live.example",
          "studio-b"
        ],
        "cam1",
        false
      ],
      [
        2,
        [
          "other.example",
          "studio-a"
        ],
        "",
        false
      ]
    ]
  },
  {
    "id": "moqt_admin_wildcard",
    "cose": "d18448a201051063434154a05835a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a1008181890001020304050607085820172ebe07f227a41c319684ef916fdbf142d391fac6902e38bcdcfb3966b46a50",
    "tests": [
      [
        6,
        [
          "any.namespace"
        ],
        "any-track",
        true
      ],
      [
        8,
        [
          "any.namespace"
        ],
        "status",
        true
      ]
    ]
  },
  {
    "id": "moqt_suffix_match",
    "cose": "d18448a201051063434154a05846a301781868747470733a2f2f617574682e6578616d706c652e636f6d041a655542803a00010000a100818381048182024c2e6578616d706c652e636f6d8202462d617564696f5820602c1ceb2729485a2b5eb09249e254a41d42abd0b63b2846fd677d7fbf593920",
    "tests": [
      [
        4,
        [
          "cdn.example.com"
        ],
        "stream1-audio",
        true
      ],
      [
        4,
        [
          "cdn.example.com"
        ],
        "stream1-video",
        false
      ],
      [
        4,
        [
          "cdn.other.org"
        ],
        "stream1-audio",
        false
      ]
    ]
  }
];

test("draft-ietf-moq-c4m-02 A.5 scope vectors", () => {
  for (const vector of SCOPE_VECTORS) {
    const token = verifyToken(fromHex(vector.cose), "HS256", DRAFT_KEY, { verifyExp: false });
    assert.ok(token.moqtClaim(), vector.id);
    for (const [action, namespace, track, expected] of vector.tests) {
      const options = {
        verifyExp: false,
        // moqt_multi_scope carries moqt-reval 300.
        moqtRevalidation: 60,
        moqt: requestFor(action, namespace, track),
      };
      const label = `${vector.id}: ${action} ${namespace.join("/")} ${track}`;
      if (expected) {
        assert.doesNotThrow(() => token.verifyClaims(options), label);
      } else {
        assert.throws(() => token.verifyClaims(options), { code: "MoqtNotAuthorized" }, label);
      }
    }
  }
});

test("signing a moqt claim and reading it back", () => {
  const scopes = [
    {
      actions: [MoqtAction.PublishNamespace, MoqtAction.Publish],
      namespace: ["example.com", bytes("alice")],
      namespaceEnd: true,
      track: { prefix: "video-" },
    },
    { actions: [MoqtAction.Subscribe], namespace: [{ suffix: ".example.com" }] },
  ];
  const token = decodeToken(signToken({ alg: "HS256", moqt: scopes, moqtReval: 300 }, KEY));
  assert.deepEqual(token.moqtClaim(), [
    {
      actions: [2, 6],
      namespace: [{ exact: bytes("example.com") }, { exact: bytes("alice") }],
      namespaceEnd: true,
      track: { prefix: bytes("video-") },
    },
    { actions: [4], namespace: [{ suffix: bytes(".example.com") }], namespaceEnd: false },
  ]);
  assert.equal(token.moqtReval(), 300);
  // The same draft byte layout the Rust crate writes, at the placeholder label.
  assert.ok(token.claims().has(ClaimKey.Moqt));
  assert.equal(decodeToken(signToken({ alg: "HS256" }, KEY)).moqtClaim(), undefined);
});

test("verifying MoQ requests", () => {
  const bytes_ = signToken(
    {
      alg: "HS256",
      expiresIn: 60,
      moqt: [
        { actions: [MoqtAction.Setup] },
        {
          actions: [MoqtAction.Subscribe, MoqtAction.SubscribeTracks],
          namespace: ["live"],
          track: "public",
        },
      ],
    },
    KEY,
  );
  const verify = (moqt, extra = {}) => verifyToken(bytes_, "HS256", KEY, { moqt, ...extra });

  verify({ action: MoqtAction.Setup });
  verify({ action: MoqtAction.Subscribe, namespace: ["live"], track: "public" });
  throwsCat(
    () => verify({ action: MoqtAction.Subscribe, namespace: ["live"], track: "private" }),
    "MoqtNotAuthorized",
  );
  throwsCat(() => verify({ action: MoqtAction.Publish, namespace: ["live"], track: "public" }), "MoqtNotAuthorized");

  // SUBSCRIBE_TRACKS targets the namespace, so it's permitted, but it would
  // also deliver "private". moqtMatchesName filters what gets delivered.
  const token = verify({ action: MoqtAction.SubscribeTracks, namespace: ["live"] });
  assert.equal(token.moqtMatchesName(MoqtAction.SubscribeTracks, ["live"], "public"), true);
  assert.equal(token.moqtMatchesName(MoqtAction.SubscribeTracks, ["live"], "private"), false);
  assert.equal(token.moqtMatchesName(MoqtAction.Publish, ["live"], "public"), false);
  assert.equal(token.moqtMatchesName(MoqtAction.SubscribeTracks, [bytes("live")], bytes("public")), true);

  // A token with no moqt claim is denied once a MoQ request is checked.
  const plain = signToken({ alg: "HS256" }, KEY);
  throwsCat(() => verifyToken(plain, "HS256", KEY, { moqt: { action: MoqtAction.Setup } }), "MoqtNotAuthorized");
  assert.equal(decodeToken(plain).moqtMatchesName(MoqtAction.Setup, []), false);
});

test("moqt-reval needs a recipient that can revalidate often enough", () => {
  const token = signToken({ alg: "HS256", moqt: [{ actions: [MoqtAction.Setup] }], moqtReval: 30 }, KEY);
  const request = { action: MoqtAction.Setup };
  throwsCat(() => verifyToken(token, "HS256", KEY, { moqt: request }), "MoqtRevalidationUnsupported");
  throwsCat(() => verifyToken(token, "HS256", KEY, { moqt: request, moqtRevalidation: 60 }), "MoqtRevalidationUnsupported");
  verifyToken(token, "HS256", KEY, { moqt: request, moqtRevalidation: 30 });
});

test("cnf-bound tokens need a verified DPoP proof", () => {
  const token = signToken(
    {
      alg: "HS256",
      moqt: [{ actions: [MoqtAction.Setup] }],
      claims: { [ClaimKey.Cnf]: { 3: Uint8Array.of(1, 2, 3) } },
    },
    KEY,
  );
  const request = { action: MoqtAction.Setup };
  throwsCat(() => verifyToken(token, "HS256", KEY, { moqt: request }), "MoqtDpopRequired");
  verifyToken(token, "HS256", KEY, { moqt: request, dpopVerified: true });
});

test("single-connection tokens need cti and exp", () => {
  const moqt = [{ actions: [MoqtAction.Setup] }];
  const replay = { [ClaimKey.Catreplay]: ReplayValue.Prohibited };
  const request = { moqt: { action: MoqtAction.Setup }, tokenSeenBefore: false };
  // signToken won't sign it with a moqt claim, since MoQ verifiers reject it.
  throwsCat(() => signToken({ alg: "HS256", moqt, claims: replay }, KEY), "MalformedClaim", "catreplay");
  // Without one it signs (outside MoQ the rule doesn't apply), and the
  // verifier checks the rule before looking for the moqt claim.
  const without = signToken({ alg: "HS256", claims: replay }, KEY);
  assert.throws(
    () => verifyToken(without, "HS256", KEY, request),
    (e) => e.code === "MalformedClaim" && e.claim === "catreplay" && /requires both cti and exp/.test(e.message),
  );
  const withBoth = signToken({ alg: "HS256", moqt, claims: replay, cti: Uint8Array.of(9), expiresIn: 60 }, KEY);
  verifyToken(withBoth, "HS256", KEY, request);

  // A moqt claim given in spec.claims under moqtLabels.moqt is checked too.
  const moqtLabels = { moqt: -70000 };
  const raw = { ...replay, [-70000]: { 0: [[[MoqtAction.Setup]]] } };
  throwsCat(() => signToken({ alg: "HS256", claims: raw, moqtLabels, moqtReval: 0 }, KEY), "MalformedClaim", "catreplay");
  const labelled = signToken(
    { alg: "HS256", claims: raw, moqtLabels, moqtReval: 0, cti: Uint8Array.of(9), expiresIn: 60 },
    KEY,
  );
  verifyToken(labelled, "HS256", KEY, { ...request, moqtLabels });
});

test("moqt-reval is checked under the label moqtLabels.reval names", () => {
  const moqt = [{ actions: [MoqtAction.Setup] }];
  // Under a custom reval label, a malformed interval is refused.
  throwsCat(
    () => signToken({ alg: "HS256", moqt, moqtLabels: { reval: -70001 }, claims: new Map([[-70001, "soon"]]) }, KEY),
    "MalformedClaim",
    "moqt-reval",
  );
  // moqt under the default reval label, with reval moved: the scope isn't
  // read as an interval.
  const moqtLabels = { moqt: -65538, reval: -70001 };
  const token = signToken({ alg: "HS256", moqt, moqtLabels, moqtReval: 30 }, KEY);
  assert.equal(decodeToken(token).moqtReval(-70001), 30);
});

test("moqtReval can be a fraction of a second", () => {
  const token = decodeToken(signToken({ alg: "HS256", moqt: [{ actions: [MoqtAction.Setup] }], moqtReval: 0.5 }, KEY));
  assert.equal(token.moqtReval(), 0.5);
  assert.equal(token.payload().get(ClaimKey.MoqtReval), 0.5);
  assert.equal(decodeToken(signToken({ alg: "HS256", moqtReval: 30 }, KEY)).payload().get(ClaimKey.MoqtReval), 30);
  for (const bad of [-1, Number.NaN, Number.POSITIVE_INFINITY, "30"]) {
    assert.throws(() => signToken({ alg: "HS256", moqtReval: bad }, KEY), /non-negative number of seconds/);
  }
});

test("custom claim labels", () => {
  const labels = { moqt: -70000, reval: -70001 };
  const token = signToken(
    { alg: "HS256", moqt: [{ actions: [MoqtAction.Setup] }], moqtReval: 10, moqtLabels: labels },
    KEY,
  );
  const decoded = decodeToken(token);
  assert.equal(decoded.moqtClaim(), undefined);
  assert.deepEqual(decoded.moqtClaim(-70000), [{ actions: [1], namespace: [], namespaceEnd: false }]);
  assert.equal(decoded.moqtReval(-70001), 10);
  assert.equal(decoded.moqtMatchesName(MoqtAction.Setup, [], undefined, -70000), true);
  verifyToken(token, "HS256", KEY, {
    moqt: { action: MoqtAction.Setup },
    moqtLabels: labels,
    moqtRevalidation: 10,
  });
  // At the default labels, the token has no moqt claim.
  throwsCat(() => verifyToken(token, "HS256", KEY, { moqt: { action: MoqtAction.Setup } }), "MoqtNotAuthorized");
});

test("malformed MoQ input is rejected", () => {
  const sign = (spec) => signToken({ alg: "HS256", ...spec }, KEY);
  throwsCat(() => sign({ moqt: [] }), "MalformedClaim", "moqt");
  throwsCat(() => sign({ moqt: [{ actions: [] }] }), "MalformedClaim", "moqt");
  assert.throws(() => sign({ moqt: [{ actions: [1], tracks: "x" }] }), /unknown option "tracks"/);
  assert.throws(() => sign({ moqt: [{ actions: [1], track: { prefix: "a", suffix: "b" } }] }), /exactly one of/);
  assert.throws(() => sign({ moqt: [{ actions: [1], namespace: [42] }] }), TypeError);
  assert.throws(() => sign({ moqtLabels: { moqt: -1 } }), /set moqt or moqtReval too/);
  assert.throws(
    () => sign({ moqt: [{ actions: [1] }], claims: { [ClaimKey.Moqt]: 1 } }),
    /also set in spec.claims/,
  );
  assert.throws(
    () => sign({ moqtReval: 5, claims: { [ClaimKey.MoqtReval]: 1 } }),
    new RegExp(`^TypeError: spec.moqtReval: label ${ClaimKey.MoqtReval} is also set in spec.claims$`),
  );

  const token = sign({ moqt: [{ actions: [1] }] });
  assert.throws(() => verifyToken(token, "HS256", KEY, { moqt: { action: 99 } }), /unknown MoQ action 99/);
  // dpopVerified applies to every token, not just MoQ; the old name is gone.
  assert.throws(() => verifyToken(token, "HS256", KEY, { moqtDpopVerified: true }), /unknown option/);
  assert.throws(() => verifyToken(token, "HS256", KEY, { moqtRevalidation: 60 }), /moqtRevalidation needs options.moqt/);
  // Unknown actions never match, even when a scope lists them.
  const unknown = decodeToken(sign({ moqt: [{ actions: [99] }] }));
  assert.deepEqual(unknown.moqtClaim(), [{ actions: [99], namespace: [], namespaceEnd: false }]);
  assert.throws(() => unknown.moqtMatchesName(99, []), /unknown MoQ action 99/);
  // MoQ claims can't use registered-claim labels: reval at 4 would replace exp.
  assert.throws(() => sign({ moqtReval: 10, moqtLabels: { reval: 4 } }), /registered claim/);
  assert.throws(() => sign({ moqt: [{ actions: [1] }], moqtLabels: { moqt: 1 } }), /registered claim/);
  assert.throws(
    () => verifyToken(token, "HS256", KEY, { moqt: { action: MoqtAction.Setup }, moqtLabels: { reval: 7 } }),
    /registered claim/,
  );
  // moqt and moqt-reval need different labels; an omitted one counts as its default.
  assert.throws(
    () => sign({ moqt: [{ actions: [1] }], moqtReval: 5, moqtLabels: { moqt: 327, reval: 327 } }),
    (e) =>
      e instanceof TypeError &&
      e.message === "spec.moqtLabels: moqt and reval must be different labels (both 327)",
  );
  assert.throws(
    () => sign({ moqt: [{ actions: [1] }], moqtLabels: { moqt: ClaimKey.MoqtReval } }),
    (e) =>
      e instanceof TypeError &&
      e.message ===
        `spec.moqtLabels: moqt and reval must be different labels (both ${ClaimKey.MoqtReval}; ` +
          `omitted reval defaults to ${ClaimKey.MoqtReval})`,
  );
  assert.throws(
    () =>
      verifyToken(token, "HS256", KEY, {
        moqt: { action: MoqtAction.Setup },
        moqtLabels: { moqt: 327, reval: 327 },
      }),
    (e) =>
      e instanceof TypeError &&
      e.message === "options.moqtLabels: moqt and reval must be different labels (both 327)",
  );
  // A malformed claim throws when read.
  throwsCat(() => decodeToken(sign({ claims: { [ClaimKey.Moqt]: "nope" } })).moqtClaim(), "MalformedClaim", "moqt");
});
