import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import {
  clearTokenCache,
  type DataHandle,
  featuresOf,
  getToken,
  isRetryable,
  MAX_RETRY_WAIT_MS,
  type MethodContext,
  pointrErrorMessage,
  type PointrGlobalArgs,
  pointrRequest,
  retryWaitMs,
  scopePath,
  singleFeature,
} from "./_client.ts";
import {
  centroidOf,
  matchResources,
  MAX_REDACT_SCAN_CHARS,
  model,
  normalizeRoomName,
  REDACTED,
  redactSecrets,
  timing,
  writeCredentialErrors,
} from "./content.ts";

const LK_SENTINEL = "TESTSENTINEL_license_7c1e";
const PW_SENTINEL = "TESTSENTINEL_pw_44aa";
const g: PointrGlobalArgs = {
  baseUrl: "https://acme-api.pointr.cloud/",
  clientIdentifier: "cid-1",
  licenseKey: LK_SENTINEL,
  apiVersion: "v10",
  timeoutMs: 5000,
  maxRetries: 2,
};

interface Call {
  method: string;
  path: string;
  auth: string | null;
  body: string | null;
}

function b64url(o: unknown): string {
  return btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-")
    .replace(/\//g, "_");
}
const JWT = `x.${
  b64url({ roles: ["Sdk"], permissions: [], exp: 2000000000 })
}.y`;

function mockFetch(
  handler: (c: Call) => {
    status: number;
    body: unknown;
    headers?: Record<string, string>;
  },
  calls: Call[],
): () => void {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const h = new Headers(init?.headers);
    const call: Call = {
      method: init?.method ?? "GET",
      path: new URL(input.toString()).pathname,
      auth: h.get("authorization"),
      body: typeof init?.body === "string" ? init.body : null,
    };
    calls.push(call);
    const r = call.path.endsWith("/auth/token")
      ? { status: 200, body: { access_token: JWT, expires_in: 7200 } }
      : handler(call);
    return Promise.resolve(
      new Response(r.body === null ? "" : JSON.stringify(r.body), {
        status: r.status,
        headers: (r as { headers?: Record<string, string> }).headers,
      }),
    );
  }) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

const written: { spec: string; name: string; data: Record<string, unknown> }[] =
  [];
const logs: string[] = [];
function ctx(globalArgs: PointrGlobalArgs = g): MethodContext {
  return {
    globalArgs,
    logger: { info: (m, p) => logs.push(m + JSON.stringify(p ?? {})) },
    writeResource: (spec, name, data): Promise<DataHandle> => {
      written.push({ spec, name, data });
      return Promise.resolve({ name });
    },
  };
}
function reset() {
  written.length = 0;
  logs.length = 0;
  clearTokenCache();
}
function noSecrets(calls: Call[]) {
  const blob = JSON.stringify(written) + logs.join("");
  assert(!blob.includes(LK_SENTINEL), "license key leaked into data or logs");
  assert(!blob.includes(PW_SENTINEL), "password leaked into data or logs");
  assert(!blob.includes(JWT), "token leaked into data or logs");
  for (const c of calls.filter((c) => !c.path.endsWith("/auth/token"))) {
    assert(!c.body?.includes(LK_SENTINEL));
  }
}

const poi = (fid: string, name: string, eid?: string) => ({
  type: "Feature",
  properties: {
    fid,
    name,
    eid,
    mainType: "room",
    subType: "meeting-room",
    sid: "s1",
    bid: "b1",
    lvl: 1,
  },
  geometry: {
    type: "Polygon",
    coordinates: [[[0, 0], [2, 0], [2, 2], [0, 2]]],
  },
});

Deno.test("token exchange uses client credentials JSON and caches", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 200, body: { type: "FeatureCollection", features: [] } }),
    calls,
  );
  try {
    await model.methods.checkAuth.execute({}, ctx());
    await model.methods.listPois.execute(
      { siteId: "s1", stage: "published", writeEach: false },
      ctx(),
    );
    const tok = calls.filter((c) => c.path.endsWith("/auth/token"));
    assertEquals(tok.length, 1);
    assertEquals(tok[0].path, "/api/v10/identity/clients/cid-1/auth/token");
    assertEquals(JSON.parse(tok[0].body!), {
      grant_type: "client_credentials",
      client_id: "cid-1",
      client_secret: LK_SENTINEL,
    });
    assertEquals(calls[1].auth, `Bearer ${JWT}`);
    assertEquals(
      calls[1].path,
      "/api/v10/content/published/clients/cid-1/sites/s1/pois",
    );
    const auth = written.find((w) => w.spec === "authCheck")!;
    assertEquals(auth.data.roles, ["Sdk"]);
    noSecrets(calls);
  } finally {
    restore();
  }
});

Deno.test("password grant is chosen when username and password are set", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(() => ({ status: 200, body: [] }), calls);
  try {
    await model.methods.checkAuth.execute(
      {},
      ctx({ ...g, username: "svc@example.com", password: PW_SENTINEL }),
    );
    assertEquals(JSON.parse(calls[0].body!).grant_type, "password");
    noSecrets(calls);
  } finally {
    restore();
  }
});

Deno.test("errors read both envelopes and never carry the secret", async () => {
  assertEquals(pointrErrorMessage({ message: "nope" }), "nope");
  assertEquals(
    pointrErrorMessage({ error: { code: "E1", message: "bad" } }),
    "E1: bad",
  );
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 403, body: { error: { message: "forbidden" } } }),
    calls,
  );
  try {
    const err = await assertRejects(() =>
      model.methods.publishSite.execute(
        { siteId: "s1", dryRun: true, waitSeconds: 0 },
        ctx(),
      )
    );
    assert(String(err).includes("HTTP 403"));
    assert(!String(err).includes(LK_SENTINEL));
  } finally {
    restore();
  }
});

Deno.test("published POIs refuse building scope", async () => {
  reset();
  await assertRejects(() =>
    model.methods.listPois.execute(
      { siteId: "s1", buildingId: "b1", stage: "published", writeEach: false },
      ctx(),
    )
  );
});

Deno.test("scopePath builds draft level paths and requires building for level", () => {
  assertEquals(
    scopePath(g, "draft", { siteId: "s1", buildingId: "b1", level: 2 }),
    "content/draft/clients/cid-1/sites/s1/buildings/b1/levels/2",
  );
  let threw = false;
  try {
    scopePath(g, "draft", { siteId: "s1", level: 2 });
  } catch {
    threw = true;
  }
  assert(threw);
});

Deno.test("upsertFeatures dry run never writes and never POSTs", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 200, body: { features: [poi("f1", "A")] } }),
    calls,
  );
  try {
    await model.methods.upsertFeatures.execute(
      {
        siteId: "s1",
        features: [poi("f1", "A2"), poi("f2", "B")],
        dryRun: true,
      },
      ctx(),
    );
    assert(
      calls.every((c) => c.method === "GET" || c.path.endsWith("/auth/token")),
    );
    const cs = written.find((w) => w.spec === "changeSet")!.data;
    assertEquals([cs.creates, cs.updates, cs.applied], [1, 1, false]);

    reset();
    calls.length = 0;
    await model.methods.upsertFeatures.execute(
      { siteId: "s1", features: [poi("f2", "B")], dryRun: false },
      ctx(),
    );
    const writes = calls.filter((c) =>
      c.method !== "GET" && !c.path.endsWith("/auth/token")
    );
    assertEquals(writes.map((c) => c.method), ["PUT"]);
    assertEquals(
      writes[0].path,
      "/api/v10/content/draft/clients/cid-1/sites/s1/features",
    );
  } finally {
    restore();
  }
});

Deno.test("setExternalIds refuses duplicates and PUTs only changed features", async () => {
  reset();
  await assertRejects(() =>
    model.methods.setExternalIds.execute(
      {
        assignments: [{ fid: "a", eid: "x" }, { fid: "b", eid: "x" }],
        dryRun: true,
      },
      ctx(),
    )
  );
  const calls: Call[] = [];
  const restore = mockFetch((c) => ({
    status: 200,
    body: c.path.endsWith("/f1") ? poi("f1", "A", "r1") : poi("f2", "B"),
  }), calls);
  try {
    await model.methods.setExternalIds.execute(
      {
        assignments: [{ fid: "f1", eid: "r1" }, { fid: "f2", eid: "r2" }],
        dryRun: false,
      },
      ctx(),
    );
    const puts = calls.filter((c) => c.method === "PUT");
    assertEquals(puts.length, 1);
    assertEquals(JSON.parse(puts[0].body!).properties.eid, "r2");
    const cs = written.find((w) => w.spec === "changeSet")!.data;
    assertEquals(cs.failed, 0);
    assertEquals(
      (cs.items as { status: string }[]).map((i) => i.status),
      ["unchanged", "applied"],
    );
  } finally {
    restore();
  }
});

Deno.test("matchResources precedence: override, eid, name, mailbox; ambiguity reported", () => {
  const pois = [
    {
      fid: "p1",
      eid: "r1",
      name: "Huddle 1",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p2",
      eid: null,
      name: "Board Room",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p3",
      eid: null,
      name: "Training",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p4",
      eid: null,
      name: "Focus",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p5",
      eid: null,
      name: "Focus",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p6",
      eid: null,
      name: "Lab",
      type: "room",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
  ];
  const r = matchResources(pois, [
    { id: "r1", name: "Anything" },
    { id: "r2", name: "Board Conference Room" },
    { id: "r3", name: "ACME-MTR-Training", email: "training@example.com" },
    { id: "r4", name: "Focus" },
    { id: "r5", name: "Nowhere" },
    { id: "r6", name: "Renamed" },
  ], [{ resourceId: "r6", fid: "p6" }]);
  const by = Object.fromEntries(
    r.matches.map((m) => [m.resourceId, [m.fid, m.method]]),
  );
  assertEquals(by.r1, ["p1", "eid"]);
  assertEquals(by.r2, ["p2", "name"]);
  assertEquals(by.r3, ["p3", "email"]);
  assertEquals(by.r6, ["p6", "override"]);
  assertEquals(r.ambiguous.map((a) => a.resourceId), ["r4"]);
  assertEquals(r.unmatched.map((u) => u.resourceId), ["r5"]);
  assert(!r.proposedExternalIds.some((p) => p.fid === "p1"));
  assertEquals(Object.keys(r.links).length, r.matches.length);
  for (const m of r.matches) assertEquals(r.links[m.fid], m.resourceId);
  assertEquals(JSON.parse(r.linksJson), r.links);
  assertEquals(normalizeRoomName("The Board Conf. Room"), "board");
});

Deno.test("matchResources keeps the latest record per id and treats empty fields as absent", () => {
  const pois = [
    {
      fid: "p1",
      eid: null,
      name: "Main Conference Room",
      type: "meeting-space",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
    {
      fid: "p2",
      eid: null,
      name: "Training",
      type: "meeting-space",
      sid: null,
      bid: null,
      lvl: 1,
      centroid: null,
    },
  ];
  const r = matchResources(pois, [
    { id: "r1", name: "Acme Main Conference Room" },
    { id: "r1", name: "Main Conference Room", email: "" },
    { id: "r2", name: "", email: "training@contoso.com" },
  ]);
  assertEquals(r.matches.map((m) => [m.resourceId, m.method]), [
    ["r1", "name"],
    ["r2", "email"],
  ]);
  assertEquals(r.unmatched.length, 0);
});

Deno.test("matchResources method rejects a resource without an id", () => {
  const method = model.methods.matchResources;
  assert(
    !method.arguments.safeParse({ pois: [], resources: [{ name: "No id" }] })
      .success,
  );
});

Deno.test("a non-https baseUrl is refused before any credential is sent", async () => {
  clearTokenCache();
  let called = false;
  const orig = globalThis.fetch;
  globalThis.fetch = (() => {
    called = true;
    return Promise.resolve(new Response("{}"));
  }) as typeof fetch;
  try {
    await assertRejects(
      () => getToken({ ...g, baseUrl: "http://acme-api.pointr.cloud" }),
      Error,
      "https://",
    );
    assert(!called);
  } finally {
    globalThis.fetch = orig;
  }
});

const editor: PointrGlobalArgs = {
  ...g,
  licenseKey: undefined,
  username: "svc@example.com",
  password: PW_SENTINEL,
};

Deno.test("setExternalIds records a partial failure, writes the changeSet, then throws", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch((c) => {
    if (c.method === "PUT" && c.path.endsWith("/f2")) {
      return { status: 422, body: { message: "eid rejected" } };
    }
    const fid = c.path.split("/").pop()!;
    return { status: 200, body: poi(fid, fid.toUpperCase()) };
  }, calls);
  try {
    const err = await assertRejects(() =>
      model.methods.setExternalIds.execute(
        {
          assignments: [
            { fid: "f1", eid: "r1" },
            { fid: "f2", eid: "r2" },
            { fid: "f3", eid: "r3" },
          ],
          dryRun: false,
        },
        ctx(editor),
      )
    );
    assertStringIncludes(String(err), "1 of 3 item(s) failed (2 applied)");
    const cs = written.find((w) => w.spec === "changeSet")!.data;
    assertEquals(cs.applied, true);
    assertEquals(cs.failed, 1);
    const items = cs.items as {
      fid: string;
      status: string;
      error: string | null;
    }[];
    assertEquals(items.map((i) => [i.fid, i.status]), [
      ["f1", "applied"],
      ["f2", "failed"],
      ["f3", "applied"],
    ]);
    assertStringIncludes(items[1].error!, "HTTP 422");
    assertEquals(
      calls.filter((c) => c.method === "PUT").length,
      3,
      "later items still run",
    );
    noSecrets(calls);
  } finally {
    restore();
  }
});

Deno.test("setExternalIds dry run plans without writing", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({
      status: 200,
      body: { type: "FeatureCollection", features: [poi("f1", "A")] },
    }),
    calls,
  );
  try {
    await model.methods.setExternalIds.execute(
      { assignments: [{ fid: "f1", eid: "r1" }], dryRun: true },
      ctx(editor),
    );
    assert(
      calls.every((c) => c.method === "GET" || c.path.endsWith("/auth/token")),
    );
    const cs = written.find((w) => w.spec === "changeSet")!.data;
    assertEquals(cs.applied, false);
    assertEquals((cs.items as { status: string }[])[0].status, "planned");
  } finally {
    restore();
  }
});

Deno.test("listWebhooks redacts credentials recursively in configurations and deliveries", async () => {
  reset();
  const calls: Call[] = [];
  const HOOK_SENTINEL = ["TESTSENTINEL", "hook", "91f0"].join("_");
  const restore = mockFetch((c) => {
    if (c.path.endsWith("/webhook-configurations")) {
      return {
        status: 200,
        body: [{
          id: "w1",
          url: `https://hooks.example.com/in?sig=${HOOK_SENTINEL}&site=s1`,
          headerName: "X-Api-Key",
          headerValue: HOOK_SENTINEL,
          secret: HOOK_SENTINEL,
          auth: { token: HOOK_SENTINEL, scheme: "Bearer" },
          headers: [{ name: "X-Custom-Auth", value: HOOK_SENTINEL }],
          extraHeaders: [{ name: "Authorization", value: HOOK_SENTINEL }],
          enabled: true,
        }],
      };
    }
    return {
      status: 200,
      body: {
        totalCount: 1,
        webhooks: [{
          id: "d1",
          statusCode: 200,
          request: {
            headers: {
              Authorization: `Bearer ${HOOK_SENTINEL}`,
              "X-Api-Key": HOOK_SENTINEL,
            },
            body: { event: "content.published", apiKey: HOOK_SENTINEL },
          },
          targetUrl:
            `https://user:${HOOK_SENTINEL}@hooks.example.com/x?token=${HOOK_SENTINEL}`,
        }],
      },
    };
  }, calls);
  try {
    await model.methods.listWebhooks.execute({ pageSize: 10 }, ctx());
    const w = written.find((x) => x.spec === "webhooks")!.data;
    const blob = JSON.stringify(w);
    assert(!blob.includes(HOOK_SENTINEL), `secret leaked: ${blob}`);
    const cfg = (w.configurations as Record<string, unknown>[])[0];
    assertEquals(cfg.headerValue, REDACTED);
    assertEquals(cfg.headerName, "X-Api-Key", "header names stay readable");
    assertEquals(cfg.enabled, true);
    assertEquals((cfg.auth as Record<string, unknown>).scheme, "Bearer");
    assertStringIncludes(String(cfg.url), "site=s1");
    assertEquals(
      (cfg.headers as Record<string, unknown>[])[0].name,
      "X-Custom-Auth",
    );
    const d = (w.deliveries as Record<string, unknown>[])[0];
    assertEquals(d.statusCode, 200);
    assertEquals(
      ((d.request as Record<string, unknown>).body as Record<string, unknown>)
        .event,
      "content.published",
    );
    assertEquals(w.totalDeliveries, 1);
  } finally {
    restore();
  }
});

Deno.test("listWebhooks fails on an unrecognised configuration envelope", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 200, body: { data: { unexpected: true } } }),
    calls,
  );
  try {
    await assertRejects(
      () => model.methods.listWebhooks.execute({ pageSize: 10 }, ctx()),
      Error,
      "Unrecognised Pointr webhook-configurations response",
    );
    assertEquals(written.length, 0, "no empty record is written");
  } finally {
    restore();
  }
});

Deno.test("redactSecrets leaves ordinary values alone", () => {
  const plain = {
    id: "w1",
    name: "Publish hook",
    url: "https://hooks.example.com/in?site=s1",
    count: 3,
  };
  assertEquals(redactSecrets(plain), plain);
});

Deno.test("publishSite with dryRun false publishes once and polls until completed", async () => {
  reset();
  const saved = timing.publishPollMs;
  timing.publishPollMs = 1;
  const calls: Call[] = [];
  let polls = 0;
  const restore = mockFetch((c) => {
    if (c.path.endsWith("/publish-contents")) {
      return { status: 202, body: null };
    }
    polls++;
    return {
      status: 200,
      body: { status: polls < 3 ? "InProgress" : "Completed" },
    };
  }, calls);
  try {
    await model.methods.publishSite.execute(
      { siteId: "s1", dryRun: false, waitSeconds: 30 },
      ctx(editor),
    );
    const posts = calls.filter((c) =>
      c.method === "POST" && !c.path.endsWith("/auth/token")
    );
    assertEquals(posts.length, 1);
    assertEquals(
      posts[0].path,
      "/api/v10/content/publisher/clients/cid-1/sites/s1/publish-contents",
    );
    assertEquals(polls, 3, "one before read plus polls until Completed");
    const ps = written.find((w) => w.spec === "publishStatus")!.data;
    assertEquals(ps.status, "Completed");
    assertEquals(ps.dryRun, false);
    noSecrets(calls);
  } finally {
    timing.publishPollMs = saved;
    restore();
  }
});

Deno.test("publishSite throws after recording a failed publish", async () => {
  reset();
  const saved = timing.publishPollMs;
  timing.publishPollMs = 1;
  const calls: Call[] = [];
  let polls = 0;
  const restore = mockFetch((c) => {
    if (c.path.endsWith("/publish-contents")) {
      return { status: 202, body: null };
    }
    polls++;
    return { status: 200, body: { status: polls < 2 ? "Idle" : "Failed" } };
  }, calls);
  try {
    await assertRejects(
      () =>
        model.methods.publishSite.execute({
          siteId: "s1",
          dryRun: false,
          waitSeconds: 30,
        }, ctx(editor)),
      Error,
      "failed",
    );
    assertEquals(
      written.find((w) => w.spec === "publishStatus")!.data.status,
      "Failed",
    );
  } finally {
    timing.publishPollMs = saved;
    restore();
  }
});

Deno.test("a 401 re-authenticates once with a fresh token, then succeeds", async () => {
  reset();
  const calls: Call[] = [];
  let n = 0;
  const restore = mockFetch(() => {
    n++;
    return n === 1 ? { status: 401, body: { message: "expired" } } : {
      status: 200,
      body: { type: "FeatureCollection", features: [poi("f1", "A")] },
    };
  }, calls);
  try {
    await model.methods.listPois.execute({
      siteId: "s1",
      stage: "published",
      writeEach: false,
    }, ctx());
    assertEquals(
      calls.filter((c) => c.path.endsWith("/auth/token")).length,
      2,
      "token re-fetched",
    );
    assertEquals(calls.filter((c) => c.path.endsWith("/pois")).length, 2);
    assertEquals(written.find((w) => w.spec === "poiIndex")!.data.count, 1);
  } finally {
    restore();
  }
});

Deno.test("a 401 that survives re-authentication is reported", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 401, body: { message: "bad" } }),
    calls,
  );
  try {
    await assertRejects(
      () => pointrRequest(g, "content/published/x"),
      Error,
      "HTTP 401",
    );
    assertEquals(
      calls.filter((c) => !c.path.endsWith("/auth/token")).length,
      2,
    );
  } finally {
    restore();
  }
});

Deno.test("429 and GET 5xx are retried with Retry-After; a POST 5xx is not", async () => {
  reset();
  const calls: Call[] = [];
  let n = 0;
  const restore = mockFetch((c) => {
    if (c.method === "POST") return { status: 503, body: { message: "busy" } };
    n++;
    if (n === 1) {
      return { status: 429, body: null, headers: { "retry-after": "0.01" } };
    }
    if (n === 2) {
      return { status: 502, body: null, headers: { "retry-after": "0.01" } };
    }
    return { status: 200, body: [] };
  }, calls);
  try {
    assertEquals(await pointrRequest(g, "content/published/x"), []);
    assertEquals(n, 3);
    await assertRejects(
      () =>
        pointrRequest(g, "content/publisher/y", { method: "POST", body: {} }),
      Error,
      "HTTP 503",
    );
    assertEquals(
      calls.filter((c) =>
        c.method === "POST" && !c.path.endsWith("/auth/token")
      ).length,
      1,
    );
  } finally {
    restore();
  }
  assert(isRetryable("PUT", 500));
  assert(isRetryable("POST", 429));
  assert(!isRetryable("POST", 500));
  assertEquals(retryWaitMs("7200", 0), MAX_RETRY_WAIT_MS);
  assertEquals(retryWaitMs(null, 1), 2000);
});

Deno.test("retries stop at maxRetries and surface the last status", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({
      status: 429,
      body: { message: "slow" },
      headers: { "retry-after": "0.01" },
    }),
    calls,
  );
  try {
    await assertRejects(
      () => pointrRequest({ ...g, maxRetries: 1 }, "content/published/x"),
      Error,
      "HTTP 429",
    );
    assertEquals(
      calls.filter((c) => !c.path.endsWith("/auth/token")).length,
      2,
    );
  } finally {
    restore();
  }
});

Deno.test("network failures carry the error name and message", async () => {
  reset();
  const orig = globalThis.fetch;
  globalThis.fetch = (() =>
    Promise.reject(
      new TypeError("error sending request: dns error"),
    )) as typeof fetch;
  try {
    await assertRejects(
      () => getToken(g),
      Error,
      "HTTP 0 (TypeError: error sending request: dns error)",
    );
  } finally {
    globalThis.fetch = orig;
  }
});

Deno.test("featuresOf and singleFeature throw on unrecognised envelopes", () => {
  assertEquals(
    featuresOf({ result: { features: [{ type: "Feature" }] } }).length,
    1,
  );
  assertEquals(featuresOf([]).length, 0);
  let msg = "";
  try {
    featuresOf({ data: [] });
  } catch (e) {
    msg = String(e);
  }
  assertStringIncludes(msg, "keys [data]");
  let threw = false;
  try {
    featuresOf(null);
  } catch {
    threw = true;
  }
  assert(threw);
  assertEquals(singleFeature(poi("f1", "A")).properties?.fid, "f1");
  assertEquals(
    singleFeature({ features: [poi("f2", "B")] }).properties?.fid,
    "f2",
  );
  threw = false;
  try {
    singleFeature({ features: [] });
  } catch {
    threw = true;
  }
  assert(threw);
});

Deno.test("listPois fails instead of writing an empty index for an unknown body", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch(
    () => ({ status: 200, body: { wrapped: { features: [] } } }),
    calls,
  );
  try {
    await assertRejects(
      () =>
        model.methods.listPois.execute({
          siteId: "s1",
          stage: "published",
          writeEach: false,
        }, ctx()),
      Error,
      "Unrecognised Pointr response",
    );
    assertEquals(written.length, 0);
  } finally {
    restore();
  }
});

Deno.test("centroidOf is always two-dimensional and rejects malformed positions", () => {
  assertEquals(centroidOf({ type: "Point", coordinates: [1, 2, 30] }), [1, 2]);
  assertEquals(centroidOf({ type: "Point", coordinates: [1] }), null);
  assertEquals(centroidOf({ type: "Point", coordinates: ["1", 2] }), null);
  assertEquals(
    centroidOf({
      type: "Polygon",
      coordinates: [[[0, 0, 5], [2, 0, 5], [2, 2, 5], [0, 2, 5]]],
    }),
    [1, 1],
  );
  assertEquals(
    centroidOf({ type: "Polygon", coordinates: [[[0, 0], [2]]] }),
    null,
  );
  assertEquals(
    centroidOf({
      type: "MultiPolygon",
      coordinates: [[[[0, 0], [4, 0], [4, 4], [0, 4]]]],
    }),
    [2, 2],
  );
  assertEquals(centroidOf({ type: "LineString", coordinates: [[0, 0]] }), null);
  assertEquals(centroidOf(null), null);
});

Deno.test("writeCredentials policy check guards the write methods", async () => {
  const check = model.checks.writeCredentials;
  assertEquals(check.labels, ["policy"]);
  assertEquals(check.appliesTo, [
    "upsertFeatures",
    "setExternalIds",
    "publishSite",
  ]);
  const bad = await check.execute({
    globalArgs: {
      baseUrl: "http://acme-api.pointr.cloud",
      clientIdentifier: "",
      licenseKey: LK_SENTINEL,
    },
  });
  assertEquals(bad.pass, false);
  assertEquals(bad.errors?.length, 3);
  assert(!JSON.stringify(bad).includes(LK_SENTINEL));
  const good = await check.execute({
    globalArgs: editor as unknown as Record<string, unknown>,
  });
  assertEquals(good.pass, true);
  assertEquals(
    writeCredentialErrors({ ...editor, password: undefined }).length,
    1,
  );
});

Deno.test("listSites assembles sites, buildings and sorted levels", async () => {
  reset();
  const calls: Call[] = [];
  const outline = (
    fid: string,
    mainType: string,
    extra: Record<string, unknown>,
  ) => ({
    type: "Feature",
    properties: { fid, mainType, ...extra },
    geometry: null,
  });
  const restore = mockFetch((c) => ({
    status: 200,
    body: c.path.endsWith("/sites")
      ? {
        type: "FeatureCollection",
        features: [outline("site-0001", "site-outline", { name: "Acme HQ" })],
      }
      : {
        type: "FeatureCollection",
        features: [
          outline("bld-0001", "building-outline", {
            sid: "site-0001",
            name: "North",
          }),
          outline("lvl-2", "level-outline", {
            bid: "bld-0001",
            lvl: 2,
            name: "Second",
          }),
          outline("lvl-1", "level-outline", {
            bid: "bld-0001",
            lvl: 1,
            name: "First",
            isDefault: true,
          }),
        ],
      },
  }), calls);
  try {
    await model.methods.listSites.execute({ stage: "published" }, ctx());
    const site = written.find((w) => w.spec === "site")!;
    assertEquals(site.name, "acme-hq-site-000");
    const b = (site.data.buildings as {
      bid: string;
      levels: { lvl: number; isDefault: boolean | null }[];
    }[])[0];
    assertEquals(b.bid, "bld-0001");
    assertEquals(b.levels.map((l) => l.lvl), [1, 2]);
    assertEquals(b.levels[0].isDefault, true);
    assertEquals(written.find((w) => w.spec === "siteIndex")!.data.count, 1);
    assert(
      logs.some((l) => l.startsWith("Listing {stage} sites")),
      "entry log",
    );
  } finally {
    restore();
  }
});

Deno.test("getFeature and getVersions log entry and completion", async () => {
  reset();
  const calls: Call[] = [];
  const restore = mockFetch((c) => ({
    status: 200,
    body: c.path.endsWith("/versions")
      ? { version: 1700000000 }
      : poi("f1", "Board"),
  }), calls);
  try {
    await model.methods.getFeature.execute({ fid: "f1" }, ctx());
    await model.methods.getVersions.execute({ siteId: "s1" }, ctx());
    assert(logs.some((l) => l.startsWith("Reading draft feature")));
    assert(logs.some((l) => l.startsWith("Read draft feature")));
    assert(logs.some((l) => l.startsWith("Reading published version stamps")));
    assert(logs.some((l) => l.startsWith("Read published version stamps")));
    assertEquals(written.find((w) => w.spec === "feature")!.data.fid, "f1");
    assertEquals(written.find((w) => w.spec === "versions")!.data.siteId, "s1");
  } finally {
    restore();
  }
});

const RS = ["TESTSENTINEL", "redact", "5e2d"].join("_");
const leaks = (v: unknown) => JSON.stringify(redactSecrets(v)).includes(RS);

Deno.test("redaction: every key ending in header or headers is a header collection", () => {
  for (
    const key of [
      "headers",
      "customHeaders",
      "httpHeaders",
      "additionalHeaders",
      "requestHeaders",
      "rawHeaders",
      "X_HEADERS",
    ]
  ) {
    assert(!leaks({ [key]: [{ name: "X-Shared", value: RS }] }), `${key} list`);
    assert(!leaks({ [key]: { "X-Shared": RS } }), `${key} map`);
    assert(
      !leaks({ [key]: `X-Shared: ${RS}\r\nAuthorization: Bearer ${RS}` }),
      `${key} raw string`,
    );
  }
  const out = redactSecrets({
    customHeaders: [{ key: "X-Hook", value: RS }],
  }) as {
    customHeaders: { key: string; value: string }[];
  };
  assertEquals(
    out.customHeaders[0],
    { key: "X-Hook", value: REDACTED },
    "header names stay readable",
  );
});

Deno.test("redaction: signing, hmac, shared and private keys, passphrase and pwd", () => {
  for (
    const key of [
      "signingKey",
      "hmacKey",
      "sharedKey",
      "privateKey",
      "private_key",
      "passphrase",
      "pwd",
      "userPwd",
    ]
  ) {
    const out = redactSecrets({ [key]: RS }) as Record<string, unknown>;
    assertEquals(out[key], REDACTED, key);
  }
  assert(
    !leaks({ params: [{ name: "X-Pointr-Shared", value: RS }] }),
    "x- pair",
  );
  assertEquals(
    redactSecrets({ params: [{ name: "page", value: "2" }] }),
    { params: [{ name: "page", value: "2" }] },
    "ordinary pairs are kept",
  );
});

Deno.test("redaction: secret webhook paths keep the host and lose the path", () => {
  const cases = [
    `https://hooks.slack.com/services/T000/B000/${RS}`,
    `https://example.webhook.office.com/webhookb2/abc@def/IncomingWebhook/${RS}/ghi`,
    `https://outlook.office.com/webhook/abc/IncomingWebhook/${RS}`,
    `https://hooks.zapier.com/hooks/catch/123/${RS}/`,
    `hooks.slack.com/services/T000/B000/${RS}`,
  ];
  for (const url of cases) {
    const out = redactSecrets({ url }) as { url: string };
    assert(!out.url.includes(RS), url);
    assertStringIncludes(out.url, REDACTED);
  }
  assertEquals(
    (redactSecrets({
      url: `https://hooks.slack.com/services/T000/B000/${RS}`,
    }) as { url: string }).url,
    `https://hooks.slack.com/services/${REDACTED}`,
  );
  const plain = "https://hooks.example.com/pointr/publish";
  assertEquals((redactSecrets({ url: plain }) as { url: string }).url, plain);
});

Deno.test("redaction: JSON held in string fields is parsed, redacted and re-serialised", () => {
  const out = redactSecrets({
    requestBody: JSON.stringify({ event: "content.published", secret: RS }),
    responseBody: `{"echo":{"headers":{"X-Shared":"${RS}"}}}`,
    note: "{not json " + RS.length,
  }) as Record<string, string>;
  assertEquals(JSON.parse(out.requestBody), {
    event: "content.published",
    secret: REDACTED,
  });
  assertEquals(JSON.parse(out.responseBody), {
    echo: { headers: { "X-Shared": REDACTED } },
  });
  assertEquals(
    out.note,
    "{not json " + RS.length,
    "non-JSON text is left as is",
  );
});

Deno.test("redaction: free-text credentials and scheme-less query secrets", () => {
  assert(!leaks({ note: `Bearer ${RS}` }));
  assert(!leaks({ note: `Authorization: Basic ${RS}` }));
  assert(!leaks({ endpoint: `h.example.com/hook?token=${RS}` }));
  assert(!leaks({ url: `HTTPS://h.example.com/hook?token=${RS}` }));
  assert(!leaks({ url: `https://user:${RS}@h.example.com/x` }));
  assert(!leaks({ url: `https://fn.example.net/api/hook?code=${RS}` }));
});

Deno.test("redaction: descriptive Count and Algorithm keys are kept", () => {
  const input = {
    tokenCount: 5,
    signatureAlgorithm: "HMACSHA256",
    secretCount: 2,
    name: "Webhook",
    eventType: "ContentPublished",
    isActive: true,
    keyword: "lobby",
  };
  assertEquals(redactSecrets(input), input);
});

Deno.test("redaction stays linear: 200 KB adversarial strings finish well under a second", () => {
  const n = 200_000;
  const shapes = [
    "a".repeat(n),
    "0123456789abcdef".repeat(n / 16),
    "QUJD".repeat(n / 4),
    "a.".repeat(n / 2),
    "a:".repeat(n / 2),
    '"a'.repeat(n / 2),
    '"secret'.repeat(n / 7),
    "x".repeat(n - 30) + "webhook.office.com/webhookb2",
    "Digest " + "a".repeat(n) + ",=x",
    "Digest " + "-".repeat(n) + ",=",
    "Digest " + "a".repeat(n) + " =",
  ];
  for (const s of shapes) {
    const t = performance.now();
    redactSecrets({ responseBody: s, note: s });
    const ms = performance.now() - t;
    assert(ms < 1000, `${s.slice(0, 12)}... took ${Math.round(ms)} ms`);
  }
});

Deno.test("strings over the scan limit are replaced whole", () => {
  const big = `token=${RS}&` + "a".repeat(MAX_REDACT_SCAN_CHARS);
  const out = redactSecrets({ responseBody: big }) as { responseBody: string };
  assert(!out.responseBody.includes(RS));
  assertStringIncludes(out.responseBody, "redaction scan limit");
});

Deno.test("a header map loses values even for headers named Key, Name or Header", () => {
  assertEquals(
    redactSecrets({
      headers: { Key: RS, name: RS, Header: RS, headerName: RS },
    }),
    {
      headers: {
        Key: REDACTED,
        name: REDACTED,
        Header: REDACTED,
        headerName: REDACTED,
      },
    },
  );
  assertEquals(
    redactSecrets({ customHeaders: [{ Name: "X-Shared", Value: RS }] }),
    { customHeaders: [{ Name: "X-Shared", Value: REDACTED }] },
    "pair form keeps the name",
  );
  assertEquals(
    redactSecrets({ showHeader: true }),
    { showHeader: true },
    "flags are kept",
  );
});

Deno.test("redaction: lowercase schemes, new query names, fragments and form bodies", () => {
  for (
    const note of [
      `authorization: bearer ${RS}`,
      `sent basic ${RS}`,
      `Token ${RS}`,
      `Digest ${RS}`,
      `https://h.example.com/cb?client_secret=${RS}`,
      `https://h.example.com/cb?password=${RS}`,
      `https://b.example.com/o?X-Amz-Security-Token=${RS}`,
      `https://h.example.com/cb#access_token=${RS}`,
      `https://h.example.com/cb?a=1&amp;token=${RS}`,
      `token=${RS}&event=x`,
      `user:${RS}@h.example.com/x`,
      `{"event":"x","secret":"${RS}","data":{"a":1`,
      `error: {"u":"https:\\/\\/x.webhook.office.com\\/webhookb2\\/${RS}"`,
    ]
  ) {
    assert(!leaks({ note }), note);
  }
  assertEquals(
    redactSecrets({
      note:
        "Bearer token rejected. Token refresh happens hourly. Basic setup only.",
    }),
    {
      note:
        "Bearer token rejected. Token refresh happens hourly. Basic setup only.",
    },
    "prose after a scheme word is kept",
  );
});

Deno.test("redaction: Slack workflows and triggers paths", () => {
  for (
    const url of [
      `https://hooks.slack.com/workflows/T0/A0/123/${RS}`,
      `https://hooks.slack.com/triggers/T0/123/${RS}`,
    ]
  ) {
    const out = (redactSecrets({ url }) as { url: string }).url;
    assert(!out.includes(RS), url);
    assertStringIncludes(out, "https://hooks.slack.com/");
  }
});

Deno.test("redaction: auth, encryptionKey, serviceAccountKey, passcode, pin and subscription keys", () => {
  for (
    const key of [
      "auth",
      "encryptionKey",
      "serviceAccountKey",
      "service_account_key",
      "passcode",
      "pin",
      "Ocp-Apim-Subscription-Key",
    ]
  ) {
    assertEquals(
      (redactSecrets({ [key]: RS }) as Record<string, unknown>)[key],
      REDACTED,
      key,
    );
  }
  assertEquals(redactSecrets({ author: "Alice Example", spinner: "x" }), {
    author: "Alice Example",
    spinner: "x",
  });
});

Deno.test("redaction: the Count/Algorithm exemption is whole-word only", () => {
  assertEquals(
    (redactSecrets({ secretAccount: RS }) as Record<string, unknown>)
      .secretAccount,
    REDACTED,
  );
  assertEquals(
    (redactSecrets({ token_count: 3 }) as Record<string, unknown>).token_count,
    3,
  );
  assertEquals(
    redactSecrets({
      params: [{ name: "monkey", value: "banana" }, {
        name: "passengers",
        value: "4",
      }, { name: "signingKey", value: RS }],
    }),
    {
      params: [{ name: "monkey", value: "banana" }, {
        name: "passengers",
        value: "4",
      }, { name: "signingKey", value: REDACTED }],
    },
  );
});

const note = (s: string) =>
  (redactSecrets({ note: s }) as { note: string }).note;

Deno.test("scheme words: always redacted after an Authorization header, any case", () => {
  for (const word of ["token", "refresh", "changeme", "Changeme", "a1b2c3"]) {
    assertEquals(
      note(`Authorization: Bearer ${word}`),
      `Authorization: Bearer ${REDACTED}`,
      word,
    );
    assertEquals(
      note(`proxy-authorization: basic ${word}`),
      `proxy-authorization: basic ${REDACTED}`,
      word,
    );
    assertEquals(
      note(`AUTHORIZATION:Token ${word}`),
      `AUTHORIZATION:Token ${REDACTED}`,
      word,
    );
  }
  assertEquals(
    note(
      "POST /hook HTTP/1.1\r\nAuthorization: Bearer abcdhook\r\nContent-Type: application/json",
    ),
    `POST /hook HTTP/1.1\r\nAuthorization: Bearer ${REDACTED}\r\nContent-Type: application/json`,
  );
});

Deno.test("scheme words: prose keeps only allowlisted words, everything else is redacted", () => {
  for (
    const word of [
      "changeme",
      "letmein",
      "pointrsecret",
      "deadbeefcafe",
      "mysecrettoken",
      "Changeme",
      "a1b2c3",
    ]
  ) {
    assertEquals(
      note(`sent Bearer ${word} upstream`),
      `sent Bearer ${REDACTED} upstream`,
      word,
    );
    assertEquals(note(`basic ${word}`), `basic ${REDACTED}`, word);
  }
  const prose =
    "Bearer token rejected; Basic setup; bearer auth required; Token expired; Basic realm; bearer credentials missing";
  assertEquals(note(prose), prose);
});

Deno.test("Digest: every parameter value except realm, algorithm and qop is redacted", () => {
  const header =
    'Authorization: Digest username="alice", realm="Acme", nonce="dcd98b7102dd2f0e", uri="/hook", algorithm=MD5, qop=auth, nc=00000001, cnonce="0a4f113b", response="6629fae49393a053", opaque="5ccc069c403ebaf9"';
  const out = note(header);
  for (
    const secret of [
      "alice",
      "dcd98b7102dd2f0e",
      "0a4f113b",
      "6629fae49393a053",
      "5ccc069c403ebaf9",
      "/hook",
      "00000001",
    ]
  ) {
    assert(!out.includes(secret), secret);
  }
  assertStringIncludes(out, 'realm="Acme"');
  assertStringIncludes(out, "algorithm=MD5");
  assertStringIncludes(out, "qop=auth");
  assertStringIncludes(out, `response="${REDACTED}"`);
  assertStringIncludes(out, `nc=${REDACTED}`);
  assertEquals(note("Digest of changes"), "Digest of changes");
  assertEquals(note("Digest refresh"), "Digest refresh");
  assertEquals(note("Digest abcd1234"), `Digest ${REDACTED}`);
});

Deno.test("deeply nested JSON strings are withheld whole, never passed through", () => {
  for (const depth of [100, 5000, 20000]) {
    const deep = "[".repeat(depth) + `{"name":"X-Shared","value":"${RS}"}` +
      "]".repeat(depth);
    const out =
      (redactSecrets({ responseBody: deep }) as { responseBody: string })
        .responseBody;
    assert(!out.includes(RS), `depth ${depth}`);
  }
  const deep = "[".repeat(20000) + `{"name":"X-Shared","value":"${RS}"}` +
    "]".repeat(20000);
  const out =
    (redactSecrets({ responseBody: deep }) as { responseBody: string })
      .responseBody;
  assertStringIncludes(out, "could not be parsed safely");
  assertEquals(
    (redactSecrets({ responseBody: '{"a": nope' }) as { responseBody: string })
      .responseBody,
    '{"a": nope',
    "a SyntaxError still falls through to the text rules",
  );
});

Deno.test("mailto and sip addresses and descriptive keys in JSON text are kept", () => {
  assertEquals(
    note("contact mailto:bob@example.com"),
    "contact mailto:bob@example.com",
  );
  assertEquals(note("sip:room1@example.com"), "sip:room1@example.com");
  assertEquals(note('"tokenCount": "5"'), '"tokenCount": "5"');
  assert(!note(`user:${RS}@h.example.com`).includes(RS));
});
