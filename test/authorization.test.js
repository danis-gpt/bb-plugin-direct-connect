import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { randomBytes } from "node:crypto";
import { Grants, HEADER } from "../src/grants.js";
import { authorize, originFor } from "../src/policy.js";

const origin = "https://machines.example.org";
const url = new URL(origin);
const args = (n) => ({
  key: "request-" + n,
  hostId: "host-" + n,
  signal: new AbortController().signal,
});
const secret = (prefix) => prefix + randomBytes(32).toString("hex");
function setup(registry, n) {
  const input = args(n);
  const grant = registry.issue(origin, input);
  const enrollment = secret("bbde_");
  const bundle = {
    hostId: input.hostId,
    serverUrl: origin,
    credential: enrollment,
    expiresAt: Date.now() + 60000,
    headers: grant.headers,
  };
  const script = "$env:BB_ENROLLMENT = '" + JSON.stringify(bundle) + "'\n";
  assert.equal(registry.acceptScript(origin, enrollment, script, true), true);
  const hostKey = secret("bbdh_");
  const row = registry.lookup(origin, grant.headers[HEADER]);
  assert.ok(registry.finish(row, enrollment, { hostId: input.hostId, hostKey }));
  return {
    grant,
    input,
    script,
    enrollment,
    hostKey,
    bearer: { ...grant.headers, authorization: "Bearer " + hostKey },
  };
}
function access(grants, headers, path = "/internal/session/events", method = "POST", ws = false) {
  const h = {
    host: url.host,
    "x-forwarded-proto": "https",
    ...(method === "POST" ? { "content-type": "application/json", "content-length": "2" } : {}),
    ...headers,
  };
  return authorize(
    {
      headers: h,
      headersDistinct: Object.fromEntries(Object.entries(h).map(([k, v]) => [k, [v]])),
      method,
      url: path,
    },
    ws,
    origin,
    grants,
  );
}
const registry = () => new Grants(new DatabaseSync(":memory:"));
test("isolation across machines, servers and restarts", () => {
  const db = new DatabaseSync(":memory:");
  const store = new Grants(db);
  const a = setup(store, 1),
    b = setup(store, 2);
  const reopened = new Grants(db);
  assert.equal(access(reopened, a.bearer).kind, "session");
  assert.equal(access(reopened, { ...a.bearer, ...b.grant.headers }).status, 403);
  assert.equal(access(registry(), a.bearer).status, 403);
  assert.equal(reopened.lookup("https://other.example.org", a.grant.headers[HEADER]), undefined);
  assert.deepEqual(reopened.issue(origin, a.input), a.grant);
  assert.throws(() => reopened.issue(origin, { ...a.input, key: "other" }));
  assert.equal(reopened.acceptScript(origin, a.enrollment, a.script, true), false);
  reopened.revoke({ ...a.input, grantId: a.grant.id });
  assert.equal(access(store, a.bearer).status, 403);
  assert.equal(access(store, b.bearer).kind, "session");
  const replacement = setup(reopened, 1);
  reopened.revoke({ ...a.input, grantId: a.grant.id });
  assert.equal(access(store, replacement.bearer).kind, "session");
  assert.equal(access(store, a.bearer).status, 403);
  reopened.revoke({ ...a.input, grantId: null });
  assert.equal(access(store, replacement.bearer).status, 403);
  db.close();
});

test("only a live BB bootstrap for the same grant unlocks the exchange", () => {
  const store = registry(),
    input = args(1),
    grant = store.issue(origin, input);
  const credential = secret("bbde_");
  const bundle = { ...grant, hostId: input.hostId, credential, expiresAt: Date.now() + 10000 };
  const check = (overrides) =>
    store.acceptScript(
      origin,
      credential,
      "export BB_ENROLLMENT='" + JSON.stringify({ ...bundle, ...overrides }) + "'\n",
      false,
    );
  for (const invalid of [
    { headers: {} },
    { hostId: "other" },
    { expiresAt: 1 },
    { credential: "bad" },
    { serverUrl: "https://example.net" },
  ])
    assert.equal(check(invalid), false);
  assert.equal(access(store, grant.headers, "/install/version", "GET").status, 403);
  assert.equal(check({}), true);
  const headers = { ...grant.headers, authorization: "Bearer " + credential };
  const exchange = access(store, headers, "/internal/hosts/enroll");
  assert.equal(exchange.kind, "enroll");
  assert.equal(access(store, headers).status, 403);
  assert.equal(
    store.finish(exchange.row, credential, { hostId: "other", hostKey: secret("bbdh_") }),
    false,
  );
  store.revoke({ ...input, grantId: null });
  assert.equal(
    store.finish(exchange.row, credential, { hostId: input.hostId, hostKey: secret("bbdh_") }),
    false,
  );
});

test("deny browser, control plane, untrusted origins and ambiguous requests even with valid keys", () => {
  const store = registry(),
    { bearer } = setup(store, 1);
  for (const path of [
    "/",
    "/api/v1/system/config",
    "/internal/hosts/enroll-key",
    "/internal/server-move/pending",
    "/internal/session/events/../../admin",
    "/internal/session/events?extra",
    "/ws",
    "//internal/ws",
    "/internal/%77s",
    "/internal/session/events%2F",
    "/internal/session/events\\..",
    "http://localhost/health",
  ])
    assert.equal(access(store, bearer, path).status, 404, path);
  for (const bad of [
    { origin: origin },
    { cookie: "x" },
    { host: "other.example.org" },
    { "x-forwarded-proto": "http" },
    { "transfer-encoding": "chunked" },
    { authorization: "Bearer fake" },
    { [HEADER]: "unknown" },
  ])
    assert.ok(access(store, { ...bearer, ...bad }).status);
  for (const bad of [
    "http://example.org",
    "https://u:p@x.y",
    "https://x.y/foo",
    "https://x.y?bad",
    "https://x.y#bad",
  ])
    assert.throws(() => originFor(bad));
  assert.equal(originFor(origin + "/"), origin);
});
