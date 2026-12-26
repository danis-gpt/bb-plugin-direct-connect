import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { randomBytes, createHash } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import { Grants, HEADER } from "../src/grants.js";
import { startGateway } from "../src/gateway.js";

const origin = "https://machines.example.org";
const hostId = "host-1";
const secret = (prefix) => prefix + randomBytes(32).toString("hex");

async function fixture(t) {
  const db = new DatabaseSync(":memory:");
  const grants = new Grants(db);
  const request = { hostId, key: "test", signal: new AbortController().signal };
  const grant = grants.issue(origin, request);
  const enrollment = secret("bbde_");
  const bundle = { ...grant, hostId, credential: enrollment, expiresAt: Date.now() + 60000 };
  assert.ok(
    grants.acceptScript(
      origin,
      enrollment,
      "export BB_ENROLLMENT='" + JSON.stringify(bundle) + "'",
      false,
    ),
  );
  const control = http.createServer((req, res) => {
    res.writeHead(302, { location: "https://example.org", "set-cookie": "abc" }).end();
  });
  const seen = [];
  control.on("upgrade", (req, socket) => {
    seen.push(req.headers);
    const accept = createHash("sha1")
      .update(req.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
        "Sec-WebSocket-Accept: " +
        accept +
        "\r\nSec-WebSocket-Protocol: bb-host-daemon.v1\r\n\r\n",
    );
    socket.on("end", () => socket.end());
    socket.on("error", () => socket.destroy());
    socket.resume();
  });
  control.listen(0, "127.0.0.1");
  await once(control, "listening");
  const backend = () => "http://127.0.0.1:" + control.address().port;
  const gateway = await startGateway({ origin, port: 0, grants, backend });
  t.after(async () => {
    await gateway.close();
    control.close();
    db.close();
  });
  const headers = { host: new URL(origin).host, "x-forwarded-proto": "https", ...grant.headers };
  const options = { hostname: "127.0.0.1", port: gateway.port, agent: false, headers };
  return { db, grants, gateway, grant, request, options, enrollment, seen };
}

test(
  "revocation immediately closes an upgraded socket and blocks a second handshake",
  { timeout: 5000 },
  async (t) => {
    const { grants, gateway, grant, request, options, enrollment, seen } = await fixture(t);
    const hostKey = secret("bbdh_");
    assert.ok(
      grants.finish(grants.lookup(origin, grant.headers[HEADER]), enrollment, { hostId, hostKey }),
    );
    const handshake = {
      ...options,
      path: "/internal/ws?sessionId=session-1",
      headers: {
        ...options.headers,
        authorization: "Bearer " + hostKey,
        connection: "Upgrade",
        upgrade: "websocket",
        "sec-websocket-key": randomBytes(16).toString("base64"),
        "sec-websocket-version": "13",
        "sec-websocket-protocol": "bb-host-daemon.v1",
        "x-bb-gate-user": "forged",
        "x-forwarded-for": "external",
      },
    };
    const [response, client] = await once(http.get(handshake), "upgrade");
    assert.equal(response.statusCode, 101);
    for (const key of [HEADER, "x-forwarded-for", "x-bb-gate-user"]) assert.ok(!(key in seen[0]));
    const closed = once(client, "close");
    client.resume();
    gateway.disconnect(grants.revoke({ ...request, grantId: grant.id }));
    await closed;
    const [rejected] = await once(http.get(handshake), "response");
    rejected.resume();
    assert.equal(rejected.statusCode, 403);
    assert.equal(seen.length, 1);
  },
);

test("expired enrollment, duplicate credentials and upstream redirects fail closed", async (t) => {
  const { db, options } = await fixture(t);
  async function get(headers) {
    const [response] = await once(
      http.get({ ...options, path: "/install/version", headers }),
      "response",
    );
    response.resume();
    assert.ok(!response.headers.location && !response.headers["set-cookie"]);
    return response.statusCode;
  }
  const headers = options.headers;
  assert.equal(await get(headers), 502);
  assert.equal(await get({ ...headers, [HEADER]: [headers[HEADER], headers[HEADER]] }), 403);
  db.exec("UPDATE dc_grants SET expiry=1");
  assert.equal(await get(headers), 403);
});
