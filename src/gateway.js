import http from "node:http";
import { authorize } from "./policy.js";

function deny(out, status) {
  if (out.destroyed || out.writableEnded) return;
  if (out instanceof http.ServerResponse) {
    if (out.headersSent) return out.destroy();
    out.writeHead(status, { "cache-control": "no-store", connection: "close" }).end();
  } else {
    out.end(
      "HTTP/1.1 " +
        status +
        " Rejected\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
  }
}

async function readLimited(stream, max) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of stream) {
    bytes += chunk.length;
    if (bytes > max) throw Error("Limit exceeded");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function safeHeaders(res) {
  const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
  for (const name of ["content-type", "content-length", "etag", "x-bb-artifact-sha256"]) {
    if (res.headers[name] !== undefined) headers[name] = res.headers[name];
  }
  return headers;
}

export async function startGateway({ origin, port, backend, grants }) {
  const active = new Map();
  const clients = new Set();
  let closing = false;
  // Bound unauthenticated script work independently of the edge's per-IP limit.
  let budget = 40,
    last = Date.now();
  function permitScript() {
    const now = Date.now();
    budget = Math.min(40, budget + Math.max(0, now - last) / 1000);
    last = now;
    if (budget < 1) return false;
    budget--;
    return true;
  }

  async function route(req, out, head) {
    req.on("error", () => out.destroy());
    out.on("error", () => out.destroy());
    const ws = head !== undefined;
    if (closing) return deny(out, 503);
    const access = authorize(req, ws, origin, grants);
    if (access.status) return deny(out, access.status);
    const { kind, row, credential, headers } = access;
    if (kind === "script" && !permitScript()) return deny(out, 429);
    const target = new URL(backend());
    if (
      target.protocol !== "http:" ||
      !["127.0.0.1", "localhost", "[::1]"].includes(target.hostname) ||
      target.host === new URL(origin).host ||
      Number(target.port) === port
    )
      return deny(out, 503);

    let upstream, tunnel;
    const abort = () => {
      upstream?.destroy();
      tunnel?.destroy();
    };
    if (row) {
      const pending = active.get(row.id) ?? new Set();
      const stop = () => {
        abort();
        out.destroy();
      };
      pending.add(stop);
      active.set(row.id, pending);
      out.once("close", () => {
        pending.delete(stop);
        if (!pending.size) active.delete(row.id);
      });
    }
    out.once("close", abort);
    let body;
    if (kind === "enroll" || req.url === "/internal/session/open") {
      body = await readLimited(req, kind === "enroll" ? 16384 : 32 * 1024 * 1024);
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return deny(out, 400);
      }
      if (parsed?.hostId !== row.host) return deny(out, 403);
    }
    if (out.destroyed || closing) return;
    upstream = http.request(target, {
      method: req.method,
      path: req.url,
      headers,
      agent: false,
    });
    upstream.on("error", () => deny(out, 502));
    upstream.setTimeout(90000, () => upstream.destroy(Error("Timeout")));
    upstream.on("upgrade", (response, socket, initial) => {
      tunnel = socket;
      if (
        !ws ||
        closing ||
        out.destroyed ||
        response.statusCode !== 101 ||
        response.headers["sec-websocket-protocol"] !== "bb-host-daemon.v1" ||
        !/^[A-Za-z0-9+/]{27}=$/.test(response.headers["sec-websocket-accept"] ?? "")
      ) {
        socket.destroy();
        return deny(out, 502);
      }
      socket.setTimeout(0);
      out.setTimeout(0);
      socket.on("error", () => out.destroy());
      socket.on("close", () => out.end());
      out.on("end", () => socket.end());
      out.write(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
          "Sec-WebSocket-Accept: " +
          response.headers["sec-websocket-accept"] +
          "\r\n" +
          "Sec-WebSocket-Protocol: bb-host-daemon.v1\r\n\r\n",
      );
      if (initial.length) out.write(initial);
      if (head.length) socket.write(head);
      out.pipe(socket).pipe(out);
    });
    upstream.on("response", (res) => {
      res.on("error", () => deny(out, 502));
      handle(res).catch(() => {
        res.destroy();
        deny(out, 502);
      });
    });

    async function handle(res) {
      const status = res.statusCode;
      if (ws || (status >= 300 && status !== 304) || status < 200) {
        // Preserve protocol mismatch information for bb's authenticated updater.
        if (!ws && kind === "session" && status >= 400 && status < 500) {
          out.writeHead(status, safeHeaders(res));
          res.pipe(out);
          return;
        }
        res.destroy();
        // A 404 for the package causes an implicit npm fallback.
        return deny(out, status >= 400 && status < 500 && kind !== "package" ? status : 502);
      }
      if (kind === "script" || kind === "enroll") {
        const bytes = await readLimited(res, kind === "script" ? 1024 * 1024 : 16384);
        if (out.destroyed || closing) return;
        if (kind === "script") {
          if (
            status !== 200 ||
            !grants.acceptScript(origin, credential, bytes.toString(), req.url === "/install.ps1")
          )
            return deny(out, 403);
        } else if (status !== 201 || !grants.finish(row, credential, JSON.parse(bytes)))
          return deny(out, 403);
        out.writeHead(status, safeHeaders(res)).end(bytes);
        return;
      }
      if (
        kind === "package" &&
        req.url.endsWith(".tgz") &&
        status !== 304 &&
        !/^[a-f0-9]{64}$/.test(res.headers["x-bb-artifact-sha256"] ?? "")
      ) {
        res.destroy();
        return deny(out, 502);
      }
      out.writeHead(status, safeHeaders(res));
      res.pipe(out);
    }
    if (body) upstream.end(body);
    else if (ws || req.method === "GET") upstream.end();
    else req.pipe(upstream);
  }

  const server = http.createServer({
    headersTimeout: 10000,
    requestTimeout: 60000,
    maxHeaderSize: 16384,
  });
  server.maxConnections = 256;
  server.on("connection", (socket) => {
    clients.add(socket);
    socket.on("error", () => socket.destroy());
    socket.once("close", () => clients.delete(socket));
  });
  server.on("request", (req, res) => route(req, res).catch(() => deny(res, 502)));
  server.on("upgrade", (req, socket, head) =>
    route(req, socket, head).catch(() => deny(socket, 502)),
  );
  server.on("checkContinue", (_, res) => deny(res, 417));
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  return {
    port: server.address().port,
    disconnect(id) {
      for (const stop of active.get(id) ?? []) stop();
    },
    async close() {
      closing = true;
      const closed = new Promise((resolve) => server.close(resolve));
      for (const socket of clients) socket.destroy();
      await closed;
    },
  };
}
