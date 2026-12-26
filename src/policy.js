import { HEADER, hash, same } from "./grants.js";

export function originFor(value) {
  const url = new URL(value.trim());
  if (
    url.protocol !== "https:" ||
    url.origin + "/" !== url.href ||
    !/^https:\/\/[a-z0-9.-]+(:\d+)?\/?$/i.test(value.trim()) ||
    !url.hostname ||
    url.username ||
    url.password
  )
    throw Error("Expected a bare HTTPS origin");
  return url.origin;
}

const scriptPaths = new Set(["/install.sh", "/install.ps1"]);
const packages = new Set(["/install/version", "/install/bb-app.tgz"]);
const actions = new Set(
  [
    "open",
    "events",
    "tool-call",
    "interactive-request",
    "interactive-request/interrupt",
    "interactive-request/withdraw",
  ].map((name) => "/internal/session/" + name),
);

function internal(method, path) {
  if (method === "POST")
    return actions.has(path) || /^\/internal\/skills\/tree\/[a-f0-9]{64}\/content$/.test(path);
  return (
    method === "GET" &&
    (/^\/internal\/skills\/tree\/[a-f0-9]{64}$/.test(path) ||
      /^\/internal\/plugins\/[a-z0-9][\w-]*\/host\/[a-f0-9]{64}$/.test(path) ||
      /^\/internal\/session\/project-attachment-content\?[^#\s]+$/.test(path))
  );
}

const enrollment = /^bbde_[\w-]{24,128}$/;
const deny = { status: 403 };
const absent = { status: 404 };

// Compare the original path, never a decoded or path-normalized URL.
// BB uses /internal/ws for machines. The browser /ws is deliberately absent.
export function authorize(req, upgrade, origin, grants) {
  const h = req.headers,
    path = req.url;
  if (h.host?.toLowerCase() !== new URL(origin).host) return { status: 421 };
  if (!["https", "wss"].includes(h["x-forwarded-proto"])) return deny;
  if (
    "origin" in h ||
    "cookie" in h ||
    "expect" in h ||
    "transfer-encoding" in h ||
    "content-encoding" in h ||
    !["GET", "POST"].includes(req.method)
  )
    return deny;
  for (const key of ["host", "authorization", HEADER, "x-bb-enrollment", "x-forwarded-proto"]) {
    if (req.headersDistinct[key]?.length > 1) return deny;
  }
  const length = Number(h["content-length"] ?? 0);
  if (!Number.isSafeInteger(length) || length < 0 || (req.method === "GET" && length)) return deny;
  if (length > 32 * 1024 * 1024) return { status: 413 };
  const get = req.method === "GET";
  if (!get && (!length || h["content-type"]?.split(";")[0].trim() !== "application/json"))
    return deny;

  if (get && !upgrade && scriptPaths.has(path)) {
    const credential = h["x-bb-enrollment"];
    if (!enrollment.test(credential ?? "") || h[HEADER] || h.authorization) return deny;
    return { kind: "script", credential, headers: { "x-bb-enrollment": credential } };
  }
  const artifact = get && !upgrade && (packages.has(path) || path === "/health");
  const exchange = !get && !upgrade && path === "/internal/hosts/enroll";
  if (upgrade) {
    if (
      !get ||
      !/^\/internal\/ws\?sessionId=[\w-]{1,180}(&resumeFrom=\d{1,18})?$/.test(path) ||
      h.upgrade?.toLowerCase() !== "websocket" ||
      h["sec-websocket-version"] !== "13" ||
      h["sec-websocket-protocol"] !== "bb-host-daemon.v1" ||
      !/^[A-Za-z0-9+/]{22}==$/.test(h["sec-websocket-key"] ?? "")
    )
      return deny;
  } else if (!artifact && !exchange && !internal(req.method, path)) return absent;

  const row = grants.lookup(origin, h[HEADER]);
  if (!row || h["x-bb-enrollment"] || (!row.auth && !(row.expiry > Date.now()))) return deny;
  if (artifact) {
    const etag = h["if-none-match"];
    return { kind: "package", row, headers: etag ? { "if-none-match": etag } : {} };
  }
  const credential = /^Bearer ([\w-]+)$/.exec(h.authorization ?? "")?.[1];
  if (!credential || !same(hash(credential), exchange ? row.pending : row.auth)) return deny;
  const headers = { authorization: h.authorization };
  if (!get)
    Object.assign(headers, {
      "content-type": "application/json",
      "content-length": String(length),
    });
  if (upgrade)
    Object.assign(headers, {
      connection: "Upgrade",
      upgrade: "websocket",
      "sec-websocket-version": "13",
      "sec-websocket-key": h["sec-websocket-key"],
      "sec-websocket-protocol": h["sec-websocket-protocol"],
    });
  return { kind: upgrade ? "socket" : exchange ? "enroll" : "session", row, credential, headers };
}
