import { originFor } from "../src/policy.js";
import { randomBytes } from "node:crypto";
import https from "node:https";
import { once } from "node:events";

async function check() {
  const origin = originFor(process.argv[2]);
  for (const [path, status, headers = {}] of [
    ["/", 404],
    ["/api/v1/system/config", 404],
    ["/internal/hosts/enroll-key", 404],
    ["/health", 403],
    ["/install.ps1", 403],
    ["/install.sh", 403],
    ["/install/bb-app.tgz", 403],
    ["/install/version", 403],
    ["/install.ps1", 403, { "X-BB-Enrollment": "bbde_" + randomBytes(32).toString("hex") }],
    [
      "/internal/ws?sessionId=test",
      403,
      {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Protocol": "bb-host-daemon.v1",
      },
    ],
  ]) {
    const request = https.get(origin + path, {
      headers,
      signal: AbortSignal.timeout(10000),
      agent: false,
    });
    request.on("upgrade", (_, socket) => {
      socket.destroy();
      request.emit("error", new Error("Unexpected upgrade"));
    });
    const [res] = await once(request, "response");
    res.resume();
    console.log(path.split("?")[0], res.statusCode);
    if (res.statusCode !== status || !res.headers["cache-control"]?.includes("no-store"))
      throw Error("Unexpected gateway response");
  }
  console.log("PASS HTTPS and negative checks. Test a real machine separately.");
}
check().catch((e) => {
  console.error("FAIL", e.code ?? "Check the HTTPS origin, certificate and routing.");
  process.exitCode = 1;
});
