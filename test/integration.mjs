import { strict as assert } from "node:assert";
import { spawn, execFile, execFileSync } from "node:child_process";
import { readFileSync, cpSync, mkdirSync, writeFileSync, existsSync } from "node:fs";
import { once } from "node:events";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { promisify } from "node:util";
import { setTimeout as delay } from "node:timers/promises";

assert.equal(process.cwd(), "/lab", "Run bash scripts/test-bb.sh, never use an existing BB");
const run = promisify(execFile);
const until = async (check, label, seconds = 35) => {
  for (let i = 0; i < seconds * 4; i++) {
    if (await check()) return;
    await delay(250);
  }
  throw Error("Timeout: " + label);
};
const data = "/lab/server";
const machine = "/lab/machine";
const local = "http://127.0.0.1:46519";
const url = "https://127.0.0.1:46522";
const ca = "/lab/cert.pem";
const base = { ...process.env, NODE_EXTRA_CA_CERTS: ca, CURL_CA_BUNDLE: ca };
const cli = { ...base, BB_DATA_DIR: data, BB_SERVER_URL: local };
const safe = (data) =>
  String(data)
    .replace(/(?:bbd[eh]_|dc1\.|bbcm_)[\w.-]+/g, "[redacted]")
    .slice(-650);
const bb = async (...args) => (await run("bb", args, { env: cli, timeout: 120000 })).stdout;
let tail = "",
  stage = "start";
const record = (label) => {
  stage = label;
  console.log("CHECK", label);
};
const traffic = [];
const nginx = existsSync("/plugin/nginx");
const gitRef = process.env.BB_TEST_GIT_REF;

// With Nginx, keep the test observer behind TLS to count actual 101 replies.
// Never record request headers, query strings or bodies.
async function startNginx() {
  const template = readFileSync("/plugin/deploy/nginx.conf", "utf8")
    .replace("listen 443 ssl;", "listen 127.0.0.1:46522 ssl;")
    .replace("server_name machines.example.org;", "server_name 127.0.0.1;")
    .replace("/etc/letsencrypt/live/machines.example.org/fullchain.pem", ca)
    .replace("/etc/letsencrypt/live/machines.example.org/privkey.pem", "/lab/key.pem")
    .replace("http://127.0.0.1:38901", "http://127.0.0.1:46524");
  assert.ok(template.includes("listen 127.0.0.1:46522 ssl;"));
  assert.ok(!template.includes("listen 443"));
  const config = [
    "daemon off; master_process off; pid /lab/nginx.pid; error_log stderr crit;",
    "events {}",
    "http { access_log off;",
    ...["client_body", "proxy", "fastcgi", "uwsgi", "scgi"].map(
      (name) => name + "_temp_path /lab/" + name + ";",
    ),
    template,
    "}",
  ];
  writeFileSync("/lab/nginx.conf", config.join("\n"));
  const opts = ["-e", "stderr", "-p", "/lab/", "-c", "/lab/nginx.conf"];
  await run("/plugin/nginx", [...opts, "-t"]);
  const child = spawn("/plugin/nginx", opts, { stdio: "ignore" });
  await until(async () => {
    if (child.exitCode !== null) throw Error("Test Nginx exited");
    const socket = net.connect(46522, "127.0.0.1");
    try {
      await once(socket, "connect");
      return true;
    } catch {
      return false;
    } finally {
      socket.destroy();
    }
  }, "Nginx startup");
}

function edge() {
  const gateway = { hostname: "127.0.0.1", port: 46521 };
  const server = nginx
    ? http.createServer()
    : https.createServer({
        key: readFileSync("key.pem"),
        cert: readFileSync(ca),
      });
  const edge = server.on("request", (req, res) => {
    const dest = http.request(
      {
        ...gateway,
        path: req.url,
        method: req.method,
        headers: nginx ? req.headers : { ...req.headers, "x-forwarded-proto": "https" },
      },
      (upstream) => {
        traffic.push([req.url.split("?")[0], upstream.statusCode]);
        res.writeHead(upstream.statusCode, upstream.headers);
        upstream.pipe(res);
      },
    );
    dest.on("error", () => res.writeHead(502).end());
    req.pipe(dest);
  });
  edge.on("upgrade", (req, socket, head) => {
    const upstream = net.connect(gateway.port, gateway.hostname);
    upstream.on("error", () => socket.destroy());
    socket.on("error", () => upstream.destroy());
    socket.on("close", () => upstream.destroy());
    if (!nginx) req.headers["x-forwarded-proto"] = "https";
    const fields = Object.entries(req.headers).map(([k, v]) => k + ": " + v);
    upstream.write("GET " + req.url + " HTTP/1.1\r\n" + fields.join("\r\n") + "\r\n\r\n");
    upstream.once("data", (b) => traffic.push(["ws", Number(b.toString().split(" ")[1])]));
    if (head.length) upstream.write(head);
    socket.pipe(upstream).pipe(socket);
  });
  return edge.listen(nginx ? 46524 : 46522, "127.0.0.1");
}

async function main() {
  const version = (await run("bb", ["--version"])).stdout.trim();
  assert.ok(["0.50.1", "0.52.0"].includes(version));
  for (const port of [46519, 46520, 46521, 46522, 46523, ...(nginx ? [46524] : [])]) {
    const probe = net.createServer().listen(port, "127.0.0.1");
    await once(probe, "listening");
    await new Promise((resolve) => probe.close(resolve));
  }
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      "key.pem",
      "-out",
      ca,
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  const edgeServer = edge();
  await once(edgeServer, "listening");
  if (nginx) {
    record("validate and start the Nginx TLS template on loopback");
    await startNginx();
  }
  mkdirSync("plugin");
  for (const name of ["package.json", "src", "scripts"])
    cpSync("/plugin/" + name, "plugin/" + name, { recursive: true });
  record("build the plugin with BB " + version);
  await bb("plugin", "build", "/lab/plugin");
  const app = spawn(
    "bb-app",
    [
      "--no-in-app-updates",
      "--server-port",
      "46519",
      "--host-daemon-port",
      "46520",
      "--data-dir",
      data,
    ],
    { env: base },
  );
  const watch = (chunk) => {
    tail = (tail + chunk).slice(-2400);
  };
  app.stderr.on("data", watch);
  app.stdout.on("data", watch);
  await until(async () => {
    if (app.exitCode !== null) throw Error("bb-app exited " + app.exitCode);
    return fetch(local + "/health").then(
      (r) => r.ok,
      () => false,
    );
  }, "isolated BB");
  record("load plugin on BB " + version);
  if (gitRef) {
    assert.match(gitRef, /^(?:v\d+\.\d+\.\d+|[a-f0-9]{40})$/);
    const source = "git:https://github.com/danis-gpt/bb-plugin-direct-connect.git@" + gitRef;
    record("install " + source);
    await bb("plugin", "install", source, "--yes", "--json");
    const resolved = await bb("plugin", "source", "direct-connect", "--json");
    assert.ok(resolved.includes("danis-gpt/bb-plugin-direct-connect") && resolved.includes(gitRef));
    console.log("Source revisions", [...new Set(resolved.match(/[a-f0-9]{40}\b/g))]);
    const settings = async () => JSON.parse(await bb("settings", "show", "--json"));
    const provider = async () =>
      (await settings()).serverAccess.providers.find((p) => p.id === "direct-connect");
    assert.notEqual((await provider())?.availability?.status, "available");
    await bb("plugin", "config", "direct-connect", "set", "port", "46521");
    await bb("plugin", "config", "direct-connect", "set", "publicUrl", url);
    await until(async () => (await provider())?.availability?.serverUrl === url, "plugin ready");
    if (version === "0.50.1") {
      await bb("settings", "general", "defaultMachineAccess", "direct-connect");
    } else {
      await bb("server", "access", "order", "direct-connect");
    }
  } else {
    const installed = await run("node", ["plugin/scripts/setup.mjs", url, "46521"], {
      env: cli,
      timeout: 120000,
    });
    assert.ok(installed.stdout.includes("PASS"));
  }
  await run("node", ["plugin/scripts/check-public.mjs", url], {
    env: base,
    timeout: 30000,
  });
  const config = await (await fetch(local + "/api/v1/system/config")).json();
  assert.ok(
    JSON.stringify(config.serverAccess).includes(url),
    "Provider missing: " + JSON.stringify(config.serverAccess),
  );
  record("generate real Manual machine command");
  const create = spawn("bb", ["machine", "create", "--provider", "manual", "--json"], { env: cli });
  let setup = "",
    report = "";
  create.stderr.on("data", (b) => {
    setup += b;
  });
  create.stdout.on("data", (b) => {
    report += b;
  });
  await until(() => {
    if (create.exitCode !== null) throw Error("create failed: " + safe(setup + report));
    return setup.includes("/install.ps1");
  }, "BB installer");
  assert.ok(setup.includes(url + "/install.ps1") && setup.includes(url + "/install.sh"));
  const enrollment = setup.match(/bbde_[\w-]+/)?.[0];
  assert.ok(enrollment);
  const query = (path, headers = {}) =>
    new Promise((resolve, reject) => {
      https
        .get(url + path, { ca: readFileSync(ca), headers }, (res) => {
          const pieces = [];
          res.on("data", (b) => pieces.push(b));
          res.on("end", () =>
            resolve({
              status: res.statusCode,
              body: Buffer.concat(pieces),
              headers: res.headers,
            }),
          );
        })
        .on("error", reject);
    });
  record("retrieve Windows and Linux bootstrap over TLS, block UI and unauthorized traffic");
  const proof = { "x-bb-enrollment": enrollment };
  for (const path of [
    "/",
    "/api/v1/system/config",
    "/internal/hosts/enroll-key",
    "/install.ps1",
    "/install/bb-app.tgz",
  ]) {
    assert.ok([403, 404].includes((await query(path)).status), path);
  }
  const win = await query("/install.ps1", proof);
  assert.equal(win.status, 200);
  const bundle = JSON.parse(
    win.body
      .toString()
      .match(/^\$env:BB_ENROLLMENT = '(.+)'$/m)[1]
      .replaceAll("''", "'"),
  );
  assert.equal(bundle.serverUrl, url);
  assert.ok(bundle.headers["x-bb-direct-machine"]);
  const shell = await query("/install.sh", proof);
  assert.equal(shell.status, 200);
  record("run unmodified Linux installer in private namespace");
  const installer = spawn("sh", ["-s", "--", "--host-daemon-port", "46523"], {
    env: { ...base, BB_INSTALL_SKIP_SERVICE: "1", BB_DATA_DIR: machine },
  });
  installer.stderr.on("data", watch);
  installer.stdout.on("data", watch);
  installer.stdin.end(shell.body);
  const [exit] = await once(installer, "exit");
  assert.equal(exit, 0, "installer failed");
  await until(() => create.exitCode !== null, "host active");
  assert.equal(create.exitCode, 0);
  assert.ok(traffic.some(([p, s]) => p === "ws" && s === 101));
  const terminal = async () => {
    const result = JSON.parse(
      await bb(
        "terminal",
        "run",
        "--json",
        "--machine",
        bundle.hostId,
        "--cwd",
        "/lab",
        "--",
        "printf",
        "direct-test-ok",
      ),
    );
    assert.equal(result.hostId, bundle.hostId);
    assert.equal(result.exitCode, 0);
    assert.ok(result.output.includes("direct-test-ok"));
  };
  record("execute on enrolled host and verify update contract");
  await terminal();
  assert.equal((await query("/install.ps1", proof)).status, 403);
  assert.equal((await query("/install/version", bundle.headers)).status, 200);
  const pkg = await query("/install/bb-app.tgz", bundle.headers);
  assert.equal(pkg.status, 200);
  assert.equal(
    (
      await query("/install/bb-app.tgz", {
        ...bundle.headers,
        "if-none-match": pkg.headers.etag,
      })
    ).status,
    304,
  );
  record("reload plugin and require another real socket and command");
  const connected = () => traffic.filter(([p, s]) => p === "ws" && s === 101).length;
  const before = connected();
  await bb("plugin", "reload", "direct-connect");
  await until(() => connected() > before, "reconnect");
  await terminal();
  record("remove machine, check revocation");
  await bb("machine", "remove", bundle.hostId, "--yes", "--json");
  assert.equal((await query("/install/version", bundle.headers)).status, 403);
  record("restore routing, disable plugin, ensure BB stays up");
  const legacy = version === "0.50.1";
  const preference = legacy ? "defaultMachineAccess" : "serverAccessOrder";
  await bb("settings", "general", preference, legacy ? "null" : "[]");
  await bb("plugin", "disable", "direct-connect");
  const restored = JSON.parse(await bb("settings", "show", "--json"));
  assert.deepEqual(restored.generalSettings[preference], legacy ? null : []);
  assert.ok(!restored.serverAccess.providers.some((p) => p.id === "direct-connect"));
  assert.equal((await query("/install.ps1")).status, 502);
  assert.ok((await fetch(local + "/health")).ok);
  console.log("PASS", version, "WebSocket upgrades", connected(), "requests", traffic.length);
}
main().then(
  () => process.exit(0),
  (err) => {
    console.error(
      "FAIL",
      stage,
      safe(err.message),
      safe(err.stderr ?? ""),
      safe(err.stdout ?? ""),
      safe(tail),
      JSON.stringify(traffic.slice(-18).map(([p, s]) => [p.split("/host/")[0], s])),
    );
    process.exit(1);
  },
);
