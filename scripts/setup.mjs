import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { originFor } from "../src/policy.js";

const id = "direct-connect";
const directory = fileURLToPath(new URL("../", import.meta.url));
const [url, rawPort = "38901", extra] = process.argv.slice(2);
const port = Number(rawPort);
const binary = process.env.BB_BIN || "bb";
let stage = "arguments";
function cli(...args) {
  return execFileSync(binary, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 120000,
    maxBuffer: 16 * 1024 * 1024,
  }).trim();
}
const settings = () => JSON.parse(cli("settings", "show", "--json"));
function requireCondition(check, message) {
  if (!check) {
    console.error(message);
    throw Error();
  }
}

async function install() {
  requireCondition(
    url && !extra && Number.isInteger(port) && port >= 1024 && port <= 65535,
    "Usage: BB_SERVER_URL=http://127.0.0.1:38886 node scripts/setup.mjs https://machines.example.org [port]",
  );
  const origin = originFor(url);
  requireCondition(
    /^http:\/\/127\.0\.0\.1:\d{1,5}\/?$/.test(process.env.BB_SERVER_URL ?? ""),
    "Set BB_SERVER_URL to the local BB API. Run inside the server namespace as its owner.",
  );
  requireCondition(
    Number(new URL(process.env.BB_SERVER_URL).port) !== port,
    "Choose a separate port.",
  );
  stage = "BB version and permissions";
  const version = JSON.parse(cli("settings", "version", "--json")).currentVersion;
  requireCondition(
    ["0.50.1", "0.52.0"].includes(version) && cli("--version") === version,
    "Use the matching BB server CLI. Supported versions are 0.50.1 and 0.52.0.",
  );
  const old = settings();
  const legacy = version === "0.50.1";
  const key = legacy ? "defaultMachineAccess" : "serverAccessOrder";
  const previous = old.generalSettings[key];
  requireCondition(legacy || Array.isArray(previous), "Unexpected BB settings schema.");
  requireCondition(
    !old.experiments?.serverRoutes,
    "This release was tested with the serverRoutes experiment off. No settings changed.",
  );
  const plugins = JSON.parse(cli("plugin", "list", "--json")).plugins;
  requireCondition(
    !plugins.some((p) => p.id === id),
    "Plugin already installed. Use the update instructions in README.md.",
  );
  const meta = JSON.parse(readFileSync(directory + "dist/server.meta.json", "utf8"));
  requireCondition(
    meta.pluginId === id &&
      meta.pluginVersion === JSON.parse(readFileSync(directory + "package.json", "utf8")).version,
    "Build the plugin first.",
  );
  console.log("BB", version, "| Previous", key, JSON.stringify(previous));
  stage = "plugin installation";
  cli("plugin", "install", directory, "--yes", "--json");
  let orderChanged = false;
  try {
    stage = "gateway configuration";
    cli("plugin", "config", id, "set", "port", String(port));
    cli("plugin", "config", id, "set", "publicUrl", origin);
    const ready = (conf) =>
      conf.serverAccess.providers.some(
        (p) =>
          p.id === id &&
          p.availability?.status === "available" &&
          p.availability.serverUrl === origin,
      );
    let current = settings();
    for (let i = 0; i < 10 && !ready(current); i++) {
      await delay(300);
      current = settings();
    }
    requireCondition(ready(current), "Listener unavailable. Check for a port conflict.");
    requireCondition(
      current.serverId === old.serverId &&
        JSON.stringify(current.generalSettings[key]) === JSON.stringify(previous),
      "Server or route preference changed during setup.",
    );
    stage = "route priority";
    orderChanged = true;
    if (legacy) cli("settings", "general", key, id);
    else cli("server", "access", "order", id, ...previous.filter((route) => route !== id));
    const verified = settings();
    requireCondition(
      ready(verified) &&
        verified.serverId === old.serverId &&
        (legacy
          ? verified.serverAccess.defaultProviderId
          : verified.serverAccess.providers[0].id) === id,
      "BB did not select Direct Connect.",
    );
    console.log("PASS", id, origin, "127.0.0.1:" + port);
  } catch (error) {
    if (orderChanged) {
      try {
        cli("settings", "general", key, JSON.stringify(previous));
      } catch {
        console.error("Restore the previous route preference manually.");
      }
    }
    try {
      cli("plugin", "disable", id);
    } catch {
      console.error("Check the plugin state before retrying.");
    }
    throw error;
  }
}
install().catch(() => {
  console.error(
    "Setup stopped at",
    stage,
    "| Check BB status locally. CLI output withheld to protect secrets.",
  );
  process.exitCode = 1;
});
