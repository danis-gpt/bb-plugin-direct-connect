import { Grants } from "./grants.js";
import { startGateway } from "./gateway.js";
import { originFor } from "./policy.js";

export default async function directConnect(bb) {
  const settings = bb.settings.define({
    publicUrl: {
      type: "string",
      label: "Machine HTTPS origin",
      default: "",
      description:
        "Dedicated hostname, e.g. https://machines.example.org. Clear to stop the gateway.",
    },
    port: {
      type: "number",
      label: "Local gateway port",
      default: 38901,
      description: "Reverse proxy target on 127.0.0.1. Use a separate port for each BB.",
    },
  });
  const grants = new Grants(bb.storage.database());
  const api = bb.experimental_serverAccess;
  let current,
    running = false;
  let work = Promise.resolve();
  function configure(config) {
    work = work
      .then(async () => {
        const previous = current;
        current = undefined;
        await previous?.server.close();
        if (running && config.publicUrl?.trim()) {
          const origin = originFor(config.publicUrl);
          const port = config.port;
          if (!Number.isInteger(port) || port < 1024 || port > 65535) throw Error("Invalid port");
          const server = await startGateway({
            origin,
            port,
            grants,
            backend: () => bb.server.loopbackBaseUrl,
          });
          current = { origin, server };
        }
      })
      .catch(() => {
        bb.log.error(
          "Direct Connect unavailable. Check the dedicated HTTPS origin and loopback port.",
        );
      });
    return work;
  }
  api.register({
    id: "direct-connect",
    routeKind: "custom",
    displayName: "Direct Connect",
    description: "Use a dedicated HTTPS gateway on your own infrastructure.",
    availability() {
      return current && running
        ? { status: "available", serverUrl: current.origin }
        : {
            status: "setup-required",
            message:
              "Set the machine HTTPS origin and check the local gateway port in Direct Connect settings.",
          };
    },
    async acquire(input) {
      if (!current || !running) return { status: "failed", message: "Direct Connect is offline." };
      return grants.issue(current.origin, input);
    },
    async release(input) {
      const id = grants.revoke(input);
      if (id) current?.server.disconnect(id);
    },
  });
  settings.onChange((next) => {
    if (running)
      configure(next).then(() => {
        if (running) api.recheck();
      });
  });
  // BB creates the replacement factory before disposing the old one.
  // Service activation, unlike the factory, runs after the old port is free.
  bb.background.service("machine-gateway", {
    async start(signal) {
      running = true;
      try {
        await configure(await settings.get());
        if (!signal.aborted) {
          api.recheck();
          await new Promise((resolve) => {
            if (signal.aborted) resolve();
            else signal.addEventListener("abort", resolve, { once: true });
          });
        }
      } finally {
        running = false;
        await work;
        await current?.server.close();
        current = undefined;
      }
    },
  });
}
