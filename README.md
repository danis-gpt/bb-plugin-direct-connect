# BB Direct Connect

[Security and signature verification](https://github.com/danis-gpt/bb-plugin-direct-connect/blob/v1.0.2/SECURITY.md) · [Русская инструкция](README.ru.md) · [Release and ZIP](https://github.com/danis-gpt/bb-plugin-direct-connect/releases/tag/v1.0.2) · [Verification](VERIFICATION.md)

Connect an execution machine to a self-hosted BB server with **Settings → Machines → Add machine → Manual**. The machine opens outbound HTTPS and WebSocket connections to your server. A laptop behind NAT needs no static IP or inbound port. You can keep the BB browser interface behind a client certificate.

```text
Browser  ── mTLS ──────► bb.example.org ─────────────────────────────► BB
Laptop   ── HTTPS/WSS ─► machines.example.org:443 ─► 127.0.0.1:38901 ─► BB loopback
                              reverse proxy         Direct Connect
```

BB generates the installer, enrolls the machine and runs the host service. This plugin supplies the machine route through the experimental server access API. It requires administrative access to DNS and a TLS reverse proxy. To dispatch individual jobs from an existing server thread, see the separate [BB Compute plugin](https://github.com/danis-gpt/bb-plugin-compute).

## Before installation

- Use **BB 0.50.1 or 0.52.0** on Linux, the matching CLI, Node.js 22.19+ and the `serverRoutes` experiment off. Other BB releases have not been qualified.
- Keep the BB API on a private interface. Retain the existing controls on the browser hostname. Back up BB state and record your current route preference for rollback. Review the source before installing a plugin with BB server privileges.
- Give each BB instance its own hostname, loopback port and plugin storage. Point the machine hostname at the server proxy. Obtain a trusted certificate. Keep that hostname closed until the gateway is configured.
- Run the commands as the BB service owner in the same network namespace. Replace the example addresses and ports. Choose one installation method.

## Install from GitHub

```bash
export BB_SERVER_URL=http://127.0.0.1:38886
bb --version
bb plugin install git:https://github.com/danis-gpt/bb-plugin-direct-connect.git@v1.0.2
```

If you installed **Direct Connect** from BB Community, verify the source is `danis-gpt/bb-plugin-direct-connect` and skip the install command. A fresh installation leaves the gateway off. Set the port first, then the bare HTTPS origin.

```bash
bb plugin config direct-connect set port 38901
bb plugin config direct-connect set publicUrl https://machines.example.org
```

The plugin listens only on `127.0.0.1`. To use the proxy template and validation scripts below, download and unpack the [tagged source](https://github.com/danis-gpt/bb-plugin-direct-connect/archive/refs/tags/v1.0.2.zip) and work from its root. Skip `scripts/setup.mjs` for a Git or catalog install.

### Alternative installation from the release ZIP

Download the attached ZIP and its checksum from [Releases](https://github.com/danis-gpt/bb-plugin-direct-connect/releases/tag/v1.0.2). Keep this installation directory in place. The setup script checks the CLI and server versions, installs the local plugin, checks its availability and selects it for new machines. It refuses to replace an existing installation. Save the previous route setting it prints.

```bash
sha256sum -c bb-direct-connect-1.0.2.zip.sha256
unzip bb-direct-connect-1.0.2.zip
cd bb-direct-connect-1.0.2
export BB_SERVER_URL=http://127.0.0.1:38886
export BB_BIN="$(command -v bb)"
npm test
node scripts/setup.mjs https://machines.example.org 38901
```

## Configure the reverse proxy

**Send the machine hostname only to the plugin gateway. Pointing it at the BB API port can expose the server.**

Include [deploy/nginx.conf](deploy/nginx.conf) in the Nginx `http` block. Replace the hostname, certificate paths and gateway port. Use unique zone and variable names for additional instances. Validate with `nginx -t` before reloading. If the proxy is in a different container, provide a private connection to the gateway in BB's namespace.

For another proxy, preserve the original Host, path, query, Authorization, X-BB-Enrollment and X-BB-Direct-Machine. Set X-Forwarded-Proto from the TLS connection. Forward [WebSocket upgrades](https://nginx.org/en/docs/http/websocket.html) over HTTP/1.1. Disable caching and request logging. Apply connection and rate limits. Reject plaintext traffic and avoid redirects on the machine endpoint.

Open the TLS endpoint and run this check from a machine that uses public DNS for your hostname.

```bash
node scripts/check-public.mjs https://machines.example.org
```

Expect a valid TLS connection, 404 for the browser UI and general API, and 403 for installer, update and WebSocket requests without valid credentials. Stop and check the proxy if the test fails. It performs no enrollment.

## Select the route and enroll a machine

For a Git or catalog install, choose the command for your BB version. Skip this step if the ZIP installer already selected the route.

**BB 0.52.0** — if you have a custom order, append the remaining route IDs in their previous order after `direct-connect`.

```bash
bb server access order direct-connect
```

**BB 0.50.1**

```bash
bb settings general defaultMachineAccess direct-connect
```

1. Open the protected BB browser interface and choose **Add machine → Manual**. Confirm the new command points to your machine hostname. Generate a fresh command if the route is wrong. Editing an old URL cannot move its grant.
2. Run the generated command privately on the intended computer under the account that should run the BB service. Use PowerShell on Windows or a shell with curl on Linux. Never paste a real enrollment command into chat, issues or logs.
3. Wait for **Online**. Select the new machine in a BB terminal and run `hostname`. Compare with the local name. Change networks and verify the machine reconnects.
4. Use a separate enrollment for each computer. To revoke a machine, remove it in BB while this plugin is active. Revoking transport access may leave processes running on the computer.

## Access and recovery

The plugin handles enrollment codes and verifies the BB bootstrap response. Each machine receives its own gateway credential. Sessions require the matching BB host credential too. The route credential alone allows update downloads and health checks. Plugin storage includes a secret and credential digests. Protect the database, backups, proxy and BB administrator account. A user with permission to execute commands has the privileges of the machine service account.

Use a fresh enrollment if a command expired, was already redeemed or became public. On 403 check expiry and header forwarding. On 421 check Host. On 502 check the loopback target and listener. If installation succeeds but the machine stays offline, check WebSocket forwarding and timeouts. Keep certificate verification enabled.

To roll back, close the machine endpoint, restore your exact previous route preference and run `bb plugin disable direct-connect`. For previously automatic settings only, the restore commands are `bb settings general serverAccessOrder '[]'` on 0.52.0 or `bb settings general defaultMachineAccess null` on 0.50.1. Check that the browser still works and the gateway port is closed. Disabling preserves plugin storage. Removing the plugin deletes it.

## Development

Run `npm test` for local checks and `npm run build` with the matching BB CLI. Integration tests start temporary BB instances on Linux with bubblewrap and use test credentials. They need system Node.js in `/usr/bin`, OpenSSL, curl, tar, npm access and free loopback ports 46519–46524. Run the versions sequentially. An optional `BB_TEST_NGINX` points to an Nginx executable for testing the included proxy template.

```bash
BB_TEST_VERSION=0.50.1 npm run test:bb
BB_TEST_VERSION=0.52.0 npm run test:bb
python3 scripts/release.py
```

For a public Git install test add `BB_TEST_GIT_REF=v1.0.2` or the full commit SHA. Without it the suite uses the local installer. [MIT license](LICENSE)
