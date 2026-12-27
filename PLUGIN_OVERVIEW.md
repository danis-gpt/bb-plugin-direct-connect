# Connect a machine through your own server

Use **Add machine → Manual** in BB with a dedicated HTTPS hostname for installers and machine traffic. The laptop opens outbound HTTPS and WebSocket connections, so it can sit behind NAT and change networks. Your browser can keep using its own mTLS-protected hostname.

Direct Connect is a server plugin for administrators who control DNS, TLS and a reverse proxy. Installing the plugin alone leaves the gateway off. You must configure the hostname, proxy and route priority.

## Set up

1. Use BB 0.50.1 or 0.52.0 on Linux with the serverRoutes experiment off. Back up the BB database and record your current access order.
2. Point a dedicated hostname such as machines.example.org at the server proxy. Arrange a trusted TLS certificate.
3. In Direct Connect settings choose a free loopback port such as 38901 and set the machine HTTPS origin. Direct the proxy to the plugin listener on 127.0.0.1. Keep the BB API port private.
4. Follow the version-specific route settings in the guide. Test that the machine hostname rejects access to the browser UI and requests without a credential.
5. Create a fresh Manual command in BB. Confirm it points at the machine hostname and run it privately on the intended computer. Verify Online and run hostname in a terminal on that machine.

## Trust and access

This plugin runs with BB server permissions. It handles BB enrollment credentials and stores an instance secret and credential digests in plugin storage. Protect the database, backups and proxy. Keep request headers, bodies and query strings out of logs.

BB creates the installer and runs its own host service. Only supported machine routes are forwarded. Each machine has its own grant. Removing that machine in BB with the plugin active revokes the grant. Existing processes may continue on the machine.

[Setup, verification and rollback](https://github.com/danis-gpt/bb-plugin-direct-connect#readme)

[Nginx template](https://github.com/danis-gpt/bb-plugin-direct-connect/blob/main/deploy/nginx.conf)

[Инструкция на русском](https://github.com/danis-gpt/bb-plugin-direct-connect/blob/main/README.ru.md)
