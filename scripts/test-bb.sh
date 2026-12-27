#!/bin/bash
# Linux-only integration runner. Nothing from the operator's home or BB
# environment is mounted. PID namespace teardown also stops detached daemons.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
runtime=$(mktemp -d)
trap 'rm -rf -- "$runtime"' EXIT
if test -n "${BB_TEST_PREFIX:-}"; then
  prefix=$(realpath "$BB_TEST_PREFIX")
else
  prefix="$runtime/npm"
  version=${BB_TEST_VERSION:-0.52.0}
  case "$version" in
    0.50.1|0.52.0) ;;
    *) exit 2 ;;
  esac
  npm install --ignore-scripts --no-fund --no-audit --prefix "$prefix" "bb-app@$version"
fi
test -x "$prefix/node_modules/.bin/bb"
mkdir "$runtime/run" "$runtime/plugin"
cp -R package.json src scripts test deploy "$runtime/plugin/"
if test -n "${BB_TEST_NGINX:-}"; then
  test -x "$BB_TEST_NGINX"
  cp -- "$BB_TEST_NGINX" "$runtime/plugin/nginx"
fi
exec_test() {
  bwrap --die-with-parent --unshare-pid --unshare-ipc --ro-bind /usr /usr \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /etc /etc --ro-bind-try /run/systemd/resolve /run/systemd/resolve \
    --proc /proc --dev /dev --tmpfs /tmp --dir "$(getent passwd "$(id -u)" | cut -d: -f6)" \
    --ro-bind "$prefix" /opt/bb --ro-bind "$runtime/plugin" /plugin \
    --bind "$runtime/run" /lab --chdir /lab \
    /usr/bin/env -i PATH=/opt/bb/node_modules/.bin:/usr/bin:/bin \
    BB_TEST_GIT_REF="${BB_TEST_GIT_REF:-}" BB_TELEMETRY=false SHELL=/bin/bash LANG=C.UTF-8 npm_config_fund=false npm_config_audit=false npm_config_fetch_retries=1 \
    node /plugin/test/integration.mjs
}
exec_test
