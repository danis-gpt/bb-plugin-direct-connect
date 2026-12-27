#!/usr/bin/env bash
# Linux x86_64. Do not log candidate secrets, including failures.
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --fail --silent --show-error --location --max-time 60 --retry 2 \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  --output "$work/gitleaks.tar.gz"
(cd "$work" && printf '%s  %s\n' \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
  gitleaks.tar.gz | sha256sum -c - && tar -xzf gitleaks.tar.gz gitleaks)
case "$1" in
  history) "$work/gitleaks" git . --log-opts="--all --full-history" --redact=100 --no-banner --config .github/security/gitleaks.toml ;;
  archive) "$work/gitleaks" dir artifacts --max-archive-depth 2 --redact=100 --no-banner --config .github/security/gitleaks.toml ;;
  *) exit 2 ;;
esac
