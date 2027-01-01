#!/usr/bin/env bash
# Wait until the VPS deployment status reports the expected image digest and
# the public readiness endpoint answers 200.
set -euo pipefail

base_url="${1:-}"
image="${2:-}"

if [[ ! "$base_url" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
  echo 'Base URL must be a plain HTTPS origin.' >&2
  exit 64
fi

if [[ ! "$image" =~ ^ghcr\.io/janouwehand/privacylink@sha256:[a-f0-9]{64}$ ]]; then
  echo 'Image must be the expected GHCR image pinned by a SHA-256 digest.' >&2
  exit 64
fi

status_url="$base_url/.well-known/privacylink-deployment.json"
readiness_url="$base_url/health/ready"

for attempt in {1..60}; do
  status_json=$(curl --fail --silent --show-error --max-time 5 "$status_url" 2>/dev/null || true)
  if printf '%s' "$status_json" | grep -qF "\"image\":\"$image\""; then
    readiness_code=$(curl --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' "$readiness_url" 2>/dev/null || true)
    if [[ "$readiness_code" == '200' ]]; then
      echo "Deployment live at $base_url ($image)"
      exit 0
    fi
  fi
  sleep 5
done

echo "Deployment did not report $image at $base_url in time." >&2
exit 1
