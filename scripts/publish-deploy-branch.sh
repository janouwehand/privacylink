#!/usr/bin/env bash
# Publish a pinned PrivacyLink image digest to a deployment branch.
# The VPS polls that branch locally; no inbound SSH connection is required.
set -euo pipefail

branch="${1:-}"
image="${2:-}"

if [[ ! "$image" =~ ^ghcr\.io/janouwehand/privacylink@sha256:[a-f0-9]{64}$ ]]; then
  echo 'Image must be the expected GHCR image pinned by a SHA-256 digest.' >&2
  exit 64
fi

case "$branch" in
  deploy-staging|deploy-production) ;;
  *) echo 'Branch must be deploy-staging or deploy-production.' >&2; exit 64 ;;
esac

: "${GITHUB_TOKEN:?Set GITHUB_TOKEN}"
: "${GITHUB_REPOSITORY:?Set GITHUB_REPOSITORY}"
: "${GITHUB_SHA:?Set GITHUB_SHA}"

work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT
cd "$work_dir"

git init --quiet --initial-branch "$branch"
git config user.name 'github-actions[bot]'
git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
printf '%s\n' "$image" > image.txt
git add image.txt
git commit --quiet -m "Deploy $GITHUB_SHA"
git push --quiet --force "https://x-access-token:${GITHUB_TOKEN}@github.com/${GITHUB_REPOSITORY}.git" "$branch"
