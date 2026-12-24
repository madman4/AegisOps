#!/usr/bin/env bash
set -euo pipefail

echo "[1/3] Pulling latest code from origin/main..."
git fetch origin
# Preserve local edits and stop on conflicting or divergent updates.
git merge --ff-only origin/main
git log -1 --oneline

echo "[2/3] Rebuilding backend & frontend images (no cache)..."
docker compose build --no-cache backend frontend

echo "[3/3] Recreating backend & frontend containers..."
docker compose up -d --force-recreate --no-deps backend frontend

docker compose ps backend frontend
echo "Done! Latest version is now live."
