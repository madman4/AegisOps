#!/usr/bin/env bash
set -euo pipefail

echo "[1/2] Rebuilding backend & frontend images from local code (no cache)..."
docker compose build --no-cache backend frontend

echo "[2/2] Recreating backend & frontend containers..."
docker compose up -d --force-recreate --no-deps backend frontend

docker compose ps backend frontend
echo "Done! Local build is now live."
