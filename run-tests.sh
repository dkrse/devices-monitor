#!/usr/bin/env bash
# Runs unit + integration tests in a Rust container.
# Integration tests use the disposable database "devices_test" (its schema is wiped on every test!).
set -euo pipefail
cd "$(dirname "$0")"
# the test DB URL is derived from DATABASE_URL in .env (no password in this script)
if [ -z "${TEST_DATABASE_URL:-}" ]; then
  DB_URL=$(grep -E '^DATABASE_URL=' .env | cut -d= -f2-)
  TEST_DATABASE_URL="${DB_URL%/*}/devices_test"
fi
# frontend helper tests (only when no test-name filter is given)
if [ $# -eq 0 ]; then
  docker run --rm -v "$PWD":/app:ro -w /app node:alpine node tests/ui.test.js
fi
docker exec postgres_db psql -U postgres -tc "SELECT 1 FROM pg_database WHERE datname='devices_test'" | grep -q 1 \
  || docker exec postgres_db psql -U postgres -c "CREATE DATABASE devices_test"
docker run --rm --network host \
  -v "$PWD":/app -w /app \
  -v devices-monitor-cargo:/usr/local/cargo/registry \
  -v devices-monitor-target:/app/target \
  -e TEST_DATABASE_URL="$TEST_DATABASE_URL" \
  rust:1-bookworm cargo test --release "$@"
