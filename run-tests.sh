#!/usr/bin/env bash
# Runs unit + integration tests in a Rust container.
# Integration tests use the disposable database "devices_test" (its schema is wiped on every test!).
set -euo pipefail
cd "$(dirname "$0")"
docker exec postgres_db psql -U postgres -tc "SELECT 1 FROM pg_database WHERE datname='devices_test'" | grep -q 1 \
  || docker exec postgres_db psql -U postgres -c "CREATE DATABASE devices_test"
docker run --rm --network host \
  -v "$PWD":/app -w /app \
  -v devices-monitor-cargo:/usr/local/cargo/registry \
  -v devices-monitor-target:/app/target \
  -e TEST_DATABASE_URL="${TEST_DATABASE_URL:-postgres://postgres:dexxxx1@127.0.0.1:5432/devices_test}" \
  rust:1-bookworm cargo test --release "$@"
