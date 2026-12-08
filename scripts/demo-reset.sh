#!/usr/bin/env bash
# Wipe all demo data and start clean. Destroys the database volume.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
read -rp "This deletes ALL SecurityIQ demo data. Continue? [y/N] " ok
[ "${ok:-n}" = "y" ] || { echo "Cancelled."; exit 0; }
./scripts/demo-stop.sh
docker compose down -v >/dev/null 2>&1
rm -rf agent-state
curl -s http://localhost:8013/reset >/dev/null 2>&1
echo "Reset complete. Run ./scripts/demo-start.sh for a clean environment."
