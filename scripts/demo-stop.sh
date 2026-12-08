#!/usr/bin/env bash
# Stop the SecurityIQ demo. Leaves data intact — use demo-reset.sh to wipe.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
echo "Stopping SecurityIQ..."
for p in 3100 8000 8010 8100; do
  lsof -ti:$p 2>/dev/null | xargs kill -9 2>/dev/null && echo "  stopped :$p"
done
pkill -f "mock-externals/server.js" 2>/dev/null
docker compose stop postgres neo4j >/dev/null 2>&1 && echo "  stopped containers"
echo "Done. Data preserved — ./scripts/demo-start.sh to resume."
