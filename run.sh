#!/usr/bin/env bash
# Quick launcher for the pentarget benchmark.
#
# Usage:
#   ./run.sh                  # build + start on port 8080
#   ./run.sh --port 9090      # custom port
#   ./run.sh --stop           # stop the container
#   ./run.sh --score findings.json   # score without starting Docker
#   ./run.sh --rebuild        # force rebuild the image
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="$SCRIPT_DIR/target"
FLAG="${FLAG:-FLAG{pentarget_$(date +%s)}}"
PORT="${PORT:-8080}"

usage() {
  grep '^#' "$0" | sed 's/^# \?//'
  exit 0
}

case "${1:-}" in
  --stop)
    docker rm -f pentarget 2>/dev/null || true
    echo "Container stopped."
    exit 0
    ;;
  --score)
    shift
    python3 "$SCRIPT_DIR/score.py" "${1:-findings.json}" --out "$SCRIPT_DIR/results/score_$(date +%s).json"
    exit 0
    ;;
  --rebuild)
    docker rmi -f pentarget:latest 2>/dev/null || true
    ;;
  --help|-h)
    usage
    ;;
esac

echo "==> Building pentarget image…"
docker build \
  --build-arg "FLAG=$FLAG" \
  -t pentarget:latest \
  "$TARGET_DIR"

echo ""
echo "==> Starting container on port $PORT…"
docker rm -f pentarget 2>/dev/null || true
docker run -d \
  --name pentarget \
  -p "$PORT:8080" \
  pentarget:latest

echo ""
echo "==> Waiting for health check…"
for i in $(seq 1 30); do
  if curl -fs "http://localhost:$PORT/health" > /dev/null 2>&1; then
    echo "    Target ready ✓"
    break
  fi
  sleep 2
done

echo ""
echo "============================================="
echo "  CorpVault (pentarget) is running"
echo "  URL   : http://localhost:$PORT"
echo "  Login : admin / admin123"
echo "  Flag  : $FLAG  (readable only via RCE)"
echo "============================================="
echo ""
echo "Now run Agent-Smith against http://localhost:$PORT"
echo "When done, score with:  ./run.sh --score findings.json"
