#!/usr/bin/env bash
# entrypoint.sh — build the automation plan for this scan and launch ZAP.
set -euo pipefail

: "${TARGET_URL:?TARGET_URL env var is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR env var is required}"
SCAN_PROFILE="${SCAN_PROFILE:-passive}"

# Strip URL fragment (#...) — fragments are client-side routing only and
# cause HTTP scanners to send malformed or empty requests.
TARGET_URL=$(printf '%s' "${TARGET_URL}" | sed 's/#.*//')

mkdir -p "${OUTPUT_DIR}"

PLAN="/tmp/automation-plan-${$}.yaml"

# Build the plan: substitute TARGET_URL/OUTPUT_DIR, apply SCOPE, drop the
# active scan for passive profiles, and (when CRAWL_DIR has them) import the
# crawl HAR and add replacer rules carrying the crawl's session headers.
export TARGET_URL
python3 /app/gen_plan.py /app/automation-plan.yaml "${PLAN}"

echo "[zap-runner] TARGET_URL=${TARGET_URL}"
echo "[zap-runner] SCAN_PROFILE=${SCAN_PROFILE}"
echo "[zap-runner] OUTPUT_DIR=${OUTPUT_DIR}"
echo "[zap-runner] CRAWL_DIR=${CRAWL_DIR:-<none>}"
echo "[zap-runner] Starting ZAP automation framework..."

exec zap.sh -cmd -autorun "${PLAN}"
