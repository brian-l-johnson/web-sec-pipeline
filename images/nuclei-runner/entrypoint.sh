#!/usr/bin/env sh
# entrypoint.sh — run nuclei against TARGET_URL and write JSONL output.
set -eu

: "${TARGET_URL:?TARGET_URL env var is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR env var is required}"

# Strip URL fragment (#...) — fragments are client-side routing only and
# cause HTTP scanners to send malformed or empty requests.
TARGET_URL=$(printf '%s' "${TARGET_URL}" | sed 's/#.*//')

TEMPLATES="${HOME}/nuclei-templates"

mkdir -p "${OUTPUT_DIR}"

echo "[nuclei-runner] TARGET_URL=${TARGET_URL}"
echo "[nuclei-runner] OUTPUT_DIR=${OUTPUT_DIR}"
echo "[nuclei-runner] nuclei version: $(nuclei -version 2>&1 | head -1)"

if [ ! -d "${TEMPLATES}" ] || [ -z "$(ls -A "${TEMPLATES}" 2>/dev/null)" ]; then
    echo "[nuclei-runner] ERROR: templates not found at '${TEMPLATES}'" >&2
    exit 1
fi

# Use http/ subtree (nuclei-templates v9+ layout).
# Fall back to entire templates dir if http/ is absent.
if [ -d "${TEMPLATES}/http" ]; then
    TEMPLATE_ARG="http"
else
    TEMPLATE_ARG="."
fi

# Repo-maintained custom templates, baked in at /custom-templates. Only added
# when at least one template exists — an empty -t dir makes nuclei error out.
CUSTOM_TEMPLATES="${CUSTOM_TEMPLATES:-/custom-templates}"
set -- -t "${TEMPLATE_ARG}"
if [ -n "$(find "${CUSTOM_TEMPLATES}" \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null | head -1)" ]; then
    set -- "$@" -t "${CUSTOM_TEMPLATES}"
    echo "[nuclei-runner] custom templates: ${CUSTOM_TEMPLATES} ($(find "${CUSTOM_TEMPLATES}" \( -name '*.yaml' -o -name '*.yml' \) | wc -l | tr -d ' '))"
fi

echo "[nuclei-runner] Starting scan (templates: $*)..."

# Nuclei exits non-zero when individual templates error (SSL, DNS, etc.)
# even when findings were successfully written. Treat the scan as successful
# if the output file was created — the coordinator only cares about the JSONL.
set +e
nuclei \
    -u "${TARGET_URL}" \
    "$@" \
    -severity low,medium,high,critical \
    -json-export "${OUTPUT_DIR}/nuclei.jsonl" \
    -no-interactsh \
    -system-resolvers \
    -stats \
    -v
NUCLEI_EXIT=$?
set -e

if [ -f "${OUTPUT_DIR}/nuclei.jsonl" ]; then
    echo "[nuclei-runner] scan complete (nuclei exit=${NUCLEI_EXIT})"
    exit 0
fi
echo "[nuclei-runner] ERROR: nuclei produced no output (exit=${NUCLEI_EXIT})" >&2
exit $NUCLEI_EXIT
