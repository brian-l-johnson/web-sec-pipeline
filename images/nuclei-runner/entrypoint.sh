#!/usr/bin/env sh
# entrypoint.sh — run nuclei for one pipeline scan and write JSONL output.
#
# Without crawl inputs it scans TARGET_URL with the community http/ templates
# (plus /custom-templates), unauthenticated — the original behaviour.
#
# With CRAWL_DIR/scan-inputs/ (written by the crawler) it instead, for each
# in-scope origin listed in targets.txt:
#   1. runs the http/ (+custom) templates, sending that host's session headers
#      from <idx>.headers (Cookie and/or auth header) with -H
#   2. for active/full profiles, runs the dast/ templates over the requests the
#      browser actually made (<idx>.requests.jsonl, -im jsonl -dast), with the
#      same headers. nuclei drops the recorded Cookie from jsonl input, which is
#      why the session is passed via -H rather than relied on from the recording.
#
# Each run writes its own JSONL part; they are concatenated into
# OUTPUT_DIR/nuclei.jsonl, which the coordinator parses.
set -eu

: "${TARGET_URL:?TARGET_URL env var is required}"
: "${OUTPUT_DIR:?OUTPUT_DIR env var is required}"
SCAN_PROFILE="${SCAN_PROFILE:-passive}"

# Strip URL fragment (#...) — fragments are client-side routing only and
# cause HTTP scanners to send malformed or empty requests.
TARGET_URL=$(printf '%s' "${TARGET_URL}" | sed 's/#.*//')

TEMPLATES="${HOME}/nuclei-templates"
INPUTS="${CRAWL_DIR:+${CRAWL_DIR}/scan-inputs}"
SEVERITY="low,medium,high,critical"

mkdir -p "${OUTPUT_DIR}"
PARTS="${OUTPUT_DIR}/parts"
rm -rf "${PARTS}"
mkdir -p "${PARTS}"

echo "[nuclei-runner] TARGET_URL=${TARGET_URL}"
echo "[nuclei-runner] OUTPUT_DIR=${OUTPUT_DIR}"
echo "[nuclei-runner] SCAN_PROFILE=${SCAN_PROFILE}"
echo "[nuclei-runner] CRAWL_DIR=${CRAWL_DIR:-<none>}"
echo "[nuclei-runner] nuclei version: $(nuclei -version 2>&1 | head -1)"
echo "[nuclei-runner] community templates: $(cat "${HOME}/nuclei-templates/.build-commit" 2>/dev/null || echo unknown)"

if [ ! -d "${TEMPLATES}" ] || [ -z "$(ls -A "${TEMPLATES}" 2>/dev/null)" ]; then
    echo "[nuclei-runner] ERROR: templates not found at '${TEMPLATES}'" >&2
    exit 1
fi

# Use http/ subtree (nuclei-templates v9+ layout).
# Fall back to entire templates dir if http/ is absent.
if [ -d "${TEMPLATES}/http" ]; then
    HTTP_TEMPLATES="http"
else
    HTTP_TEMPLATES="."
fi

# Repo-maintained custom templates, baked in at /custom-templates. Only added
# when at least one template exists — an empty -t dir makes nuclei error out.
CUSTOM_TEMPLATES="${CUSTOM_TEMPLATES:-/custom-templates}"
CUSTOM_COUNT=$(find "${CUSTOM_TEMPLATES}" \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null | wc -l | tr -d ' ')
if [ "${CUSTOM_COUNT}" -gt 0 ]; then
    echo "[nuclei-runner] custom templates: ${CUSTOM_TEMPLATES} (${CUSTOM_COUNT})"
fi

DAST=0
case "${SCAN_PROFILE}" in
    active|full) [ -d "${TEMPLATES}/dast" ] && DAST=1 ;;
esac

RUNS=0
OK_RUNS=0
LAST_EXIT=0

# run_nuclei <part-name> <nuclei args...>
# stdin is /dev/null: nuclei reads targets from a non-tty stdin, which inside
# the targets.txt loop would swallow the remaining lines.
run_nuclei() {
    part="$1"
    shift
    RUNS=$((RUNS + 1))
    set +e
    nuclei "$@" \
        -severity "${SEVERITY}" \
        -jsonl -o "${PARTS}/${part}.jsonl" \
        -no-interactsh \
        -system-resolvers \
        -stats \
        -v </dev/null
    ec=$?
    set -e
    # nuclei exits non-zero when individual templates error (SSL, DNS, etc.)
    # even though the scan ran; only "no output and non-zero" counts as failed.
    if [ $ec -eq 0 ] || [ -f "${PARTS}/${part}.jsonl" ]; then
        OK_RUNS=$((OK_RUNS + 1))
    fi
    LAST_EXIT=$ec
    echo "[nuclei-runner] ${part} done (exit=${ec})"
}

# scan_origin <idx> <url>
scan_origin() {
    idx="$1"
    url="$2"
    set --
    hdr="${INPUTS}/${idx}.headers"
    if [ -n "${INPUTS}" ] && [ -f "${hdr}" ]; then
        set -- -H "${hdr}"
        auth="authenticated"
    else
        auth="unauthenticated"
    fi

    echo "[nuclei-runner] [${idx}] ${url} — http templates (${auth})"
    if [ "${CUSTOM_COUNT}" -gt 0 ]; then
        run_nuclei "http-${idx}" -u "${url}" -t "${HTTP_TEMPLATES}" -t "${CUSTOM_TEMPLATES}" "$@"
    else
        run_nuclei "http-${idx}" -u "${url}" -t "${HTTP_TEMPLATES}" "$@"
    fi

    reqs="${INPUTS}/${idx}.requests.jsonl"
    if [ "${DAST}" -eq 1 ] && [ -n "${INPUTS}" ] && [ -s "${reqs}" ]; then
        echo "[nuclei-runner] [${idx}] ${url} — dast over $(wc -l < "${reqs}" | tr -d ' ') recorded request(s) (${auth})"
        run_nuclei "dast-${idx}" -im jsonl -l "${reqs}" -dast -t dast "$@"
    fi
}

if [ -n "${INPUTS}" ] && [ -s "${INPUTS}/targets.txt" ]; then
    echo "[nuclei-runner] using crawl inputs: $(wc -l < "${INPUTS}/targets.txt" | tr -d ' ') origin(s), dast=${DAST}"
    # Read the list up front so nothing inside the loop can consume it.
    TARGETS=$(cat "${INPUTS}/targets.txt")
    OLDIFS=$IFS
    IFS='
'
    for line in ${TARGETS}; do
        IFS=$OLDIFS
        idx=${line%% *}
        url=${line#* }
        [ -n "${idx}" ] && [ -n "${url}" ] && scan_origin "${idx}" "${url}"
        IFS='
'
    done
    IFS=$OLDIFS
else
    echo "[nuclei-runner] no crawl inputs — scanning TARGET_URL unauthenticated"
    scan_origin 0 "${TARGET_URL}"
fi

# Combine parts. An empty file is a valid "no findings" result.
: > "${OUTPUT_DIR}/nuclei.jsonl"
for f in "${PARTS}"/*.jsonl; do
    [ -f "$f" ] && cat "$f" >> "${OUTPUT_DIR}/nuclei.jsonl"
done
FINDINGS=$(grep -c . "${OUTPUT_DIR}/nuclei.jsonl" || true)

if [ "${OK_RUNS}" -gt 0 ]; then
    echo "[nuclei-runner] scan complete: ${OK_RUNS}/${RUNS} run(s) ok, ${FINDINGS} finding(s)"
    exit 0
fi
echo "[nuclei-runner] ERROR: every nuclei run failed (last exit=${LAST_EXIT})" >&2
exit "${LAST_EXIT}"
