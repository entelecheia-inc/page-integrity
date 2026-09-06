# shellcheck shell=bash

DEMO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="${DEMO_ROOT}/.venv/bin/python"
TOOL="${DEMO_ROOT}/server/integrity.py"
CLIENT="${DEMO_ROOT}/client/verify.js"
FORMAT="${DEMO_ROOT}/witness/format.js"
NOW=1700000000
TTL=2592000
WORK=""
LOG=""

setup_test() {
  local name="${1:-$(basename "$0" .sh)}"
  WORK="${DEMO_ROOT}/tests/work/${name}"
  rm -rf "${WORK}"
  mkdir -p "${WORK}/keys"
  LOG="${WORK}/integrity.log"
  export WORK LOG NOW TTL
}

dump_log() {
  echo "----- integrity.log -----"
  if [[ -f "${LOG}" ]]; then
    cat "${LOG}"
  else
    echo "(missing)"
  fi
  echo "-------------------------"
}

fail_test() {
  echo "FAIL: ${1:-test}" >&2
  if [[ -n "${2:-}" ]]; then
    echo "${2}" >&2
  fi
  if [[ "${SHOW_INTEGRITY_LOG:-}" != "1" ]]; then
    dump_log >&2
  fi
  exit 1
}

tool() {
  "${PY}" "${TOOL}" "$@"
}

keygen() {
  tool keygen --keys-dir "${WORK}/keys" "$1" >/dev/null
}

init_log() {
  tool init --log "${LOG}" --time "${NOW}" >/dev/null
}

add() {
  tool add --log "${LOG}" --keys-dir "${WORK}/keys" --time "${NOW}" --ttl "${TTL}" "$@" >/dev/null
}

checkpoint() {
  tool checkpoint --log "${LOG}" --time "${NOW}" >/dev/null
}

checksum() {
  tool checksum "$1"
}

sign_html() {
  tool sign-html --keys-dir "${WORK}/keys" "$@" >/dev/null
  local file="${!#}"
  printf '%s\n' "${file}" >> "${WORK}/.signed-html"
}

sign_file() {
  tool sign-file --keys-dir "${WORK}/keys" "$@" >/dev/null
}

write_file() {
  local dest="$1"
  mkdir -p "$(dirname "${dest}")"
  cat > "${dest}"
}

empty_witness_record() {
  write_file "${WORK}/mongo.record.json" <<'EOF'
{"domain":"example.com","birthdays":[],"versions":[],"checkpoints":[]}
EOF
}

format_witness() {
  node "${FORMAT}" --record "${WORK}/mongo.record.json" > "${WORK}/witness.json"
}

log_hash() {
  node "${FORMAT}" --hash "${LOG}"
}

sublog_json() {
  node "${FORMAT}" --sublog "${LOG}" --count "$1"
}

log_snapshot() {
  node "${FORMAT}" --snapshot "${LOG}"
}

json_field() {
  node -e "const j=JSON.parse(require('fs').readFileSync(0,'utf8')); process.stdout.write(String(j[process.argv[1]]))" "$1"
}

verify() {
  local url="$1"
  local expect="$2"
  local out
  local status=0
  if [[ ! -f "${WORK}/mongo.record.json" ]]; then
    empty_witness_record
  fi
  format_witness
  out="$(node "${CLIENT}" --root "${WORK}" --url "${url}" --now "${NOW}" --cert-key-file "${WORK}/keys/cert.pk" --witness "${WORK}/witness.json")" || status=$?
  local kind="${out%% *}"
  if [[ "${kind}" != "${expect}" ]]; then
    fail_test "$(basename "$0" .sh)" "expected ${expect}, got: ${out} (exit ${status})"
  fi
  if [[ "${expect}" == "FAIL" && "${status}" -eq 0 ]]; then
    fail_test "$(basename "$0" .sh)" "expected nonzero exit, got 0: ${out}"
  fi
  if [[ "${expect}" != "FAIL" && "${status}" -ne 0 ]]; then
    fail_test "$(basename "$0" .sh)" "expected success, exit ${status}: ${out}"
  fi
}
