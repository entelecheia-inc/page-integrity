#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
PY="${ROOT}/.venv/bin/python"
export PYTHONPATH="${ROOT}"

if [[ ! -x "${PY}" ]]; then
  python3 -m venv "${ROOT}/.venv"
fi
PIP_DISABLE_PIP_VERSION_CHECK=1 "${PY}" -m pip install -q -r "${ROOT}/requirements.txt"
if [[ -f "${ROOT}/package.json" ]]; then
  (cd "${ROOT}" && npm install --silent --no-fund --no-audit)
fi

run_one() {
  local test_path="$1"
  if [[ ! -f "${test_path}" ]]; then
    echo "unknown test: ${test_path}" >&2
    return 1
  fi
  local name
  name="$(basename "${test_path}" .sh)"
  echo "=== ${name} ==="
  if bash "${test_path}"; then
    echo "ok"
    return 0
  fi
  return 1
}

show_generated_log() {
  local name="$1"
  local work="${ROOT}/tests/work/${name}"
  local log="${work}/integrity.log"
  if [[ ! -f "${work}/.dumped-log" ]]; then
    echo
    echo "----- integrity.log -----"
    if [[ -f "${log}" ]]; then
      cat "${log}"
    else
      echo "(missing)"
    fi
    echo "-------------------------"
  fi
  if [[ -f "${work}/witness.json" ]]; then
    echo
    echo "----- witness.json -----"
    cat "${work}/witness.json"
    echo "-------------------------"
  fi
  local list="${work}/.signed-html"
  if [[ -f "${list}" ]]; then
    while IFS= read -r file; do
      [[ -n "${file}" ]] || continue
      local rel="${file#"${work}/"}"
      echo
      echo "----- ${rel} -----"
      if [[ -f "${file}" ]]; then
        cat "${file}"
      else
        echo "(missing)"
      fi
      echo "-------------------------"
    done < "${list}"
  fi
}

run_integrity_tests() {
  local failed=0
  local passed=0
  local test_path
  local name
  for test_path in "${ROOT}"/tests/*.sh; do
    name="$(basename "${test_path}")"
    if [[ "${name}" == "helpers.sh" ]]; then
      continue
    fi
    if run_one "${test_path}"; then
      passed=$((passed + 1))
    else
      failed=$((failed + 1))
    fi
  done
  echo
  echo "integrity-tests  passed: ${passed}  failed: ${failed}"
  if [[ "${failed}" -ne 0 ]]; then
    return 1
  fi
}

run_witness_tests() {
  echo "=== witness-tests ==="
  node --test "${ROOT}/witness-tests"/*.js
}

run_one_integrity() {
  local target="$1"
  local test_path=""
  if [[ -f "${target}" ]]; then
    test_path="${target}"
  elif [[ -f "${ROOT}/tests/${target}" ]]; then
    test_path="${ROOT}/tests/${target}"
  elif [[ -f "${ROOT}/tests/${target}.sh" ]]; then
    test_path="${ROOT}/tests/${target}.sh"
  else
    echo "unknown test: ${target}" >&2
    exit 1
  fi
  local name
  name="$(basename "${test_path}" .sh)"
  export SHOW_INTEGRITY_LOG=1
  if run_one "${test_path}"; then
    show_generated_log "${name}"
    exit 0
  fi
  show_generated_log "${name}"
  exit 1
}

if [[ $# -eq 0 ]]; then
  failed=0
  run_integrity_tests || failed=1
  echo
  run_witness_tests || failed=1
  exit "${failed}"
fi

case "$1" in
  integrity-tests)
    run_integrity_tests
    ;;
  witness-tests)
    run_witness_tests
    ;;
  *)
    run_one_integrity "$1"
    ;;
esac
