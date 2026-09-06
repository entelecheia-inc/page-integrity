#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

old=$((NOW - 40 * 24 * 60 * 60))
write_file "${WORK}/mongo.record.json" <<EOF
{
  "domain": "example.com",
  "birthdays": [${old}],
  "updatedAt": "drop-me",
  "versions": [
    {"hash": "sha256-old", "captured_at": ${old}},
    {"hash": "sha256-new", "captured_at": ${NOW}}
  ],
  "checkpoints": [
    {"hash": "sha256-old-cp", "captured_at": ${old}}
  ]
}
EOF

got="$(node "${FORMAT}" --record "${WORK}/mongo.record.json" --now "${NOW}" --prune)"
printf '%s\n' "${got}" > "${WORK}/witness.json"

echo "${got}" | grep -q '"sha256-new"' || fail_test "$(basename "$0" .sh)" "expected recent version to remain"
if echo "${got}" | grep -q '"sha256-old"'; then
  fail_test "$(basename "$0" .sh)" "expected aged version to be pruned"
fi
if echo "${got}" | grep -q '"sha256-old-cp"'; then
  fail_test "$(basename "$0" .sh)" "expected aged checkpoint to be pruned"
fi
if echo "${got}" | grep -q '"updatedAt"'; then
  fail_test "$(basename "$0" .sh)" "expected mongo fields to be stripped"
fi
if echo "${got}" | grep -q '"_id"'; then
  fail_test "$(basename "$0" .sh)" "expected _id to be stripped"
fi
