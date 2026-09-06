#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
keygen alice
keygen bob
init_log
add --type A --key alice --signer cert --path /alice/
add --type A --key bob --signer cert --path /bob/
add --type A --key alice --signer alice --path /alice/draft/
add --type I --signer alice --path /alice/draft/note.html

write_file "${WORK}/alice/draft/note.html" <<'EOF'
<!DOCTYPE html>
<html><body>draft</body></html>
EOF
sign_html --key alice --ttl "${TTL}" --path /alice/draft/note.html "${WORK}/alice/draft/note.html"

alice_pk="$(tr -d '\n' < "${WORK}/keys/alice.pk")"
bob_pk="$(tr -d '\n' < "${WORK}/keys/bob.pk")"
first="$(awk '/ A / { n++; if (n == 1) { print; exit } }' "${LOG}")"
reuse="$(awk '/ A / { n++; if (n == 3) { print; exit } }' "${LOG}")"

if [[ "${first}" != *"${alice_pk}"* ]]; then
  fail_test "$(basename "$0" .sh)" "first A line should list the full Alice key"
fi
if [[ "${reuse}" == *"${alice_pk}"* ]]; then
  fail_test "$(basename "$0" .sh)" "later A line should use a key prefix"
fi
prefix="$(printf '%s' "${reuse}" | awk '{ print $5 }')"
if [[ "${#prefix}" -lt 6 || "${#prefix}" -ge "${#alice_pk}" || "${alice_pk}" != "${prefix}"* ]]; then
  fail_test "$(basename "$0" .sh)" "later A material should be a 6+ character prefix of Alice's key"
fi
if [[ "${bob_pk}" == "${prefix}"* ]]; then
  fail_test "$(basename "$0" .sh)" "Alice prefix should not also match Bob's preceding key"
fi

verify "https://example.com/alice/draft/note.html" OK

if [[ "${SHOW_INTEGRITY_LOG:-}" == "1" ]]; then
  dump_log
  : > "${WORK}/.dumped-log"
fi
