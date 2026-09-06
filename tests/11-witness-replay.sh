#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
keygen alice
init_log
add --type A --key alice --signer cert --path /alice/
add --type I --signer alice --path /alice/article.html
write_file "${WORK}/alice/article.html" <<'EOF'
<!DOCTYPE html>
<html><body>Alice's article</body></html>
EOF
sign_html --key alice --ttl "${TTL}" --path /alice/article.html "${WORK}/alice/article.html"

snap="$(log_snapshot)"
h="$(printf '%s' "${snap}" | json_field hash)"
captured_at="$(printf '%s' "${snap}" | json_field captured_at)"
write_file "${WORK}/mongo.record.json" <<EOF
{
  "domain": "example.com",
  "_id": "drop-me",
  "birthdays": [${NOW}],
  "versions": [
    {"hash": "${h}", "captured_at": ${captured_at}},
    {"hash": "sha256-laterhash", "captured_at": $((captured_at + 60))}
  ],
  "checkpoints": []
}
EOF

verify "https://example.com/alice/article.html" FAIL
