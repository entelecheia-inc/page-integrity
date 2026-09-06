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

write_file "${WORK}/mongo.record.json" <<EOF
{
  "domain": "example.com",
  "birthdays": [$((NOW - 1000))],
  "versions": [
    {"hash": "sha256-oldgen", "captured_at": $((NOW - 1000))}
  ],
  "checkpoints": []
}
EOF

verify "https://example.com/alice/article.html" FAIL
