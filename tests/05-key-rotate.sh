#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
keygen alice
keygen alice2
init_log
add --type A --key alice --signer cert --path /alice/
add --type I --signer alice --path /alice/article.html
add --type K --key alice2 --signer alice
add --type I --signer alice2 --path /alice/app.js

write_file "${WORK}/alice/app.js" <<'EOF'
console.log("ok");
EOF
sign_file --key alice2 --ttl "${TTL}" --path /alice/app.js "${WORK}/alice/app.js"

verify "https://example.com/alice/app.js" OK
