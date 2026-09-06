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
<html><body>unsigned</body></html>
EOF

verify "https://example.com/alice/article.html" FAIL
