#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
init_log
write_file "${WORK}/index.html" <<'EOF'
<!DOCTYPE html>
<html><body>home</body></html>
EOF
sum="$(checksum "${WORK}/index.html")"
add --type I --signer cert --path /index.html
add --type P --signer cert --path /index.html --checksum "${sum}"
write_file "${WORK}/index.html" <<'EOF'
<!DOCTYPE html>
<html><body>backdoor</body></html>
EOF

verify "https://example.com/index.html" FAIL
