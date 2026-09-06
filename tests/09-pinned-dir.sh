#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
init_log
write_file "${WORK}/mail/index.html" <<'EOF'
<!DOCTYPE html>
<html><body>inbox</body></html>
EOF
write_file "${WORK}/mail/app.js" <<'EOF'
console.log("mail");
EOF
idx="$(checksum "${WORK}/mail/index.html")"
app="$(checksum "${WORK}/mail/app.js")"
write_file "${WORK}/mail/manifest.json" <<EOF
index.html          ${idx}
app.js              ${app}
EOF
man="$(checksum "${WORK}/mail/manifest.json")"
add --type I --signer cert --path /mail/
add --type P --signer cert --path /mail/ --checksum "${man}"

verify "https://example.com/mail/app.js" OK
verify "https://example.com/mail/index.html" OK
