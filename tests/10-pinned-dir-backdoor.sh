#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
init_log
write_file "${WORK}/mail/app.js" <<'EOF'
console.log("mail");
EOF
app="$(checksum "${WORK}/mail/app.js")"
write_file "${WORK}/mail/manifest.json" <<EOF
app.js              ${app}
EOF
man="$(checksum "${WORK}/mail/manifest.json")"
add --type I --signer cert --path /mail/
add --type P --signer cert --path /mail/ --checksum "${man}"
write_file "${WORK}/mail/backdoor.js" <<'EOF'
steal();
EOF

verify "https://example.com/mail/backdoor.js" FAIL
