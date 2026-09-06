#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
init_log
write_file "${WORK}/about.html" <<'EOF'
<!DOCTYPE html>
<html><body>plain page</body></html>
EOF

verify "https://example.com/about.html" ORDINARY
