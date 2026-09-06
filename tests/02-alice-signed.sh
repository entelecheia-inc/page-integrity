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

"${PY}" - "${LOG}" <<'PY'
from pathlib import Path
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
assigned = next(line for line in lines if " A " in line)
integrity = next(line for line in lines if " I " in line)
if assigned.index("/alice/") != integrity.index("/alice/article.html"):
    raise SystemExit("path columns are not aligned to the longest path")
PY

verify "https://example.com/alice/article.html" OK
