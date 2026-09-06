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

clean="$(log_snapshot)"
clean_hash="$(printf '%s' "${clean}" | json_field hash)"

"${PY}" - "${LOG}" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
Path(sys.argv[1]).write_bytes(
    (
        "# leading comment\r\n"
        "\r\n"
        "   \r\n"
        + text.replace("\n", "\r\n").replace("  ", " \t ")
        + "\r\n# trailing comment\r\n"
        + "\t  \r\n"
    ).encode("utf-8")
)
PY

dirty="$(log_snapshot)"
dirty_hash="$(printf '%s' "${dirty}" | json_field hash)"
if [[ "${clean_hash}" != "${dirty_hash}" ]]; then
  fail_test "$(basename "$0" .sh)" "normalized hash changed after comments, blank lines, tabs, and CRLF"
fi

verify "https://example.com/alice/article.html" OK

add --type I --signer alice --path /alice/extra.html
if ! grep -q extra.html "${LOG}"; then
  fail_test "$(basename "$0" .sh)" "expected a new record after comments"
fi
