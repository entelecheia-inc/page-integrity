#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/helpers.sh"
setup_test

keygen cert
keygen alice
keygen bob
keygen carol
init_log
add --type A --key alice --signer cert --path /alice/
add --type A --key bob --signer cert --path /bob/
add --type A --key alice --signer alice --path /alice/draft/
add --type I --signer alice --path /alice/draft/note.html
tool add --log "${LOG}" --keys-dir "${WORK}/keys" --time "${NOW}" --ttl 1 --type I --signer alice --path /alice/old.html >/dev/null
tool add --log "${LOG}" --keys-dir "${WORK}/keys" --time "${NOW}" --ttl 1 --type A --key carol --signer cert --path /carol/stale/ >/dev/null
add --type A --key carol --signer cert --path /carol/

write_file "${WORK}/alice/draft/note.html" <<'EOF'
<!DOCTYPE html>
<html><body>draft</body></html>
EOF
sign_html --key alice --ttl "${TTL}" --path /alice/draft/note.html "${WORK}/alice/draft/note.html"

checkpoint
add --type A --key alice --signer alice --path /alice/other/

alice_pk="$(tr -d '\n' < "${WORK}/keys/alice.pk")"
bob_pk="$(tr -d '\n' < "${WORK}/keys/bob.pk")"
carol_pk="$(tr -d '\n' < "${WORK}/keys/carol.pk")"

"${PY}" - "${LOG}" "${alice_pk}" "${bob_pk}" "${carol_pk}" <<'PY'
from pathlib import Path
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
alice, bob, carol = sys.argv[2], sys.argv[3], sys.argv[4]
birthday = lines[0]
history = []
block = []
inside = False
opens = 0
saw_birthday = False
for line in lines[1:]:
    parts = line.split()
    if len(parts) == 2 and parts[1] == "{":
        opens += 1
        inside = True
        saw_birthday = False
        continue
    if len(parts) == 2 and parts[1] == "}":
        inside = False
        continue
    if inside and not saw_birthday:
        if line != birthday:
            raise SystemExit(f"checkpoint must restate birthday {birthday}, got {line}")
        saw_birthday = True
        continue
    if inside:
        block.append(parts)
    else:
        history.append(parts)
if opens != 1 or inside or not saw_birthday:
    raise SystemExit("expected one closed checkpoint that restates the birthday")
hist_a = [p for p in history if len(p) > 1 and p[1] == "A"]
if len(hist_a) < 5:
    raise SystemExit("expected at least 5 history A lines")
if alice not in hist_a[0]:
    raise SystemExit("first history A should list the full Alice key")
if alice in hist_a[2]:
    raise SystemExit("later history A should use a key prefix")
if carol not in hist_a[3]:
    raise SystemExit("expired Carol A should list her full key in history")
if carol in hist_a[4]:
    raise SystemExit("later history A for Carol should use a key prefix")
restated_a = [p for p in block if len(p) > 1 and p[1] == "A"]
if len(restated_a) != 4:
    raise SystemExit(f"expected 4 restated A lines, got {len(restated_a)}")
if alice not in restated_a[0]:
    raise SystemExit("first checkpoint A should list the full Alice key")
if bob not in restated_a[1]:
    raise SystemExit("checkpoint should list the full Bob key")
reuse = restated_a[2][4]
if len(reuse) < 6 or len(reuse) >= 44 or not alice.startswith(reuse):
    raise SystemExit(f"later checkpoint A should use a 6+ character prefix of Alice: {reuse}")
if bob.startswith(reuse):
    raise SystemExit("Alice prefix inside the checkpoint should not also match Bob")
if carol not in restated_a[3]:
    raise SystemExit("Carol's live A must be restated in full; her only full listing expired")
restated_paths = [p[3] for p in block if len(p) > 3]
if "/alice/draft/note.html" not in restated_paths:
    raise SystemExit("checkpoint omitted a still-valid I record")
if "/alice/old.html" in restated_paths:
    raise SystemExit("checkpoint restated an expired I record")
if "/carol/stale/" in restated_paths:
    raise SystemExit("checkpoint restated an expired A record")
if "/alice/other/" in restated_paths:
    raise SystemExit("checkpoint should not include records written after it")
PY

verify "https://example.com/alice/draft/note.html" OK

if [[ "${SHOW_INTEGRITY_LOG:-}" == "1" ]]; then
  dump_log
  : > "${WORK}/.dumped-log"
fi
