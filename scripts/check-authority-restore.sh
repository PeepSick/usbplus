#!/usr/bin/env bash
# Real restore test for the authority key (docs/trust-operations.md §1).
#
# Generates a key, backs it up the way the runbook says, destroys the original,
# restores from the backup, signs a bundle with the restored key and verifies
# that signature against the public key recorded at generation time. A tampered
# copy must fail, otherwise "restored" would be indistinguishable from
# "replaced".
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$ROOT/.tmp-authority-restore.$$"
mkdir -p "$WORK/backup" "$WORK/restored" "$WORK/out"
PASS=0; FAIL=0
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT
ok()  { PASS=$((PASS+1)); echo "OK: $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAILED: $1"; }

native() { printf '%s' "$1" | sed 's|\\|/|g'; }

# 1. generate + record the public key independently of the signing tool
GEN_OUT="$(node "$ROOT/scripts/sign-engines.mjs" --gen-key "$(native "$WORK/original.pem")")" \
  || { echo "FAIL keygen"; exit 1; }
PUB="$(printf '%s' "$GEN_OUT" | sed -n 's/^public key (hex): *//p' | tr -d '\r')"
[ -n "$PUB" ] || { echo "FAIL could not read public key"; exit 1; }

DERIVED="$(node --input-type=module -e '
import fs from "node:fs"; import crypto from "node:crypto";
const pem = fs.readFileSync(process.argv[1], "utf8");
const der = crypto.createPublicKey(crypto.createPrivateKey(pem)).export({ type: "spki", format: "der" });
process.stdout.write(der.subarray(der.length - 32).toString("hex"));
' "$(native "$WORK/original.pem")")"
[ "$DERIVED" = "$PUB" ] && ok "generated key matches its public pin" || bad "public key mismatch"

# 2. back up the way the runbook says (copy to the offline medium)
cp "$WORK/original.pem" "$WORK/backup/authority-ed25519.pem" \
  && chmod 600 "$WORK/backup/authority-ed25519.pem" \
  && ok "backup copy written (0600)" || bad "backup copy"

# 3. destroy the working copy: the restore must not depend on it
rm -f "$WORK/original.pem"
[ ! -f "$WORK/original.pem" ] && ok "original destroyed" || bad "original still present"

# 4. restore from the backup
cp "$WORK/backup/authority-ed25519.pem" "$WORK/restored/authority.pem" \
  && cmp -s "$WORK/backup/authority-ed25519.pem" "$WORK/restored/authority.pem" \
  && ok "restored copy is byte-identical to the backup" || bad "restore"

# 5. sign a bundle with the restored key and verify it against the pin
node "$ROOT/scripts/build-trust-bundle.mjs" \
  --key "$(native "$WORK/restored/authority.pem")" --out "$(native "$WORK/out")" \
  --version 7 --issued-at "2026-12-04T00:00:00Z" >/dev/null \
  || { bad "sign with restored key"; exit 1; }

node --input-type=module -e '
import fs from "node:fs"; import crypto from "node:crypto";
const [dir, pub] = process.argv.slice(1);
const body = fs.readFileSync(dir + "/bundle.json");
const sig = fs.readFileSync(dir + "/bundle.json.sig", "utf8").trim();
const key = crypto.createPublicKey({ key: Buffer.from("302a300506032b6570032100" + pub, "hex"), format: "der", type: "spki" });
process.exit(crypto.verify(null, body, key, Buffer.from(sig, "base64")) ? 0 : 1);
' "$(native "$WORK/out")" "$PUB" \
  && ok "restored key signs a bundle that verifies against the pin" \
  || bad "restored-key signature does not verify"

# 6. negative: one flipped byte in the bundle must invalidate the signature
cp "$WORK/out/bundle.json" "$WORK/out/tampered.json"
printf ' ' >> "$WORK/out/tampered.json"
node --input-type=module -e '
import fs from "node:fs"; import crypto from "node:crypto";
const [dir, pub] = process.argv.slice(1);
const body = fs.readFileSync(dir + "/tampered.json");
const sig = fs.readFileSync(dir + "/bundle.json.sig", "utf8").trim();
const key = crypto.createPublicKey({ key: Buffer.from("302a300506032b6570032100" + pub, "hex"), format: "der", type: "spki" });
process.exit(crypto.verify(null, body, key, Buffer.from(sig, "base64")) ? 1 : 0);
' "$(native "$WORK/out")" "$PUB" \
  && ok "tampered bundle fails the same check" || bad "tampered bundle verified"

echo
echo "authority-restore: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
