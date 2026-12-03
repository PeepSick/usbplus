#!/usr/bin/env bash
# End-to-end: does the real `usb install` path use the trust chain?
#
# The unit suites prove trust-verify behaves; this one proves usb.sh actually
# calls it. Every case runs the CLI against the offline stub catalog, with a
# sandboxed HOME, so an installer "succeeds" only if the trust chain let it run.
#
# Cases: valid install, unknown key id, tampered signature, revoked key,
# replayed bundle, unreachable catalog, offline bundle.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CLI="$ROOT/packages/cli/bin/usb.sh"
WORK="$ROOT/.tmp-install-trust.$$"
mkdir -p "$WORK"
PASS=0; FAIL=0
cleanup() { [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

ok()   { PASS=$((PASS+1)); echo "OK: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAILED: $1"; }
native() { printf '%s' "$1" | sed 's|\\|/|g'; }

gen_pub() {
  node "$ROOT/scripts/sign-engines.mjs" --gen-key "$(native "$1")" \
    | sed -n 's/^public key (hex): *//p' | tr -d '\r'
}

CAT_KEY="$WORK/catalog.pem"; CAT_PUB="$(gen_pub "$CAT_KEY")"
AUTH_KEY="$WORK/authority.pem"; AUTH_PUB="$(gen_pub "$AUTH_KEY")"
[ -n "$CAT_PUB" ] && [ -n "$AUTH_PUB" ] || { echo "FAIL keygen"; exit 1; }
KEY_ID="${CAT_PUB:0:16}"

export USB_FIXTURE_SIGN_KEY="$(native "$CAT_KEY")"
node "$ROOT/scripts/render-fixture-install.mjs" "$WORK/scripts" claude intent-router >/dev/null \
  || { echo "FAIL fixture render"; exit 1; }

build_bundle() { # <outdir> <version> [revoked-id]
  node "$ROOT/scripts/build-trust-bundle.mjs" --key "$(native "$AUTH_KEY")" \
    --catalog-pub "$CAT_PUB" --out "$(native "$1")" --version "$2" \
    --issued-at "2026-12-04T00:00:00Z" --stable-floor 1 --beta-floor 1 >/dev/null \
    || { echo "FAIL bundle"; exit 1; }
  if [ -n "${3:-}" ]; then
    node --input-type=module -e '
      import fs from "node:fs"; import crypto from "node:crypto";
      const [dir, id, key] = process.argv.slice(1);
      const p = dir + "/bundle.json";
      const b = JSON.parse(fs.readFileSync(p, "utf8"));
      b.revoked = [id];
      const body = JSON.stringify(b, null, 2) + "\n";
      fs.writeFileSync(p, body);
      const sig = crypto.sign(null, Buffer.from(body), crypto.createPrivateKey(fs.readFileSync(key, "utf8")));
      fs.writeFileSync(dir + "/bundle.json.sig", sig.toString("base64") + "\n");
    ' "$(native "$1")" "$3" "$(native "$AUTH_KEY")" || { echo "FAIL revoked bundle"; exit 1; }
  fi
}

start_stub() { # <trustdir>
  local portfile="$WORK/port.$RANDOM$RANDOM"
  STUB_KEY_ID="$KEY_ID" STUB_CATALOG_VERSION=900 \
    python3 -u "$ROOT/scripts/stub-catalog.py" "$(native "$WORK/scripts")" \
      "$(native "$ROOT/public/engines")" "$(native "$1")" >"$portfile" 2>"$portfile.err" &
  SRV=$!
  for _ in $(seq 1 100); do [ -s "$portfile" ] && break; sleep 0.1; done
  PORT="$(tr -d '\r\n' <"$portfile")"
  [ -n "$PORT" ] || { echo "FAIL stub start"; sed 's/^/  /' "$portfile.err" | head -20; exit 1; }
}

run_install() { # <base-url> <trust-mode: cache|bundle> ; returns rc
  local home="$WORK/home.$$" url="$1" mode="$2" base="$1"
  rm -rf "$home"; mkdir -p "$home/.usb/trust"
  local args=(HOME="$home" USB_BASE_URL="$url" USB_CATALOG_CHANNEL=stable
    USB_TRUST_AUTHORITY_PUBKEY="$AUTH_PUB" USB_TRUST_DIR="$home/.usb/trust")
  if [ "$mode" = "bundle" ]; then
    args+=(USB_TRUST_BUNDLE="$(native "$WORK/offline/bundle.json")")
  fi
  env "${args[@]}" bash "$CLI" install intent-router --target=claude >"$WORK/out.$$" 2>&1
  local rc=$?
  if [ $rc -eq 0 ] && find "$home" -name 'SKILL.md' -path '*intent-router*' | grep -q .; then
    return 0
  fi
  return $rc
}

# --- 1. happy path
build_bundle "$WORK/trust" 3
start_stub "$WORK/trust"
if run_install "http://127.0.0.1:$PORT" cache; then ok "valid install runs through the trust chain"; else bad "valid install"; sed 's/^/  /' "$WORK/out.$$" | tail -5; fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

# --- 2. unknown key id
start_stub "$WORK/trust"
STUB_KEY_ID_SAVED="$KEY_ID"
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
STUB_KEY_ID="0000000000000000" python3 -u "$ROOT/scripts/stub-catalog.py" \
  "$(native "$WORK/scripts")" "$(native "$ROOT/public/engines")" "$(native "$WORK/trust")" \
  >"$WORK/port2" 2>/dev/null & SRV=$!
for _ in $(seq 1 100); do [ -s "$WORK/port2" ] && break; sleep 0.1; done
PORT="$(tr -d '\r\n' <"$WORK/port2")"
if run_install "http://127.0.0.1:$PORT" cache; then bad "unknown key id was accepted"; else ok "unknown key id is refused before execution"; fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

# --- 3. tampered signature
start_stub "$WORK/trust"
STUB_TAMPER=1 true
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
STUB_TAMPER=1 python3 -u "$ROOT/scripts/stub-catalog.py" \
  "$(native "$WORK/scripts")" "$(native "$ROOT/public/engines")" "$(native "$WORK/trust")" \
  >"$WORK/port3" 2>/dev/null & SRV=$!
for _ in $(seq 1 100); do [ -s "$WORK/port3" ] && break; sleep 0.1; done
PORT="$(tr -d '\r\n' <"$WORK/port3")"
if run_install "http://127.0.0.1:$PORT" cache; then bad "tampered signature was accepted"; else ok "tampered signature is refused"; fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

# --- 4. revoked key (bundle built with the catalog key revoked)
build_bundle "$WORK/revoked" 4 "$KEY_ID"
start_stub "$WORK/revoked"
if run_install "http://127.0.0.1:$PORT" cache; then bad "revoked key was accepted"; else ok "revoked key is refused"; fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

# --- 5. replayed (older) bundle against a newer cached one
build_bundle "$WORK/trust" 9
rm -rf "$WORK/home.seed"; mkdir -p "$WORK/home.seed/.usb/trust"
cp "$WORK/trust/bundle.json" "$WORK/home.seed/.usb/trust/bundle.json"
cp "$WORK/trust/bundle.json.sig" "$WORK/home.seed/.usb/trust/bundle.json.sig"
build_bundle "$WORK/old" 2
start_stub "$WORK/old"
home="$WORK/home.seed"
if env HOME="$home" USB_BASE_URL="http://127.0.0.1:$PORT" USB_CATALOG_CHANNEL=stable \
     USB_TRUST_AUTHORITY_PUBKEY="$AUTH_PUB" USB_TRUST_DIR="$home/.usb/trust" \
     bash "$CLI" install intent-router --target=claude >"$WORK/out.replay" 2>&1; then
  bad "older bundle was accepted over a newer cache"
else
  ok "replayed bundle is refused"
fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

# --- 6. catalog unreachable, nothing cached -> refuse before execution
if env HOME="$WORK/home.none" USB_BASE_URL="http://127.0.0.1:1" \
     USB_TRUST_AUTHORITY_PUBKEY="$AUTH_PUB" USB_TRUST_DIR="$WORK/home.none/.usb/trust" \
     bash "$CLI" install intent-router --target=claude >"$WORK/out.down" 2>&1; then
  bad "install ran with the catalog unreachable"
else
  ok "unreachable catalog does not disable the trust check"
fi

# --- 7. offline bundle: USB_TRUST_BUNDLE pinned locally
mkdir -p "$WORK/offline"
build_bundle "$WORK/offline" 5
start_stub "$WORK/trust"
if run_install "http://127.0.0.1:$PORT" bundle; then ok "offline bundle still verifies the installer"; else bad "offline bundle install"; sed 's/^/  /' "$WORK/out.$$" | tail -5; fi
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null

echo
echo "install-trust: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
