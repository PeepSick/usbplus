#!/usr/bin/env bash
# usb — Universal Systems Bridge CLI
# https://github.com/PeepSick/usbplus
#
# Install:
#   curl -fsSL https://usbplus.peepsicklabs.com/usb -o /usr/local/bin/usb && chmod +x /usr/local/bin/usb
#
# Usage:
#   usb                            Open the interactive picker (no subcommand = menu)
#   usb install <slug>             Install a single skill
#   usb install <domain>           Install one domain (8 workflows)
#   usb install <preset>           Install a curated preset (web-dev, backend, security, ...)
#   usb install                    Install the whole pack (529 skills)
#   usb install --target=claude    Pick a runtime explicitly (space form works too)
#   usb install --dry-run          Show the install script without executing
#   usb uninstall <slug>           Remove an installed skill from a runtime (offline)
#   usb uninstall --dry-run        Show what would be removed, remove nothing
#   usb search <query>             Search the catalog
#   usb info <slug>                Show details about one skill
#   usb list                       List all skills
#   usb secscan [paths...]         Security-scan skills (project-local dirs by default)
#   usb secscan --system           Security-scan installed system skill locations
#   usb secscan --repo <src>       Security-scan skills in a git/GitHub repo (read-only)
#                                  ("usb scan" is a shorthand alias)
#   usb mcprobe [paths...]         Runtime observation of MCP servers (LAUNCHES
#                                  targets - opt-in via --yes; non-deterministic)
#   usb verify [slug]              Verify installed skills against the install-time
#                                  SHA-256 manifest (modified/missing/unexpected)
#   usb verify --all --json        Verify every pack and target, machine-readable
#   usb lock                       Pin installed skill versions into usb.lock.json
#   usb lock-show                  Show what a usb.lock.json pins (read-only)
#   usb install --locked           Install only if the catalog still matches the lock
#   usb diff <slug>                Capability/permission changes: installed vs latest
#   usb diff <old> <new>           Compare two local skill files or directories
#   usb update [slug...]           Update installed skills: SAFE applied, REVIEW (new capabilities)
#                                  needs --yes, BLOCKED (usb.policy.json) never; --dry-run
#   usb policy init|show           Create/inspect usb.policy.json (deny capabilities/verdicts);
#                                  enforced by install, install --locked and update
#   usb sbom [--format spdx] [--out F]
#                                  SBOM of installed skills (CycloneDX 1.5 default, or SPDX 2.3):
#                                  SHA-256, targets, observed/declared capabilities; offline
#   usb repair [slug] [--dry-run]  Restore drifted skill files byte-for-byte (refuses
#                                  when the catalog moved on - that is an update)
#   usb hook install|uninstall|status
#                                  Claude Code SessionStart hook: warn when installed
#                                  skills drift from the manifest (local, silent if clean)
#   usb secscan --sarif FILE       Also write findings as SARIF 2.1.0 (GitHub Code Scanning)
#   (installers are Ed25519-signed by the catalog; a bad signature is always refused,
#    USB_REQUIRE_SIGNATURE=1 / policy require_signed_catalog also refuses unsigned ones)
#   usb engines [status|update]    Show/refresh the signed python engines a curl install
#                                  fetches on first use (npm installs bundle them)
#   usb mcp                        Start the MCP stdio server (for AI agents)
#   usb agent bind|verify|remove|list
#                                  Bind the Repository Scanner to a coding agent
#                                  (project-scope .mcp.json; read-only, no execution)
#   usb market index|show|verify   Verify signed marketplace roots, manifests and
#                                  offline bundles against a pinned authority key
#                                  (verification only: no network, no install)
#   usb findings export --format guardian
#                                  Export scan findings as usb-findings/v1 evidence
#                                  for GUARDIAN (offline, read-only, no execution)
#   usb mesh init|up|status|agents Local Agent Mesh runtime (127.0.0.1 only;
#                                  phase 1 has no vendor agent support)
#   usb version                    Show USB pack version
#   usb --help                     Show this help
#
# Environment:
#   USB_BASE_URL    Override the catalog host (default https://usbplus.peepsicklabs.com)
#   USB_TARGET      Default runtime target (default: auto)

set -euo pipefail

USB_BASE_URL="${USB_BASE_URL:-https://usbplus.peepsicklabs.com}"
USB_TARGET="${USB_TARGET:-auto}"

# --- pretty output helpers ---------------------------------------------------
# One visual language for every subcommand. Color and unicode glyphs turn on
# only on a real terminal and only when NO_COLOR is unset - piped or CI
# output stays plain, grep-friendly ASCII. Nothing here affects exit codes.
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  RED=$'\033[0;31m'
  GRN=$'\033[0;32m'
  YEL=$'\033[0;33m'
  CYA=$'\033[0;36m'
  ACC=$'\033[1;96m'      # accent (bright cyan): the brand mark
  DIM=$'\033[2m'
  BOLD=$'\033[1m'
  RST=$'\033[0m'
  G_INFO="●"
  G_OK="✓"
  G_WARN="▲"
  G_ERR="✗"
  G_MARK="◆"
else
  RED=""; GRN=""; YEL=""; CYA=""; ACC=""; DIM=""; BOLD=""; RST=""
  G_INFO=">"
  G_OK="ok:"
  G_WARN="warning:"
  G_ERR="error:"
  G_MARK=""
fi

info() { printf '%s%s%s %s\n' "$CYA" "$G_INFO" "$RST" "$*"; }
ok()   { printf '%s%s%s %s\n' "$GRN" "$G_OK" "$RST" "$*"; }
warn() { printf '%s%s%s %s\n' "$YEL" "$G_WARN" "$RST" "$*" >&2; }
err()  { printf '%s%s%s %s\n' "$RED" "$G_ERR" "$RST" "$*" >&2; }

# dim horizontal rule across an 80-column frame
rule() { printf '%s%s%s\n' "$DIM" "  ──────────────────────────────────────────────────────────────────────" "$RST"; }

# brand tag: "◆ usb" in the accent color (empty glyph in plain mode)
brand() { printf '%s%s%s%susb%s' "$ACC" "$G_MARK" "$RST" "$BOLD" "$RST"; }

usage() {
  # Print only the leading '#' comment block (skipping the shebang), stopping
  # at the first non-comment line. The previous implementation sliced a fixed
  # line range (`sed -n '2,30p'`), so once the header grew past line 30,
  # --help started leaking live script code: `set -euo pipefail` and the
  # USB_BASE_URL/USB_TARGET assignments appeared verbatim in the help text.
  # Deriving the range from the comment block itself keeps help and header in
  # sync no matter how many usage lines are added.
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

# --- ensure curl + bash present ---------------------------------------------
for bin in curl bash; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    err "Missing required tool: $bin"
    exit 1
  fi
done

# --- version subcommand ------------------------------------------------------
cmd_version() {
  local v
  v=$(curl -fsSL "$USB_BASE_URL/api/version" 2>/dev/null || true)
  if [ -z "$v" ]; then
    err "Could not reach $USB_BASE_URL"
    exit 1
  fi
  printf '%s\n' "$v"
}

# --- search subcommand -------------------------------------------------------
cmd_search() {
  local query="${1:-}"
  if [ -z "$query" ]; then
    err "search needs a query"
    exit 1
  fi
  local url="$USB_BASE_URL/api/skills?target=generic"
  info "Searching $USB_BASE_URL for '$query' ..."

  if command -v python3 >/dev/null 2>&1; then
    # Script goes to a temp file (not stdin) so it never competes with the
    # curl | python3 pipe below for python3's stdin — a heredoc on the same
    # command as an input pipe silently wins over the pipe, which used to
    # starve json.load(sys.stdin) of any data.
    local script
    script=$(mktemp)
    trap 'rm -f "$script"' RETURN
    cat > "$script" <<'PY'
import json, sys
query = sys.argv[1].lower() if len(sys.argv) > 1 else ""
data = json.load(sys.stdin)
hits = [s for s in data["bundle"]["skills"]
        if query in s["slug"].lower() or query in s["name"].lower()
        or query in s.get("description", "").lower()
        or query in s.get("category", "").lower()]
for s in hits[:30]:
    print(f"  {s['slug']:42s}  {s.get('category',''):20s}  {s.get('name','')}")
print(f"\n{len(hits)} match(es).")
PY
    curl -fsSL "$url" | python3 "$script" "$query"
  else
    warn "python3 not available — falling back to grep on full manifest"
    curl -fsSL "$url" | grep -iE "$query" | head -30 || true
  fi
}

# --- info subcommand ---------------------------------------------------------
cmd_info() {
  local slug="${1:-}"
  if [ -z "$slug" ]; then
    err "info needs a skill slug (try: usb info intent-router)"
    exit 1
  fi
  curl -fsSL "$USB_BASE_URL/api/audit/$slug" | python3 -m json.tool || {
    err "Skill not found: $slug"
    exit 1
  }
}

# --- list subcommand ---------------------------------------------------------
cmd_list() {
  local url="$USB_BASE_URL/api/skills?target=generic"
  # Bind to locals before formatting: this script is single-quoted for bash,
  # so a nested \" reaches Python literally and is a syntax error inside an
  # f-string expression — which silently dropped this command into the raw
  # grep fallback below.
  curl -fsSL "$url" | python3 -c '
import json, sys
d = json.load(sys.stdin)
for s in d["bundle"]["skills"]:
    slug = s["slug"]
    category = s.get("category", "")
    name = s.get("name", "")
    print(f"  {slug:42s}  {category:20s}  {name}")
' || {
    warn "python3 not available"
    curl -fsSL "$url" | grep -oE '"slug": "[^"]+"' | head -100
  }
}

# --- secscan subcommand ------------------------------------------------------
# Static security scan of agent skills. Three source kinds:
#   local   paths you pass (default: project dirs .claude/skills, skills,
#           .cursor/rules when nothing is passed)
#   system  installed skill locations on this machine (~/.claude/skills,
#           ~/.leosis/skills, ~/.hermes/skills, $AI_SKILL_HOME or
#           ~/.ai-skills; env overrides honored)
#   repo    a git/GitHub URL fetched read-only into a temp dir and scanned
#           there; nothing from the repository is ever executed
#
# The analysis itself lives in usb-secscan.py next to this script (python3,
# stdlib only). Unlike search/list there is NO grep fallback: a security
# verdict degraded to grep would be worse than no verdict.
#
# Contract (documented in README): deterministic — an identical input tree
# yields a byte-identical report; exit 0 = clean/low/info only, 1 = medium or
# high findings, 2 = operational error (bad path, unreachable repo).


# Hand paths to the engine in native form. Under Git Bash/MSYS the engine
# runs as a native Windows python3, and MSYS's automatic argument conversion
# is unreliable for combined 'kind:/mpx/path' strings and for /tmp (a virtual
# mount): without an explicit conversion Windows python cannot see them.
# cygpath -m emits forward-slash drive paths (C:/...) that every OS accepts;
# on Linux/macOS cygpath does not exist and paths pass through unchanged.
secscan_to_native_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m -- "$1"
  else
    printf '%s\n' "$1"
  fi
}

secscan_cleanup() {
  if [ -n "$USB_SECSCAN_WORKDIR" ] && [ -d "$USB_SECSCAN_WORKDIR" ]; then
    rm -rf "$USB_SECSCAN_WORKDIR"
  fi
}

USB_SIGNING_PUBKEY_DEFAULT="e3745914bda4d27a1eda573dc58b2b2a02eb398be828ade515f34f30448ef3df"
# Public key of the catalog server that signs generated installers (the
# private half lives on that server, separate from the engine key above).
USB_CATALOG_PUBKEY_DEFAULT="ad31ec19aff5ac68a5241192273dc9f56df8e018a4e0840c9ee9a16c3d825ac5"
# Authority key that signs /trust/bundle.json and /trust/revocation.json. It is a
# client pin: the bundle never vouches for itself.
USB_TRUST_AUTHORITY_PUBKEY_DEFAULT="1e6279bd78191371645896d7cdbea0a05ffe130737d5a752682ae1f0307ce6ce"
USB_SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
USB_SECSCAN_ENGINE="$USB_SELF_DIR/usb-secscan.py"
USB_INTEGRITY_ENGINE="$USB_SELF_DIR/usb-integrity.py"
USB_ENGINE_FILES="usb-secscan.py usb-integrity.py usb-mcprobe.py usb-mcp.py"
USB_SECSCAN_WORKDIR=""

# --- engine bootstrap ----------------------------------------------------------
# The python engines ship in the npm package next to this script. A curl-
# installed `usb` is a single file, so the engines are fetched on first use
# from $USB_BASE_URL/engines/ into ~/.ai-skills/engines/ - but only after an
# Ed25519 signature over engines.json (pubkey embedded above; the private key
# never touches the server) and a SHA-256 per file check out. A compromised
# host or CDN therefore cannot make `usb` run code it chose. The cache is
# re-verified on every use, so local tampering is caught too.
# Self-hosters sign with their own key and export USB_SIGNING_PUBKEY=<hex>.
USB_ENGINE_PY=""
read -r -d '' USB_ENGINE_PY <<'USB_ENGINE_PY_EOF' || true
import base64, hashlib, json, sys
p = 2**255 - 19
d = -121665 * pow(121666, p - 2, p) % p
q = 2**252 + 27742317777372353535851937790883648493
def inv(x): return pow(x, p - 2, p)
def recover_x(y, sign):
    if y >= p: return None
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0: return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0: x = x * pow(2, (p - 1) // 4, p) % p
    if (x * x - x2) % p != 0: return None
    if (x & 1) != sign: x = p - x
    return x
gy = 4 * inv(5) % p
gx = recover_x(gy, 0)
G = (gx, gy, 1, gx * gy % p)
def padd(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G_, H = B - A, D - C, D + C, B + A
    return (E * F % p, G_ * H % p, F * G_ % p, E * H % p)
def pmul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1: Q = padd(Q, P)
        P = padd(P, P)
        s >>= 1
    return Q
def peq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0
def decompress(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % p)
def verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64: return False
    A = decompress(pub); R = decompress(sig[:32])
    if A is None or R is None: return False
    s = int.from_bytes(sig[32:], "little")
    if s >= q: return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % q
    return peq(pmul(s, G), padd(R, pmul(h, A)))
cmd = sys.argv[1]
try:
    if cmd == "verify":
        msg = open(sys.argv[2], "rb").read()
        sig = base64.b64decode(open(sys.argv[3], "rb").read().strip())
        sys.exit(0 if verify(bytes.fromhex(sys.argv[4]), msg, sig) else 1)
    m = json.load(open(sys.argv[2], encoding="utf-8"))
    if cmd == "check":
        for name in sys.argv[4:]:
            h = m["files"].get(name)
            if not h or hashlib.sha256(open(sys.argv[3] + "/" + name, "rb").read()).hexdigest() != h:
                sys.exit(1)
        sys.exit(0)
    if cmd == "version":
        print(m["version"])
        sys.exit(0)
except SystemExit:
    raise
except Exception:
    sys.exit(2)
sys.exit(2)
USB_ENGINE_PY_EOF

usb_engine_py() { python3 -c "$USB_ENGINE_PY" "$@"; }

# --- signed installers ----------------------------------------------------------
# The catalog server signs every installer it generates (Ed25519 over the exact
# body, sent as X-USB-Signature). usb_fetch_installer downloads one and:
#   - signature present and valid      -> proceed (USB_LAST_SIG=verified)
#   - signature present but INVALID    -> refuse, always (the body or the
#     signature was altered in transit, by a cache, or by a different server)
#   - no signature (self-hosted/older) -> proceed (USB_LAST_SIG=unsigned),
#     unless USB_REQUIRE_SIGNATURE=1 or the policy sets require_signed_catalog.
# Self-hosters sign with their own key and export USB_CATALOG_PUBKEY=<hex>.
USB_LAST_SIG="unsigned"

usb_signature_required() {
  [ "${USB_REQUIRE_SIGNATURE:-0}" = "1" ] && return 0
  local pol
  pol=$(usb_policy_path 2>/dev/null) || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import json,sys
try:
    sys.exit(0 if json.load(open(sys.argv[1])).get("require_signed_catalog") is True else 1)
except Exception:
    sys.exit(1)' "$(secscan_to_native_path "$pol")"
}

# --- trust bundle -------------------------------------------------------------
# Installers are verified against a signed bundle that names every accepted key
# by id. The bundle is fetched once, verified against the authority pin and
# cached; a failed download never turns the check off - it either falls back to
# the cached copy or refuses.
usb_trust_authority() {
  printf '%s' "${USB_TRUST_AUTHORITY_PUBKEY:-$USB_TRUST_AUTHORITY_PUBKEY_DEFAULT}"
}

usb_trust_dir() {
  printf '%s' "${USB_TRUST_DIR:-${AI_SKILL_HOME:-${HOME:-}/.ai-skills}/trust}"
}

usb_trust_verify_bundle() { # <bundle> <sig>
  usb_engines_ensure >/dev/null 2>&1 || true
  python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" trust-manifest \
    --bundle "$(secscan_to_native_path "$1")" \
    --signature-file "$(secscan_to_native_path "$2")" \
    --authority "$(usb_trust_authority)"
}

usb_trust_bundle_version() { # <bundle>
  python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8")).get("bundle_version", ""))
except Exception:
    raise SystemExit(1)' "$(secscan_to_native_path "$1")"
}

usb_trust_ensure_bundle() { # prints the usable bundle path
  local dir bundle sig cached_ver new_ver tmp
  dir=$(usb_trust_dir); bundle="$dir/bundle.json"; sig="$dir/bundle.json.sig"
  if [ -n "${USB_TRUST_BUNDLE:-}" ]; then
    [ -f "$USB_TRUST_BUNDLE" ] || { err "USB_TRUST_BUNDLE is set but unreadable"; return 1; }
    usb_trust_verify_bundle "$USB_TRUST_BUNDLE" "${USB_TRUST_BUNDLE}.sig" || {
      err "trust bundle signature is INVALID - refusing"; return 1; }
    printf '%s' "$USB_TRUST_BUNDLE"; return 0
  fi
  cached_ver=""
  if [ -f "$bundle" ] && [ -f "$sig" ]; then
    if usb_trust_verify_bundle "$bundle" "$sig"; then
      cached_ver=$(usb_trust_bundle_version "$bundle" 2>/dev/null || true)
    else
      warn "cached trust bundle no longer verifies - ignoring it"
      rm -f "$bundle" "$sig"
    fi
  fi
  mkdir -p "$dir" 2>/dev/null || true
  tmp=$(mktemp -d) || { err "could not create a temp dir"; return 1; }
  if curl -fsSL "$USB_BASE_URL/trust/bundle.json" -o "$tmp/bundle.json" 2>/dev/null \
     && curl -fsSL "$USB_BASE_URL/trust/bundle.json.sig" -o "$tmp/bundle.json.sig" 2>/dev/null; then
    if ! usb_trust_verify_bundle "$tmp/bundle.json" "$tmp/bundle.json.sig"; then
      rm -rf "$tmp"
      err "downloaded trust bundle is not signed by the pinned authority - refusing"
      return 1
    fi
    new_ver=$(usb_trust_bundle_version "$tmp/bundle.json" 2>/dev/null || true)
    case "$new_ver" in
      ''|*[!0-9]*) rm -rf "$tmp"; err "downloaded trust bundle has no bundle_version - refusing"; return 1 ;;
    esac
    if [ -n "$cached_ver" ] && [ "$new_ver" -lt "$cached_ver" ]; then
      rm -rf "$tmp"
      err "downloaded trust bundle v$new_ver is older than the cached v$cached_ver - refusing"
      return 1
    fi
    mv "$tmp/bundle.json" "$bundle"
    mv "$tmp/bundle.json.sig" "$sig"
    # Revocation data is best effort: its absence is handled by trust-verify,
    # but a present-and-invalid file is refused there rather than ignored.
    if curl -fsSL "$USB_BASE_URL/trust/revocation.json" -o "$tmp/revocation.json" 2>/dev/null \
       && curl -fsSL "$USB_BASE_URL/trust/revocation.json.sig" -o "$tmp/revocation.json.sig" 2>/dev/null; then
      mv "$tmp/revocation.json" "$dir/revocation.json"
      mv "$tmp/revocation.json.sig" "$dir/revocation.json.sig"
    fi
    rm -rf "$tmp"
    [ -z "$cached_ver" ] || [ "$new_ver" -eq "$cached_ver" ] || info "trust bundle updated to v$new_ver" >&2
    printf '%s' "$bundle"
    return 0
  fi
  rm -rf "$tmp"
  if [ -n "$cached_ver" ]; then
    warn "could not refresh the trust bundle; using cached v$cached_ver"
    printf '%s' "$bundle"
    return 0
  fi
  err "no trust bundle available (download failed and nothing cached) - refusing"
  return 1
}

usb_fetch_installer() { # usb_fetch_installer <url> <outfile>
  local url="$1" out="$2" hdr sig keyid catver bundle dir
  USB_LAST_SIG="unsigned"
  hdr=$(mktemp) || { err "Could not create a temp file"; return 1; }
  if ! curl -fsSL -D "$hdr" "$url" -o "$out"; then
    rm -f "$hdr"
    return 1
  fi
  sig=$(grep -i '^x-usb-signature:' "$hdr" | tail -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r\n')
  keyid=$(grep -i '^x-usb-key-id:' "$hdr" | tail -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r\n')
  catver=$(grep -i '^x-usb-catalog-version:' "$hdr" | tail -1 | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r\n')
  rm -f "$hdr"

  if [ -z "$sig" ]; then
    if usb_signature_required; then
      err "the catalog did not sign this installer, but a signature is required"
      err "(USB_REQUIRE_SIGNATURE=1 or require_signed_catalog in the policy)"
      return 1
    fi
    return 0
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    err "verifying installer signatures needs python3 - refusing to run an unverified installer"
    return 1
  fi
  # Self-hosted catalogs that pin a key explicitly (USB_CATALOG_PUBKEY) keep
  # the legacy single-key check: they have no bundle to publish, and the pin is
  # already the operator's explicit trust decision. The default catalog never
  # takes this path - it has no such override set.
  if [ -n "${USB_CATALOG_PUBKEY:-}" ] && [ -z "${USB_TRUST_BUNDLE:-}" ]; then
    local legacysig
    legacysig=$(mktemp) || return 1
    printf '%s\n' "$sig" > "$legacysig"
    if usb_engine_py verify "$(secscan_to_native_path "$out")" \
         "$(secscan_to_native_path "$legacysig")" "$USB_CATALOG_PUBKEY" 2>/dev/null; then
      rm -f "$legacysig"; USB_LAST_SIG="verified"; return 0
    fi
    rm -f "$legacysig"
    err "installer signature is INVALID - refusing to use it"
    err "(pinned self-host key ${USB_CATALOG_PUBKEY:0:16}...)"
    return 1
  fi
  if [ -z "$keyid" ]; then
    err "installer is signed but carries no X-USB-Key-Id - refusing"
    return 1
  fi
  bundle=$(usb_trust_ensure_bundle) || return 1
  dir=$(usb_trust_dir)
  local sigfile revargs=()
  sigfile=$(mktemp) || return 1
  printf '%s\n' "$sig" > "$sigfile"
  local verify_args=(trust-verify --bundle "$(secscan_to_native_path "$bundle")" \
    --file "$(secscan_to_native_path "$out")" \
    --signature-file "$(secscan_to_native_path "$sigfile")" \
    --key-id "$keyid" --channel "${USB_CATALOG_CHANNEL:-stable}")
  if [ -n "$catver" ]; then verify_args+=(--catalog-version "$catver"); fi
  if [ -f "$dir/revocation.json" ] && [ -f "$dir/revocation.json.sig" ]; then
    revargs=(--revocation-cache "$(secscan_to_native_path "$dir/revocation.json")" \
      --revocation-sig "$(secscan_to_native_path "$dir/revocation.json.sig")" \
      --authority "$(usb_trust_authority)")
  fi
  if python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" "${verify_args[@]}" ${revargs[@]+"${revargs[@]}"}; then
    rm -f "$sigfile"
    USB_LAST_SIG="verified"
    return 0
  fi
  rm -f "$sigfile"
  err "installer did not pass the trust chain - refusing to run it"
  err "(key id ${keyid}; catalog version ${catver:-unknown})"
  return 1
}

usb_engine_dir() {
  printf '%s\n' "${USB_ENGINE_DIR:-${AI_SKILL_HOME:-${HOME:-}/.ai-skills}/engines}"
}

usb_engines_bundled() {
  local f
  for f in $USB_ENGINE_FILES; do [ -f "$USB_SELF_DIR/$f" ] || return 1; done
  return 0
}

# Verify a directory of engines against its signed manifest (offline).
usb_engines_verify_dir() {
  local dir="$1" pub="${USB_SIGNING_PUBKEY:-$USB_SIGNING_PUBKEY_DEFAULT}"
  [ -f "$dir/engines.json" ] && [ -f "$dir/engines.json.sig" ] || return 1
  usb_engine_py verify "$(secscan_to_native_path "$dir/engines.json")" \
    "$(secscan_to_native_path "$dir/engines.json.sig")" "$pub" || return 1
  # shellcheck disable=SC2086
  usb_engine_py check "$(secscan_to_native_path "$dir/engines.json")" \
    "$(secscan_to_native_path "$dir")" $USB_ENGINE_FILES
}

usb_engines_fetch() {
  local dir="$1" tmp name
  tmp=$(mktemp -d) || { err "Could not create a temp dir"; return 2; }
  if ! curl -fsSL "$USB_BASE_URL/engines/engines.json" -o "$tmp/engines.json" \
     || ! curl -fsSL "$USB_BASE_URL/engines/engines.json.sig" -o "$tmp/engines.json.sig"; then
    err "could not download the engine manifest from $USB_BASE_URL/engines/"
    rm -rf "$tmp"; return 2
  fi
  local pub="${USB_SIGNING_PUBKEY:-$USB_SIGNING_PUBKEY_DEFAULT}"
  if ! usb_engine_py verify "$(secscan_to_native_path "$tmp/engines.json")" \
       "$(secscan_to_native_path "$tmp/engines.json.sig")" "$pub"; then
    err "engine manifest signature is INVALID - refusing to download or run engines"
    err "(expected a manifest signed by key ${pub:0:16}...)"
    rm -rf "$tmp"; return 2
  fi
  for name in $USB_ENGINE_FILES; do
    if ! curl -fsSL "$USB_BASE_URL/engines/$name" -o "$tmp/$name"; then
      err "could not download engine $name"
      rm -rf "$tmp"; return 2
    fi
  done
  # shellcheck disable=SC2086
  if ! usb_engine_py check "$(secscan_to_native_path "$tmp/engines.json")" \
       "$(secscan_to_native_path "$tmp")" $USB_ENGINE_FILES; then
    err "downloaded engines do not match the signed manifest - refusing to install them"
    rm -rf "$tmp"; return 2
  fi
  mkdir -p "$dir" || { rm -rf "$tmp"; err "cannot create $dir"; return 2; }
  for name in $USB_ENGINE_FILES engines.json engines.json.sig; do
    cp "$tmp/$name" "$dir/$name.new" && mv -f "$dir/$name.new" "$dir/$name" || {
      err "could not write $dir/$name"; rm -rf "$tmp"; return 2; }
  done
  rm -rf "$tmp"
  return 0
}

# Make USB_SECSCAN_ENGINE / USB_INTEGRITY_ENGINE point at usable engines:
# bundled next to this script (npm, git checkout) or the verified cache.
# USB_ENGINES_NO_FETCH=1 (session hook) never touches the network.
usb_engines_ensure() {
  usb_engines_bundled && return 0
  command -v python3 >/dev/null 2>&1 || { err "python3 is required for the usb engines"; return 2; }
  local dir; dir=$(usb_engine_dir)
  if ! usb_engines_verify_dir "$dir"; then
    [ "${USB_ENGINES_NO_FETCH:-0}" = "1" ] && return 3
    info "Fetching signed usb engines into $dir ..."
    usb_engines_fetch "$dir" || return 2
    usb_engines_verify_dir "$dir" || { err "engine cache failed verification after download"; return 2; }
  fi
  USB_SECSCAN_ENGINE="$dir/usb-secscan.py"
  USB_INTEGRITY_ENGINE="$dir/usb-integrity.py"
  return 0
}

cmd_engines() {
  local action="${1:-status}"
  command -v python3 >/dev/null 2>&1 || { err "engines needs python3 in PATH"; exit 2; }
  local dir; dir=$(usb_engine_dir)
  case "$action" in
    status)
      if usb_engines_bundled; then
        echo "engines: bundled with this install ($USB_SELF_DIR) - update them with npm"
      elif usb_engines_verify_dir "$dir"; then
        echo "engines: cached, signature + hashes OK"
        echo "  dir:     $dir"
        echo "  version: $(usb_engine_py version "$(secscan_to_native_path "$dir/engines.json")")"
      else
        echo "engines: not cached (fetched on first use of verify/secscan/diff)"
        return 1
      fi
      ;;
    update)
      if usb_engines_bundled; then
        echo "engines are bundled with this install; update with: npm install -g @peepsick/usb-cli"
        return 0
      fi
      usb_engines_fetch "$dir" || exit 2
      usb_engines_verify_dir "$dir" || { err "engine cache failed verification"; exit 2; }
      ok "Engines updated to $(usb_engine_py version "$(secscan_to_native_path "$dir/engines.json")") in $dir"
      ;;
    *) err "usage: usb engines [status|update]"; exit 2 ;;
  esac
}

secscan_fetch_repo() {
  # $1 = git URL | github "owner/repo" shorthand | existing local dir
  # $2 = destination directory inside the temp workdir
  # Prints the path that should be scanned on success.
  local spec="$1" dest="$2"
  local clone_url="" gh_repo="" gh_ref="" gh_sub=""

  if [ -d "$spec" ]; then
    printf '%s\n' "$spec"
    return 0
  fi

  case "$spec" in
    file://*)
      # Local filesystem URL: scan in place, no clone. (Used by tests and
      # for scanning a working tree without copying it.)
      local local_path="${spec#file://}"
      local_path="${local_path#localhost}"
      if [ -d "$local_path" ]; then
        printf '%s\n' "$local_path"
        return 0
      fi
      err "secscan: file:// URL is not an existing directory: $spec"
      return 1
      ;;
    https://github.com/*|http://github.com/*)
      # github.com/o/r[/tree/<ref>[/<subdir>]] — split so the ref can be
      # cloned directly and only the requested subdirectory scanned.
      local p="${spec#*github.com/}"
      local owner repo kind3
      owner=$(printf '%s' "$p" | cut -d/ -f1)
      repo=$(printf '%s' "$p" | cut -d/ -f2 | sed 's/\.git$//')
      kind3=$(printf '%s' "$p" | cut -d/ -f3)
      if [ "$kind3" = "tree" ]; then
        gh_ref=$(printf '%s' "$p" | cut -d/ -f4)
        gh_sub=$(printf '%s' "$p" | cut -s -d/ -f5-)
      fi
      gh_repo="$owner/$repo"
      clone_url="https://github.com/${gh_repo}.git"
      ;;
    https://*|http://*|git://*|ssh://*|git@*)
      clone_url="$spec" ;;
    *)
      if [[ "$spec" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        gh_repo="$spec"
        clone_url="https://github.com/${gh_repo}.git"
      else
        err "secscan: don't know how to fetch '$spec'"
        err "use a git URL, github 'owner/repo', or an existing local directory"
        return 1
      fi
      ;;
  esac

  mkdir -p "$dest" || return 1

  if command -v git >/dev/null 2>&1; then
    # Progress goes to stderr: this function's stdout IS its return value
    # (the scanned path) and is captured via $(...) by cmd_secscan.
    info "Fetching ${gh_repo:-$clone_url}${gh_ref:+ (ref: $gh_ref)} ..." >&2
    if [ -n "$gh_ref" ]; then
      GIT_TERMINAL_PROMPT=0 git clone --quiet --depth 1 --branch "$gh_ref" -- "$clone_url" "$dest" 2>/dev/null \
        || GIT_TERMINAL_PROMPT=0 git clone --quiet --depth 1 -- "$clone_url" "$dest" 2>/dev/null
    else
      GIT_TERMINAL_PROMPT=0 git clone --quiet --depth 1 -- "$clone_url" "$dest" 2>/dev/null
    fi
    if [ $? -ne 0 ] || [ ! -d "$dest" ]; then
      rm -rf "$dest"
      err "secscan: could not clone $clone_url${gh_ref:+ (ref: $gh_ref)}"
      return 1
    fi
  elif [ -n "$gh_repo" ]; then
    warn "git not found — falling back to a GitHub tarball download"
    curl -fsSL "https://codeload.github.com/${gh_repo}/tar.gz/${gh_ref:-HEAD}" \
      | tar -x -C "$dest" --strip-components=1
    if [ $? -ne 0 ] || [ ! -d "$dest" ]; then
      rm -rf "$dest"
      err "secscan: could not download the tarball for $gh_repo"
      return 1
    fi
  else
    rm -rf "$dest"
    err "secscan: git is required to fetch $spec"
    return 1
  fi

  if [ -n "$gh_sub" ]; then
    if [ ! -d "$dest/$gh_sub" ]; then
      err "secscan: repository has no '$gh_sub' directory"
      return 1
    fi
    printf '%s\n' "$dest/$gh_sub"
  else
    printf '%s\n' "$dest"
  fi
}

cmd_secscan() {
  command -v python3 >/dev/null 2>&1 || {
    err "secscan needs python3 in PATH — there is no fallback for security analysis"
    exit 2
  }
  usb_engines_ensure || exit 2

  local py_args=() repos=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --json)         py_args+=("--json") ;;
      --system|--all) py_args+=("--system") ;;
      --baseline=*)   py_args+=("--baseline" "${1#--baseline=}") ;;
      --baseline)
        shift
        [ $# -gt 0 ] || { err "--baseline needs a file recorded by --write-baseline"; exit 2; }
        case "$1" in /*) py_args+=("--baseline" "$(secscan_to_native_path "$1")") ;; *) py_args+=("--baseline" "$1") ;; esac
        ;;
      --write-baseline=*) py_args+=("--write-baseline=${1#--write-baseline=}") ;;
      --write-baseline)
        # The engine defines --write-baseline with an optional value; a space
        # form must consume the next token exactly like the engine does,
        # otherwise the file name silently becomes a scan root.
        if [ $# -gt 1 ]; then
          shift
          case "$1" in /*) py_args+=("--write-baseline=$(secscan_to_native_path "$1")") ;; *) py_args+=("--write-baseline=$1") ;; esac
        else
          py_args+=("--write-baseline")
        fi
        ;;
      --sarif=*)      py_args+=("--sarif=${1#--sarif=}") ;;
      --sarif)
        shift
        [ $# -gt 0 ] || { err "--sarif needs a file path to write"; exit 2; }
        case "$1" in /*) py_args+=("--sarif" "$(secscan_to_native_path "$1")") ;; *) py_args+=("--sarif" "$1") ;; esac
        ;;
      --emit-contracts=*) py_args+=("--emit-contracts=${1#--emit-contracts=}") ;;
      --emit-contracts)
        shift
        [ $# -gt 0 ] || { err "--emit-contracts needs a file path to write"; exit 2; }
        case "$1" in /*) py_args+=("--emit-contracts" "$(secscan_to_native_path "$1")") ;; *) py_args+=("--emit-contracts" "$1") ;; esac
        ;;
      --repo=*)       repos+=("${1#--repo=}") ;;
      --repo)
        shift
        [ $# -gt 0 ] || { err "--repo needs a URL, 'owner/repo', or a local repository path"; exit 2; }
        repos+=("$1")
        ;;
      -h|--help)      usage; exit 0 ;;
      --*)            warn "Unknown flag: $1" ;;
      *)
        # Relative paths pass through untouched; absolute POSIX-style paths
        # (/c/..., /tmp/...) must become native before python sees them.
        case "$1" in
          /*) py_args+=("--path" "local:$(secscan_to_native_path "$1")") ;;
          *)  py_args+=("--path" "local:$1") ;;
        esac
        ;;
    esac
    shift
  done

  local rc=0 i=0 r fetched
  if [ "${#repos[@]}" -gt 0 ]; then
    USB_SECSCAN_WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/usb-secscan-work.XXXXXXXX" 2>/dev/null) \
      || { err "could not create a temp directory"; exit 2; }
    trap secscan_cleanup EXIT
    for r in ${repos[@]+"${repos[@]}"}; do
      i=$((i+1))
      if fetched=$(secscan_fetch_repo "$r" "$USB_SECSCAN_WORKDIR/repo-$i"); then
        py_args+=("--path" "repo:$(secscan_to_native_path "$fetched")")
      else
        rc=2
      fi
    done
  fi

  if [ "$rc" -eq 0 ]; then
    python3 "$(secscan_to_native_path "$USB_SECSCAN_ENGINE")" ${py_args[@]+"${py_args[@]}"} || rc=$?
  fi
  secscan_cleanup
  USB_SECSCAN_WORKDIR=""
  [ "$rc" -ne 0 ] && exit "$rc"
  return 0
}

# --- verify / lock / diff subcommands ---------------------------------------
# Integrity pillar of the Trust Layer: the analysis lives in usb-integrity.py
# (python3, stdlib only). verify re-hashes installed files against the
# install-time SHA-256 manifest; lock pins versions for reproducible installs;
# diff reuses secscan's capability analysis to show what an update changes.
# Exit codes: 0 clean/identical, 1 drift/differences, 2 operational error.
cmd_integrity() {
  local sub="$1"; shift
  local a hook_mode=0
  for a in "$@"; do [ "$a" = "--hook" ] && hook_mode=1; done
  if [ "$hook_mode" = 1 ]; then
    # Session hook: never fail, never prompt, never touch the network.
    command -v python3 >/dev/null 2>&1 || exit 0
    USB_ENGINES_NO_FETCH=1
    usb_engines_ensure 2>/dev/null || exit 0
  else
    command -v python3 >/dev/null 2>&1 || {
      err "$sub needs python3 in PATH"; exit 2; }
    usb_engines_ensure || exit 2
  fi
  local args=()
  while [ $# -gt 0 ]; do
    case "$1" in
      /*) args+=("$(secscan_to_native_path "$1")") ;;
      --file=*|--staging=*|--pack-dir=*)
        args+=("${1%%=*}=$(secscan_to_native_path "${1#*=}")") ;;
      *) args+=("$1") ;;
    esac
    shift
  done
  python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" "$sub" ${args[@]+"${args[@]}"}
}

# --- install --locked --------------------------------------------------------
# Reproducible installs: stage the current catalog into a sandboxed HOME,
# compare every locked skill hash, and only touch the real install locations
# when the catalog still matches usb.lock.json. Drift => refuse, install
# nothing, and point at `usb diff` / `usb lock` for review and re-pinning.
cmd_install_locked() {
  local lockfile="$1" target="$2"
  command -v python3 >/dev/null 2>&1 || {
    err "--locked needs python3 in PATH"; exit 2; }
  usb_engines_ensure || exit 2

  local lockjson
  lockjson=$(python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" \
    lock-show --file "$(secscan_to_native_path "$lockfile")") || exit 2
  local lock_target lock_pack lock_count
  lock_target=$(printf '%s' "$lockjson" | python3 -c 'import json,sys;print(json.load(sys.stdin)["target"])')
  lock_pack=$(printf '%s' "$lockjson" | python3 -c 'import json,sys;print(json.load(sys.stdin)["pack"])')
  lock_count=$(printf '%s' "$lockjson" | python3 -c 'import json,sys;print(json.load(sys.stdin)["count"])')
  [ "$target" = "auto" ] && target="$lock_target"
  case "$target" in
    claude|cursor|leosis|hermes|openai|anthropic|langchain|mcp|openrouter|groq|mistral|ollama|lm-studio|vllm|generic) ;;
    *) err "lock file has unknown target: $target"; exit 2 ;;
  esac
  info "Locked install: $lock_count skill(s), pack $lock_pack, target $target"

  local url="$USB_BASE_URL/api/install?target=$target"
  local script
  script=$(mktemp) || { err "Could not create a temp file"; exit 1; }
  if ! usb_fetch_installer "$url" "$script"; then
    rm -f "$script"
    err "Could not download the installer from $url"
    exit 1
  fi

  local staging
  staging=$(mktemp -d) || { rm -f "$script"; err "Could not create a temp dir"; exit 1; }
  mkdir -p "$staging/home"
  info "Staging catalog content for lock comparison ..."
  if ! usb_sandbox_install "$script" "$staging" "$staging/install.log"; then
    err "staging install failed:"
    tail -5 "$staging/install.log" >&2
    rm -rf "$staging"
    rm -f "$script"
    exit 1
  fi

  local check="$staging/check.json" rc=0
  python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" lock-check \
    --staging "$(secscan_to_native_path "$staging/root/$lock_pack")" \
    --file "$(secscan_to_native_path "$lockfile")" --json > "$check" || rc=$?
  if [ "$rc" = "2" ]; then
    rm -rf "$staging"
    rm -f "$script"
    exit 2
  fi
  if [ "$rc" = "1" ]; then
    err "catalog content drifted from $lockfile — nothing installed."
    python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
for x in d["drift"]: print("  ["+x["kind"]+"] "+x["slug"])' \
      "$(secscan_to_native_path "$check")" >&2
    err "review changes with: usb diff <slug>   re-pin with: usb lock"
    rm -rf "$staging"
    rm -f "$script"
    exit 1
  fi

  local full_match irc=0
  full_match=$(python3 -c 'import json,sys;print("1" if json.load(open(sys.argv[1]))["full_match"] else "0")' \
    "$(secscan_to_native_path "$check")")
  if usb_policy_path >/dev/null; then
    local pslugs=() ps prc=0
    if [ "$full_match" != "1" ]; then
      while IFS= read -r ps; do
        ps="${ps%$'\r'}"; [ -n "$ps" ] && pslugs+=("$ps")
      done < <(printf '%s' "$lockjson" | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["slugs"]))')
    fi
    info "Policy: $(usb_policy_path)"
    usb_policy_check_dir "$staging/root/$lock_pack" ${pslugs[@]+"${pslugs[@]}"} || prc=$?
    if [ "$prc" != 0 ]; then
      rm -rf "$staging"; rm -f "$script"; exit "$prc"
    fi
  fi

  if [ "$full_match" = "1" ]; then
    bash "$script" || irc=$?
  else
    info "Locked set is a subset of the catalog — installing per skill ..."
    local slug sscript
    while IFS= read -r slug; do
      # Windows python emits CRLF; read keeps the \r and curl rejects it.
      slug="${slug%$'\r'}"
      sscript=$(mktemp) || { irc=1; break; }
      if ! usb_fetch_installer "$USB_BASE_URL/api/install?target=$target&slug=$slug" "$sscript"; then
        err "could not download the installer for $slug"
        rm -f "$sscript"
        irc=1
        break
      fi
      bash "$sscript" || irc=$?
      rm -f "$sscript"
      [ "$irc" != 0 ] && break
    done < <(printf '%s' "$lockjson" | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["slugs"]))')
  fi
  rm -rf "$staging"
  rm -f "$script"
  if [ "$irc" != 0 ]; then
    exit "$irc"
  fi
  ok "Done (locked)."
}

# --- install subcommand ------------------------------------------------------
cmd_install() {
  local filter_args=""
  local target="$USB_TARGET"
  local target_set=0
  local show_script=0
  local locked=0
  local lockfile="usb.lock.json"

  # A while/shift loop rather than `for arg in "$@"`: the space form
  # (`--target claude`) has to consume the NEXT token, which a for-loop
  # cannot skip — the value would fall through to the filter branch and turn
  # into `slug=claude`, installing a skill nobody asked for.
  while [ $# -gt 0 ]; do
    case "$1" in
      --target=*)  target="${1#--target=}"; target_set=1 ;;
      --target)
        shift
        [ $# -gt 0 ] || { err "--target needs a value (e.g. --target claude)"; exit 2; }
        target="$1"; target_set=1
        ;;
      --dry-run)   show_script=1 ;;
      --ignore-policy) USB_IGNORE_POLICY=1 ;;
      --policy=*)  USB_POLICY_FILE="${1#--policy=}" ;;
      --policy)
        shift
        [ $# -gt 0 ] || { err "--policy needs a policy file path"; exit 2; }
        USB_POLICY_FILE="$1"
        ;;
      --locked)    locked=1 ;;
      --file=*)    lockfile="${1#--file=}" ;;
      --file)
        shift
        [ $# -gt 0 ] || { err "--file needs a lock file path"; exit 2; }
        lockfile="$1"
        ;;
      --help|-h)   usage; exit 0 ;;
      --*)         warn "Unknown flag: $1" ;;
      *)
        if [ -z "${filter_args:-}" ]; then
          case "$1" in
            core-only|web-dev|backend|infra|security|data)
              filter_args="preset=$1" ;;
            *)
              filter_args="slug=$1" ;;
          esac
        fi
        ;;
    esac
    shift
  done

  if [ "$locked" = "1" ]; then
    if [ -n "$filter_args" ]; then
      err "--locked installs exactly the locked set — drop the slug/preset argument"
      exit 2
    fi
    if [ "$show_script" = "1" ]; then
      err "--dry-run cannot be combined with --locked"
      exit 2
    fi
    # The lock pins the target; only an explicit --target overrides it.
    [ "$target_set" = "1" ] || target="auto"
    cmd_install_locked "$lockfile" "$target"
    return $?
  fi

  # The server maps an unknown target to `generic` and reports success, so a
  # typo (`--target=cluade`) would install into the wrong place unnoticed.
  case "$target" in
    auto|claude|cursor|leosis|hermes|openai|anthropic|langchain|mcp|openrouter|groq|mistral|ollama|lm-studio|vllm|generic) ;;
    *)
      err "unknown target: $target"
      err "valid targets: auto claude cursor leosis hermes openai anthropic langchain mcp openrouter groq mistral ollama lm-studio vllm generic"
      exit 2 ;;
  esac
  # Same charset the catalog uses for slugs; also keeps user input out of the URL.
  case "$filter_args" in
    slug=*[!a-z0-9-]*) err "invalid skill name: ${filter_args#slug=} (expected a catalog slug like intent-router)"; exit 2 ;;
  esac

  local url="$USB_BASE_URL/api/install?target=$target"
  if [ -n "${filter_args:-}" ]; then
    url="$url&$filter_args"
  fi

  if [ "$show_script" = "1" ]; then
    info "Dry run — installer script:"
    curl -fsSL "$url" || { err "Could not download the installer from $url"; exit 1; }
    return 0
  fi

  info "Installing via $url ..."
  # Download to a file rather than `curl | bash`: piping makes the installer's
  # stdin the pipe carrying its own script text, so its interactive runtime
  # picker consumes those leftover lines as answers instead of ever waiting
  # for the user. Running it as a file argument leaves stdin on the terminal.
  local script
  script=$(mktemp) || { err "Could not create a temp file"; exit 1; }
  if ! usb_fetch_installer "$url" "$script"; then
    rm -f "$script"
    err "Could not download the installer from $url"
    exit 1
  fi
  [ "$USB_LAST_SIG" = "verified" ] && info "Installer signature verified"
  # An unknown slug/preset yields a valid installer for zero skills, which
  # would otherwise die on a raw `cp: cannot stat` — say what happened instead.
  if grep -qE '^# skills:[[:space:]]+0[[:space:]]*$' "$script"; then
    rm -f "$script"
    err "no skill matches '${filter_args#*=}' — try: usb search <keyword>"
    exit 1
  fi
  if [ -n "$USB_POLICY_FILE" ] && [ ! -f "$USB_POLICY_FILE" ]; then
    rm -f "$script"
    err "policy file not found: $USB_POLICY_FILE"
    exit 2
  fi
  local prc=0
  usb_policy_gate "$script" || prc=$?
  if [ "$prc" != 0 ]; then
    rm -f "$script"
    exit "$prc"
  fi
  bash "$script"
  local rc=$?
  rm -f "$script"
  if [ "$rc" != 0 ]; then
    exit "$rc"
  fi
  ok "Done."
}

# --- uninstall subcommand -----------------------------------------------------
# The mirror of `usb install <slug>`: take one skill back out of a runtime
# target. Entirely local — no network, no catalog — so it works offline and
# never has to agree with a server about what is on this machine.
#
# This command deletes files, so three rules hold before any rm runs:
#   1. The slug must be catalog-shaped ([a-z0-9-],1-64 chars, not leading
#      dash) before it is used anywhere — no path separator or shell
#      metacharacter can reach a path from user input.
#   2. Only paths the target's own layout would have written are considered
#      (the same `case "$TARGET"` shape as src/lib/install-script.ts).
#   3. A file is removed only when its frontmatter declares exactly this
#      slug. A hand-written note that happens to sit at a candidate path is
#      reported and kept — a wrong deletion is unrecoverable, a missed one is
#      a follow-up command.
#
# Targets that install the pack as ONE file (cursor's router .mdc, the
# adapter JSONs for openai/langchain/mcp/...) have no per-skill file to
# remove; those refuse and name the file instead of pretending to work.
cmd_uninstall() {
  local slug="" target="$USB_TARGET" dry=0

  while [ $# -gt 0 ]; do
    case "$1" in
      --target=*) target="${1#--target=}" ;;
      --target)
        shift
        [ $# -gt 0 ] || { err "--target needs a value (e.g. --target claude)"; exit 2; }
        target="$1"
        ;;
      --dry-run)   dry=1 ;;
      --help|-h)   usage; exit 0 ;;
      --*)
        # install only WARNS on an unknown flag (it has always done that and
        # people pipe it), but here a typo like --taget=claude would silently
        # retarget a deletion — an unknown flag must stop the command.
        err "Unknown flag: $1"
        exit 2
        ;;
      *)
        if [ -n "$slug" ]; then
          err "uninstall takes one slug at a time ('$slug' and '$1')"
          err "run it once per skill:  usb uninstall $slug && usb uninstall $1"
          exit 2
        fi
        slug="$1"
        ;;
    esac
    shift
  done

  if [ -z "$slug" ]; then
    err "uninstall needs a skill slug"
    err "usage: usb uninstall <slug> [--target=<name>] [--dry-run]"
    exit 2
  fi
  case "$slug" in
    ''|*[!a-z0-9-]*)
      err "invalid slug: '$slug' (only lowercase letters, digits and dashes)"
      exit 2
      ;;
    -*)
      err "invalid slug: '$slug' (cannot start with a dash)"
      exit 2
      ;;
  esac
  if [ "${#slug}" -gt 64 ]; then
    err "invalid slug: '$slug' (max 64 characters)"
    exit 2
  fi

  local root="${AI_SKILL_HOME:-${HOME:-}/.ai-skills}"
  # DEFAULT_PACK.slug — the portable pack directory install always creates.
  local pack_slug="universal-skill-bridge-catalog"
  local pack_dir="$root/$pack_slug"

  # Resolve `auto` from what is on disk. Unlike install this never opens a
  # picker: a destructive command must not choose its target from a menu.
  # One runtime found -> use it; several -> demand --target; none -> the
  # same generic fallback install uses.
  if [ "$target" = "auto" ]; then
    local detected=()
    if [ -n "${LEOSIS_SKILLS_DIR:-}" ] || [ -d "${HOME:-}/.leosis" ];    then detected+=("leosis"); fi
    if [ -n "${CLAUDE_SKILLS_DIR:-}" ] || [ -d "${HOME:-}/.claude" ];    then detected+=("claude"); fi
    if [ -n "${HERMES_SKILLS_DIR:-}" ] || [ -d "${HOME:-}/.hermes" ];    then detected+=("hermes"); fi
    if [ -n "${CURSOR_RULES_DIR:-}" ]  || [ -d "${HOME:-}/.cursor" ];    then detected+=("cursor"); fi
    if [ -n "${OPENCODE_DIR:-}" ]      || [ -d "${HOME:-}/.opencode" ];  then detected+=("opencode"); fi
    if [ -n "${CODEX_HOME:-}" ]        || [ -d "${HOME:-}/.codex" ];     then detected+=("openai"); fi
    if [ -d "${HOME:-}/.continue" ];                                 then detected+=("langchain"); fi
    if [ -d "${HOME:-}/.aider" ];                                    then detected+=("anthropic"); fi
    if [ -d "${HOME:-}/.vllm" ];                                     then detected+=("vllm"); fi
    if [ -d "${HOME:-}/.ollama" ];                                   then detected+=("ollama"); fi
    if [ -d "${HOME:-}/.lmstudio" ];                                 then detected+=("lm-studio"); fi
    if [ -d "${HOME:-}/.openrouter" ];                               then detected+=("openrouter"); fi
    if [ -d "${HOME:-}/.groq" ];                                     then detected+=("groq"); fi
    if [ -d "${HOME:-}/.mistral" ];                                  then detected+=("mistral"); fi
    if [ -d "${HOME:-}/.mcp" ];                                      then detected+=("mcp"); fi

    local n="${#detected[@]}"
    if [ "$n" -eq 0 ]; then
      target="generic"
      info "No AI runtime detected — using the portable pack (generic), like install would."
    elif [ "$n" -eq 1 ]; then
      target="${detected[0]}"
      info "Auto-detected runtime: $target"
    else
      err "multiple runtimes detected on this machine: ${detected[*]}"
      err "uninstall never guesses where to delete — pass --target=<name>"
      exit 2
    fi
  fi

  # Candidate files for this target — the per-target layout install writes.
  local candidates=()
  local pack_level_file=""
  case "$target" in
    leosis)
      candidates+=("${LEOSIS_SKILLS_DIR:-${HOME:-}/.leosis/skills/$pack_slug}/$slug.md")
      ;;
    hermes)
      candidates+=("${HERMES_SKILLS_DIR:-${HOME:-}/.hermes/skills/$pack_slug}/$slug.md")
      ;;
    claude)
      # Both layouts are live: <=10 skills become <slug>/SKILL.md directories,
      # the full catalog lands as reference files under usb/skills/ beside the
      # router. Checking both lets either install shape be undone.
      candidates+=("${CLAUDE_SKILLS_DIR:-${HOME:-}/.claude/skills}/usb/skills/$slug.md")
      candidates+=("${CLAUDE_SKILLS_DIR:-${HOME:-}/.claude/skills}/$slug/SKILL.md")
      ;;
    cursor)
      pack_level_file="${CURSOR_RULES_DIR:-$PWD/.cursor/rules}/$pack_slug.mdc"
      ;;
    openai|anthropic|openrouter|groq|mistral|langchain|mcp)
      pack_level_file="$root/adapters/$target/$pack_slug.json"
      ;;
    ollama|lm-studio|vllm)
      candidates+=("$root/adapters/$target/$slug.md")
      ;;
    *)
      # generic, opencode and any unknown target install into the pack dir.
      candidates+=("$pack_dir/skills/$slug.md")
      ;;
  esac

  if [ -n "$pack_level_file" ]; then
    err "target '$target' installs the pack as ONE file, so a single skill cannot be pulled out of it."
    if [ -f "$pack_level_file" ]; then
      err "to drop the whole pack install from this target:"
      err "  rm \"$pack_level_file\""
    fi
    exit 2
  fi

  # The portable copy goes too: for generic it IS the install above (same
  # path, deduplicated below), for other targets it is the source cache that
  # `usb install` copies from — uninstall means the skill is gone from here.
  local portable="$pack_dir/skills/$slug.md"
  local c already=0
  for c in ${candidates[@]+"${candidates[@]}"}; do
    if [ "$c" = "$portable" ]; then already=1; fi
  done
  if [ "$already" = "0" ]; then candidates+=("$portable"); fi

  local removed=0 refused=0
  for c in ${candidates[@]+"${candidates[@]}"}; do
    if [ ! -e "$c" ]; then continue; fi

    if [ "$dry" = "1" ]; then
      info "[dry-run] would remove $c"
      removed=$((removed + 1))
      continue
    fi

    if ! grep -Eq "^slug: ${slug}[[:space:]]*\$" "$c" 2>/dev/null; then
      warn "kept $c — its frontmatter does not declare 'slug: $slug'"
      refused=$((refused + 1))
      continue
    fi

    rm -f "$c"
    ok "removed $c"
    removed=$((removed + 1))

    # Claude's small layout stores the file inside its own <slug>/ directory;
    # drop that directory too, but only when empty — anything the user kept
    # next to SKILL.md keeps it alive.
    case "$c" in
      */SKILL.md) rmdir "${c%/SKILL.md}" 2>/dev/null || true ;;
    esac
  done

  # The Claude router keeps an index of `slug1, slug2, ...` per category.
  # With a reference file gone, take the slug out of that list as well — an
  # index entry pointing at a deleted file is a broken skill. Four exact
  # forms (first/middle/last/alone), never a loose match, so a slug that is
  # the SUFFIX of another (`audit` inside `code-audit`) cannot be caught.
  if [ "$dry" != "1" ] && [ "$removed" -gt 0 ]; then
    local router="${CLAUDE_SKILLS_DIR:-${HOME:-}/.claude/skills}/usb/SKILL.md"
    if [ -f "$router" ]; then
      sed -i.bak \
        -e "s/, ${slug}, /, /g" \
        -e "s/^${slug}, //" \
        -e "s/, ${slug}\$//" \
        -e "s/^${slug}\$//" \
        "$router" || warn "could not refresh the Claude router index"
      rm -f "$router.bak"
      info "refreshed the Claude router index"
    fi
  fi

  # Keep the local registry honest — it counts what this pack has installed.
  local record="$pack_dir/installed.json"
  if [ "$dry" != "1" ] && [ "$removed" -gt 0 ] && [ -f "$record" ]; then
    local cur new
    cur=$(sed -n 's/.*"skill_count"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$record" | head -n 1)
    if [ -n "$cur" ]; then
      if [ "$cur" -gt 0 ]; then new=$((cur - 1)); else new=0; fi
      if sed -i.bak "s/\"skill_count\"[[:space:]]*:[[:space:]]*${cur}/\"skill_count\": ${new}/" "$record"; then
        info "registry now reports $new skill(s) installed"
      else
        warn "could not update $record"
      fi
      rm -f "$record.bak"
    fi
  fi

  if [ "$dry" = "1" ]; then
    if [ "$removed" -gt 0 ]; then
      ok "dry-run: $removed file(s) would be removed for target '$target'"
      exit 0
    fi
    err "nothing to remove: no installed copy of '$slug' for target '$target'"
    exit 1
  fi

  if [ "$removed" -gt 0 ]; then
    if [ "$refused" -gt 0 ]; then
      warn "$refused file(s) kept because their frontmatter did not declare '$slug'"
    fi
    ok "uninstalled '$slug' from target '$target' ($removed file(s) removed)"
    exit 0
  fi

  if [ "$refused" -gt 0 ]; then
    err "nothing removed: $refused file(s) sit where '$slug' would live but do not declare it"
    err "remove them by hand if they are yours"
    exit 1
  fi
  err "no installed copy of '$slug' for target '$target' — checked:"
  for c in ${candidates[@]+"${candidates[@]}"}; do
    err "  $c"
  done
  err "install it first with:  usb install $slug --target=$target"
  exit 1
}

# --- pickers (used by interactive menu) --------------------------------------
pick_slug() {
  printf '\n  %sPick a single skill (type number, empty = cancel)%s\n\n' "$BOLD" "$RST" 2>/dev/null || printf '\n  Pick a single skill\n\n'
  local items
  items=$(curl -fsSL "$USB_BASE_URL/api/skills?target=generic" | python3 -c '
import json, sys
d = json.load(sys.stdin)
for s in d["bundle"]["skills"]:
    slug = s["slug"]
    name = s.get("name", slug)
    print(f"{slug}|{name}")
' 2>/dev/null)
  if [ -z "$items" ]; then
    err "Could not load skills"
    return 1
  fi
  local i=1
  while IFS='|' read -r slug name; do
    printf '  %s%3d)%s %-44s' "$CYA" "$i" "$RST" "$slug"
    if [ $((i % 2)) -eq 0 ]; then printf '\n'; fi
    i=$((i+1))
  done <<< "$items"
  if [ $(( (i-1) % 2)) -ne 0 ]; then printf '\n'; fi
  printf '\n  Number: '
  local pick
  read -r pick
  pick="${pick%$'\r'}"
  [ -z "$pick" ] && return 1
  printf '%s\n' "$items" | sed -n "${pick}p" | cut -d'|' -f1
}

pick_domain() {
  printf '\n  Pick a domain\n\n'
  local items
  items=$(curl -fsSL "$USB_BASE_URL/api/skills?target=generic" | python3 -c '
import json, sys
d = json.load(sys.stdin)
seen = set()
order = []
for s in d["bundle"]["skills"]:
    slug = s["slug"]
    if "-" in slug:
        domain = slug.rsplit("-", 1)[0]
    else:
        domain = slug
    if domain not in seen:
        seen.add(domain)
        order.append((domain, s.get("name", domain)))
for domain, name in order:
    print(f"{domain}|{name}")
' 2>/dev/null)
  if [ -z "$items" ]; then
    err "Could not load domains"
    return 1
  fi
  local i=1
  while IFS='|' read -r slug name; do
    printf '  %s%3d)%s %-32s' "$CYA" "$i" "$RST" "$slug"
    if [ $((i % 3)) -eq 0 ]; then printf '\n'; fi
    i=$((i+1))
  done <<< "$items"
  if [ $(( (i-1) % 3)) -ne 0 ]; then printf '\n'; fi
  printf '\n  Number: '
  local pick
  read -r pick
  pick="${pick%$'\r'}"
  [ -z "$pick" ] && return 1
  printf '%s\n' "$items" | sed -n "${pick}p" | cut -d'|' -f1
}

pick_category() {
  printf '\n  Pick a category\n\n'
  local items
  items=$(curl -fsSL "$USB_BASE_URL/api/skills?target=generic" | python3 -c '
import json, sys, collections
d = json.load(sys.stdin)
counts = collections.Counter(s.get("category", "Other") for s in d["bundle"]["skills"])
for cat, n in counts.most_common():
    print(f"{cat}|{n}")
' 2>/dev/null)
  if [ -z "$items" ]; then
    err "Could not load categories"
    return 1
  fi
  local i=1
  while IFS='|' read -r cat n; do
    printf '  %s%3d)%s %-32s (%d skills)\n' "$CYA" "$i" "$RST" "$cat" "$n"
    i=$((i+1))
  done <<< "$items"
  printf '\n  Number: '
  local pick
  read -r pick
  pick="${pick%$'\r'}"
  [ -z "$pick" ] && return 1
  printf '%s\n' "$items" | sed -n "${pick}p" | cut -d'|' -f1
}

pick_preset() {
  printf '\n  Pick a preset\n\n'
  local presets=(
    "web-dev|React, Next.js, TypeScript, CSS, browser automation"
    "backend|Node.js, Python, FastAPI, SQL, Redis"
    "infra|Docker, Kubernetes, Terraform, GitHub Actions, AWS, Azure"
    "security|OAuth, RLS, prompt injection, secrets, hardening"
    "data|SQL, RAG, vector search, OpenAPI, GraphQL, prompt engineering"
    "core-only|Router + planner + memory + verification only (9 skills)"
  )
  local i=1
  for entry in "${presets[@]}"; do
    local slug="${entry%%|*}"
    local desc="${entry#*|}"
    printf '  %s%3d)%s %-14s %s%s%s\n' "$CYA" "$i" "$RST" "$slug" "$DIM" "$desc" "$RST"
    i=$((i+1))
  done
  printf '\n  Number: '
  local pick
  read -r pick
  pick="${pick%$'\r'}"
  [ -z "$pick" ] && return 1
  if ! [[ "$pick" =~ ^[0-9]+$ ]]; then return 1; fi
  local entry="${presets[$((pick-1))]}"
  printf '%s\n' "$entry" | cut -d'|' -f1
}

# --- installed-skill pickers (used by the interactive menu) -------------------

# Names installed for one target, one per line, derived from the SAME
# per-target paths `usb uninstall` deletes from — what this lists is exactly
# what that command can remove. Pack-level single-file targets (cursor,
# adapter JSONs) intentionally list nothing: there is no per-skill story
# there, and the menu must not pretend otherwise.
installed_skills_for_target() {
  local target="$1"
  local root="${AI_SKILL_HOME:-${HOME:-}/.ai-skills}"
  local pack_slug="universal-skill-bridge-catalog"
  local dir f name

  case "$target" in
    leosis)
      dir="${LEOSIS_SKILLS_DIR:-${HOME:-}/.leosis/skills/$pack_slug}"
      [ -d "$dir" ] || return 0
      for f in "$dir"/*.md; do
        [ -e "$f" ] || continue
        basename "$f" .md
      done
      ;;
    hermes)
      dir="${HERMES_SKILLS_DIR:-${HOME:-}/.hermes/skills/$pack_slug}"
      [ -d "$dir" ] || return 0
      for f in "$dir"/*.md; do
        [ -e "$f" ] || continue
        basename "$f" .md
      done
      ;;
    claude)
      dir="${CLAUDE_SKILLS_DIR:-${HOME:-}/.claude/skills}"
      [ -d "$dir" ] || return 0
      # Both live layouts, same as uninstall's candidate list.
      for f in "$dir/usb/skills"/*.md; do
        [ -e "$f" ] || continue
        basename "$f" .md
      done
      for f in "$dir"/*/SKILL.md; do
        [ -e "$f" ] || continue
        name="$(basename "$(dirname "$f")")"
        [ "$name" = "usb" ] && continue  # the router itself is not a skill
        printf '%s\n' "$name"
      done
      ;;
    ollama|lm-studio|vllm)
      dir="$root/adapters/$target"
      [ -d "$dir" ] || return 0
      for f in "$dir"/*.md; do
        [ -e "$f" ] || continue
        basename "$f" .md
      done
      ;;
    *)
      # generic and opencode share the portable pack dir.
      dir="$root/$pack_slug/skills"
      [ -d "$dir" ] || return 0
      for f in "$dir"/*.md; do
        [ -e "$f" ] || continue
        basename "$f" .md
      done
      ;;
  esac
}

# Targets that have at least one installed skill right now, one per line.
detect_installed_targets() {
  local t
  for t in claude leosis hermes ollama lm-studio vllm generic; do
    if [ -n "$(installed_skills_for_target "$t")" ]; then
      printf '%s\n' "$t"
    fi
  done
}

# Menu flow for removing a skill: pick the runtime when more than one has
# skills on disk, then the skill, then confirm. Prints "<slug> <target>" for
# the caller to hand to cmd_uninstall — the actual deletion stays in that one
# function with all its guardrails (charset, layout-only paths, frontmatter).
# Prompts go to stderr because this picker's result is captured with $( ):
# a menu printed to stdout would be swallowed before the user could read it.
pick_uninstall() {
  local targets=() t n
  while IFS= read -r t; do
    [ -n "$t" ] && targets+=("$t")
  done < <(detect_installed_targets)

  if [ ${#targets[@]} -eq 0 ]; then
    info "Nothing installed yet — nothing to uninstall." >&2
    return 1
  fi

  local target=""
  if [ ${#targets[@]} -eq 1 ]; then
    target="${targets[0]}"
    info "Installed skills found for target: $target" >&2
  else
    printf '\n  Which runtime has the skill you want to remove?\n\n' >&2
    local i=1
    for t in "${targets[@]}"; do
      n=$(installed_skills_for_target "$t" | sort -u | wc -l | tr -d ' ')
      printf '  %s%3d)%s %-12s (%s skills)\n' "$CYA" "$i" "$RST" "$t" "$n" >&2
      i=$((i + 1))
    done
    printf '\n  Number: ' >&2
    local pick
    read -r pick
    pick="${pick%$'\r'}"
    [[ "$pick" =~ ^[0-9]+$ ]] || return 1
    [ "$pick" -ge 1 ] && [ "$pick" -le ${#targets[@]} ] || return 1
    target="${targets[$((pick - 1))]}"
  fi

  local items
  items=$(installed_skills_for_target "$target" | sort -u)
  if [ -z "$items" ]; then
    info "Nothing installed for '$target' — nothing to uninstall." >&2
    return 1
  fi

  printf '\n  Installed skills for %s%s%s:\n\n' "$BOLD" "$target" "$RST" >&2
  local i=1 slug
  while IFS= read -r slug; do
    printf '  %s%3d)%s %s\n' "$CYA" "$i" "$RST" "$slug" >&2
    i=$((i + 1))
  done <<< "$items"
  printf '\n  Number: ' >&2
  local pick
  read -r pick
  pick="${pick%$'\r'}"
  [[ "$pick" =~ ^[0-9]+$ ]] || return 1
  [ "$pick" -ge 1 ] && [ "$pick" -le $((i - 1)) ] || return 1
  slug=$(printf '%s\n' "$items" | sed -n "${pick}p")

  printf '\n  Remove %s%s%s from %s%s%s? [y/N]: ' \
    "$BOLD" "$slug" "$RST" "$BOLD" "$target" "$RST" >&2
  local ans
  read -r ans
  ans="${ans%$'\r'}"
  case "$ans" in
    y|Y|yes|Yes|YES)
      printf '%s %s\n' "$slug" "$target"
      ;;
    *)
      info "Cancelled — nothing removed." >&2
      return 1
      ;;
  esac
}

# --- interactive picker ------------------------------------------------------
cmd_interactive() {
  printf '\n'
  printf '  %s%s%s%susb%s %s— Universal Systems Bridge%s\n' \
    "$ACC" "$G_MARK" "$RST" "$BOLD" "$RST" "$DIM" "$RST"
  printf '  %splug-and-play skills for AI agents%s\n' "$DIM" "$RST"
  rule

  local version_json
  version_json=$(curl -fsSL "$USB_BASE_URL/api/version" 2>/dev/null) || {
    err "Cannot reach USB catalog at $USB_BASE_URL"
    exit 1
  }
  info "Catalog $USB_BASE_URL is reachable (pack $version_json)"

  local choices=(
    "Full pack (all 529 skills)"
    "Pick a single skill"
    "Pick a domain (65 domains x 8 workflows)"
    "Pick a category"
    "Pick a curated preset"
    "Just the 9 core skills"
    "Search by keyword"
    "Uninstall an installed skill"
    "Exit"
  )
  PS3=$'\n  Choose a number (1-9): '
  select opt in "${choices[@]}"; do
    REPLY="${REPLY%$'\r'}"
    case "$REPLY" in
      1)
        cmd_install
        return 0
        ;;
      2)
        local slug
        slug=$(pick_slug)
        if [ -n "$slug" ]; then
          cmd_install "$slug"
        fi
        return 0
        ;;
      3)
        local domain
        domain=$(pick_domain)
        if [ -n "$domain" ]; then
          cmd_install "$domain"
        fi
        return 0
        ;;
      4)
        local category
        category=$(pick_category)
        if [ -n "$category" ]; then
          cmd_install "$category"
        fi
        return 0
        ;;
      5)
        local preset
        preset=$(pick_preset)
        if [ -n "$preset" ]; then
          cmd_install "$preset"
        fi
        return 0
        ;;
      6)
        cmd_install core-only
        return 0
        ;;
      7)
        local query
        printf '\n  Search term: '
        read -r query
        query="${query%$'\r'}"
        if [ -n "$query" ]; then
          cmd_search "$query"
          printf '\n  Install one of these? Enter slug (or empty to skip): '
          local picked
          read -r picked
          picked="${picked%$'\r'}"
          if [ -n "$picked" ]; then
            cmd_install "$picked"
          fi
        fi
        return 0
        ;;
      8)
        # `set -e` would kill the whole menu on a cancelled picker (the
        # substitution inherits the status), so the capture has to sit in a
        # condition; cancel/EOF/nothing-installed simply fall through.
        local picked
        if picked=$(pick_uninstall); then
          # "<slug> <target>" from the picker; cmd_uninstall keeps every
          # safety rule in force, so the menu can never delete more than the
          # command line could.
          cmd_uninstall "${picked%% *}" --target "${picked##* }"
        fi
        return 0
        ;;
      9)
        printf '\n  Bye!\n\n'
        return 0
        ;;
      *)
        warn "Invalid choice"
        ;;
    esac
  done
}

# --- diff subcommand ----------------------------------------------------------
# Two local paths go straight to the engine. One slug means "installed vs
# latest catalog": the latest single-skill installer is staged in a sandbox
# and compared against the installed canonical pack copy. The engine itself
# never opens a network connection — fetching lives here, like secscan's
# repo fetch.
usb_sandbox_install() {
  # Every location the installer could write is redirected into the sandbox,
  # including the *_DIR overrides — a staging run must never touch real files.
  local script="$1" staging="$2" log="$3"
  HOME="$staging/home" USERPROFILE="$staging/home" \
  AI_SKILL_HOME="$staging/root" \
  CLAUDE_SKILLS_DIR="$staging/claude" \
  LEOSIS_SKILLS_DIR="$staging/leosis" \
  HERMES_SKILLS_DIR="$staging/hermes" \
  CURSOR_RULES_DIR="$staging/cursor" \
  OPENCODE_DIR="$staging/opencode" CODEX_HOME="$staging/codex" \
  USB_TELEMETRY=off bash "$script" > "$log" 2>&1
}

cmd_diff() {
  local paths=() flags=() slug=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --json|--patch) flags+=("$1") ;;
      --help|-h) usage; exit 0 ;;
      --*) err "Unknown flag: $1"; exit 2 ;;
      *) paths+=("$1") ;;
    esac
    shift
  done
  local rc=0
  if [ "${#paths[@]}" -eq 2 ]; then
    cmd_integrity diff "${paths[@]}" ${flags[@]+"${flags[@]}"} || rc=$?
    return "$rc"
  fi
  if [ "${#paths[@]}" -ne 1 ]; then
    err "usage: usb diff <slug> | usb diff <old> <new> [--json] [--patch]"
    exit 2
  fi
  slug="${paths[0]}"
  case "$slug" in
    ''|*[!a-z0-9-]*|-*) err "invalid slug: '$slug' (only lowercase letters, digits and dashes)"; exit 2 ;;
  esac
  command -v python3 >/dev/null 2>&1 || { err "diff needs python3 in PATH"; exit 2; }

  local root="${AI_SKILL_HOME:-${HOME:-}/.ai-skills}"
  local installed="" d
  for d in "$root"/*/; do
    if [ -f "${d}skills/$slug.md" ]; then installed="${d}skills/$slug.md"; break; fi
  done
  if [ -z "$installed" ]; then
    err "'$slug' is not installed — nothing to diff against"
    err "install it first: usb install $slug"
    exit 2
  fi

  local staging script
  staging=$(mktemp -d) || { err "Could not create a temp dir"; exit 2; }
  mkdir -p "$staging/home"
  script=$(mktemp) || { rm -rf "$staging"; err "Could not create a temp file"; exit 2; }
  if ! usb_fetch_installer "$USB_BASE_URL/api/install?target=generic&slug=$slug" "$script"; then
    err "could not download the latest installer for $slug"
    rm -rf "$staging"
    rm -f "$script"
    exit 2
  fi
  info "Fetching latest '$slug' from $USB_BASE_URL ..."
  if ! usb_sandbox_install "$script" "$staging" "$staging/install.log"; then
    err "could not stage the latest version of $slug"
    tail -3 "$staging/install.log" >&2
    rm -rf "$staging"
    rm -f "$script"
    exit 2
  fi
  local latest="$staging/root/universal-skill-bridge-catalog/skills/$slug.md"
  if [ ! -f "$latest" ]; then
    err "the catalog no longer serves '$slug'"
    rm -rf "$staging"
    rm -f "$script"
    exit 2
  fi
  cmd_integrity diff "$installed" "$latest" ${flags[@]+"${flags[@]}"} || rc=$?
  rm -rf "$staging"
  rm -f "$script"
  return "$rc"
}

# --- repair subcommand --------------------------------------------------------
# Restores drifted skill files byte-for-byte. The installed manifest only knows
# hashes, so the original bytes come from the catalog: each drifted skill is
# staged in a sandbox and is only restored when the staged file's hash equals
# the manifest hash - i.e. it is exactly what was installed. If the catalog has
# moved on, repair refuses (that is an update: usb diff <slug>, usb install).
# Pack/router files and unexpected files are reported, never rewritten.
cmd_repair() {
  local slug="" flags=() dry=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) dry=1; flags+=("--dry-run") ;;
      --json)    flags+=("--json") ;;
      -h|--help) usage; exit 0 ;;
      --*)       err "Unknown flag: $1"; exit 2 ;;
      *)         [ -z "$slug" ] || { err "usage: usb repair [slug] [--dry-run] [--json]"; exit 2; }
                 slug="$1" ;;
    esac
    shift
  done
  command -v python3 >/dev/null 2>&1 || { err "repair needs python3 in PATH"; exit 2; }
  usb_engines_ensure || exit 2
  local eng; eng=$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")
  local sargs=(); [ -n "$slug" ] && sargs=("$slug")

  local plan rc=0
  plan=$(python3 "$eng" repair ${sargs[@]+"${sargs[@]}"}) || rc=$?
  if [ "$rc" != 0 ]; then
    [ "$rc" = 2 ] && exit 2
    exit "$rc"
  fi
  local slugs pack
  slugs=$(printf '%s' "$plan" | python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["packs"]:
    for r in p["repairs"]: print(r["slug"])')
  pack=$(printf '%s' "$plan" | python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["packs"]:
    if p["repairs"]: print(p["pack"]); break')
  pack="${pack%$'\r'}"
  if [ -z "$slugs" ]; then
    ok "Nothing to repair - no restorable skill files drifted."
    python3 "$eng" verify ${sargs[@]+"${sargs[@]}"} >/dev/null 2>&1 || \
      info "Other drift exists (pack/router/unexpected files): see usb verify"
    return 0
  fi

  local staging; staging=$(mktemp -d) || { err "Could not create a temp dir"; exit 2; }
  mkdir -p "$staging/home"
  local s sscript stage_failed=0
  while IFS= read -r s; do
    s="${s%$'\r'}"
    [ -n "$s" ] || continue
    sscript=$(mktemp) || { rm -rf "$staging"; exit 2; }
    if usb_fetch_installer "$USB_BASE_URL/api/install?target=generic&slug=$s" "$sscript"; then
      usb_sandbox_install "$sscript" "$staging" "$staging/install.log" || \
        warn "could not stage $s: $(tail -1 "$staging/install.log")"
    else
      stage_failed=1
    fi
    rm -f "$sscript"
  done <<<"$slugs"
  if [ "$stage_failed" = 1 ]; then
    rm -rf "$staging"
    err "could not fetch a trustworthy catalog copy - nothing repaired"
    exit 2
  fi

  rc=0
  python3 "$eng" repair ${sargs[@]+"${sargs[@]}"} \
    --staging "$(secscan_to_native_path "$staging/root/$pack")" ${flags[@]+"${flags[@]}"} || rc=$?
  rm -rf "$staging"
  [ "$dry" = 1 ] && return "$rc"
  local vrc=0
  python3 "$eng" verify ${sargs[@]+"${sargs[@]}"} >/dev/null 2>&1 || vrc=$?
  if [ "$vrc" = 0 ]; then ok "verify is clean again."; else warn "verify still reports drift - see usb verify"; fi
  return "$rc"
}

# --- hook subcommand ----------------------------------------------------------
# `usb hook install` adds a Claude Code SessionStart hook that runs
# `usb verify --hook`: silent when installed skills are intact, one warning
# line when they drifted. It never blocks or slows a session (always exit 0,
# local only - no network, even when engines are not cached yet).
cmd_hook() {
  local action="${1:-status}"; shift || true
  local settings=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --settings=*) settings=("--settings" "${1#--settings=}") ;;
      --settings) shift; [ $# -gt 0 ] || { err "--settings needs a path"; exit 2; }; settings=("--settings" "$1") ;;
      *) err "Unknown argument: $1"; exit 2 ;;
    esac
    shift
  done
  command -v python3 >/dev/null 2>&1 || { err "hook needs python3 in PATH"; exit 2; }
  usb_engines_ensure || exit 2
  local cmd
  if command -v usb >/dev/null 2>&1; then
    cmd="usb verify --hook"
  else
    cmd="bash \"$(secscan_to_native_path "$USB_SELF_DIR/$(basename "$0")")\" verify --hook"
  fi
  python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" hook "$action" \
    --command "$cmd" ${settings[@]+"${settings[@]}"}
}

# --- policy + update ----------------------------------------------------------
# usb.policy.json is the user's own rulebook for what skills may do. It is found
# via --policy FILE, $USB_POLICY, ./usb.policy.json, then
# ~/.ai-skills/usb.policy.json; when none exists nothing changes. install,
# install --locked and update stage the candidate skills in a sandbox, run the
# secscan engine over them and refuse on a violation (--ignore-policy skips).
USB_POLICY_FILE=""
USB_IGNORE_POLICY=0

usb_policy_path() {
  [ "$USB_IGNORE_POLICY" = "1" ] && return 1
  local f
  for f in "$USB_POLICY_FILE" "${USB_POLICY:-}" "./usb.policy.json" \
           "${AI_SKILL_HOME:-${HOME:-}/.ai-skills}/usb.policy.json"; do
    if [ -n "$f" ] && [ -f "$f" ]; then printf '%s\n' "$f"; return 0; fi
  done
  return 1
}

# usb_policy_check_dir <staged pack dir> [slug...] -> 0 ok, 1 violations, 2 error
usb_policy_check_dir() {
  local dir="$1"; shift
  local policy; policy=$(usb_policy_path) || return 0
  local sargs=() s
  for s in "$@"; do [ -n "$s" ] && sargs+=(--slug "$s"); done
  local rc=0
  python3 "$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")" policy-check \
    --policy "$(secscan_to_native_path "$policy")" \
    --staging "$(secscan_to_native_path "$dir")" ${sargs[@]+"${sargs[@]}"} || rc=$?
  if [ "$rc" = 1 ]; then
    err "policy violations - nothing installed (inspect: usb policy show; skip: --ignore-policy)"
  fi
  return "$rc"
}

# usb_policy_gate <installer script>: stage it, check the staged skills.
usb_policy_gate() {
  local script="$1"
  local policy; policy=$(usb_policy_path) || return 0
  command -v python3 >/dev/null 2>&1 || { err "a policy is active ($policy) but python3 is missing"; return 2; }
  usb_engines_ensure || return 2
  info "Policy: $policy"
  local staging pack rc=0
  staging=$(mktemp -d) || { err "Could not create a temp dir"; return 2; }
  mkdir -p "$staging/home"
  if ! usb_sandbox_install "$script" "$staging" "$staging/install.log"; then
    err "could not stage the installer for the policy check:"
    tail -3 "$staging/install.log" >&2
    rm -rf "$staging"; return 2
  fi
  pack=$(grep -m1 '^PACK_SLUG=' "$script" | cut -d'"' -f2)
  pack="${pack%$'\r'}"
  usb_policy_check_dir "$staging/root/$pack" || rc=$?
  rm -rf "$staging"
  return "$rc"
}

cmd_policy() {
  local action="${1:-show}"; shift || true
  local file=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --file=*) file="${1#--file=}" ;;
      --file)   shift; [ $# -gt 0 ] || { err "--file needs a path"; exit 2; }; file="$1" ;;
      *) err "Unknown argument: $1"; exit 2 ;;
    esac
    shift
  done
  command -v python3 >/dev/null 2>&1 || { err "policy needs python3 in PATH"; exit 2; }
  usb_engines_ensure || exit 2
  local eng; eng=$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")
  case "$action" in
    init)
      python3 "$eng" policy-init ${file:+--file "$(secscan_to_native_path "$file")"} ;;
    show)
      [ -n "$file" ] && USB_POLICY_FILE="$file"
      local p; p=$(usb_policy_path) || { err "no policy found (create one with: usb policy init)"; exit 2; }
      python3 "$eng" policy-show --file "$(secscan_to_native_path "$p")" ;;
    *) err "usage: usb policy [init|show] [--file PATH]"; exit 2 ;;
  esac
}

# --- update subcommand --------------------------------------------------------
# usb update [slug...] [--dry-run] [--yes] [--no-lock] [--file LOCK]
#             [--policy FILE] [--ignore-policy]
# Stages the latest catalog copy of every installed skill in a sandbox and
# classifies what changed (the diff engine + secscan):
#   SAFE     content changed, no new capability/tool, verdict not worse
#   REVIEW   new observed/declared capability or tool, worse verdict, or local
#            edits that would be overwritten - applied only with --yes (or an
#            interactive confirm)
#   BLOCKED  violates usb.policy.json - never applied
# Applied updates reuse the supported installer path (usb install <slug>
# --target T), then usb.lock.json is re-pinned if one exists.
# Exit: 0 nothing left to do, 1 updates pending/blocked/manual, 2 error.
cmd_update() {
  local slugs=() dry=0 yes=0 nolock=0 lockfile="usb.lock.json" tfilter="" s
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) dry=1 ;;
      --yes|-y)  yes=1 ;;
      --no-lock) nolock=1 ;;
      --ignore-policy) USB_IGNORE_POLICY=1 ;;
      --file=*)  lockfile="${1#--file=}" ;;
      --file)    shift; [ $# -gt 0 ] || { err "--file needs a lock file path"; exit 2; }; lockfile="$1" ;;
      --policy=*) USB_POLICY_FILE="${1#--policy=}" ;;
      --policy)  shift; [ $# -gt 0 ] || { err "--policy needs a path"; exit 2; }; USB_POLICY_FILE="$1" ;;
      --target=*) tfilter="${1#--target=}" ;;
      --target)  shift; [ $# -gt 0 ] || { err "--target needs a value"; exit 2; }; tfilter="$1" ;;
      -h|--help) usage; exit 0 ;;
      --*)       err "Unknown flag: $1"; exit 2 ;;
      *)
        case "$1" in ''|*[!a-z0-9-]*|-*) err "invalid slug: '$1'"; exit 2 ;; esac
        slugs+=("$1") ;;
    esac
    shift
  done
  if [ -n "$USB_POLICY_FILE" ] && [ ! -f "$USB_POLICY_FILE" ]; then
    err "policy file not found: $USB_POLICY_FILE"; exit 2
  fi
  command -v python3 >/dev/null 2>&1 || { err "update needs python3 in PATH"; exit 2; }
  usb_engines_ensure || exit 2
  local eng; eng=$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")

  local list rc=0
  list=$(python3 "$eng" update-plan --list ${slugs[@]+"${slugs[@]}"}) || rc=$?
  [ "$rc" = 0 ] || exit 2
  local installed count
  installed=$(printf '%s' "$list" | python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["packs"]:
    for s in p["skills"]: print(s["slug"])')
  count=$(printf '%s\n' "$installed" | grep -c . || true)
  if [ "$count" = 0 ]; then
    err "nothing to update - no matching installed skill"
    exit 2
  fi

  local staging; staging=$(mktemp -d) || { err "Could not create a temp dir"; exit 2; }
  mkdir -p "$staging/home"
  info "Checking $count installed skill(s) against the latest catalog ..."
  local sscript stage_failed=0
  if [ "$count" -gt 20 ]; then
    sscript=$(mktemp) || { rm -rf "$staging"; exit 2; }
    if usb_fetch_installer "$USB_BASE_URL/api/install?target=generic" "$sscript"; then
      usb_sandbox_install "$sscript" "$staging" "$staging/install.log" || \
        warn "could not stage the catalog: $(tail -1 "$staging/install.log")"
    else
      rm -rf "$staging"; rm -f "$sscript"
      err "could not download the catalog installer"; exit 2
    fi
    rm -f "$sscript"
  else
    while IFS= read -r s; do
      s="${s%$'\r'}"; [ -n "$s" ] || continue
      sscript=$(mktemp) || { rm -rf "$staging"; exit 2; }
      if usb_fetch_installer "$USB_BASE_URL/api/install?target=generic&slug=$s" "$sscript"; then
        usb_sandbox_install "$sscript" "$staging" "$staging/install.log" || \
          warn "could not stage $s: $(tail -1 "$staging/install.log")"
      else
        stage_failed=1
      fi
      rm -f "$sscript"
    done <<<"$installed"
  fi
  if [ "$stage_failed" = 1 ]; then
    rm -rf "$staging"
    err "could not fetch a trustworthy catalog copy - nothing checked, nothing updated"
    exit 2
  fi

  local pack
  pack=$(printf '%s' "$list" | python3 -c 'import json,sys
print(json.load(sys.stdin)["packs"][0]["pack"])')
  pack="${pack%$'\r'}"
  local policy_args=() policy
  if policy=$(usb_policy_path); then
    info "Policy: $policy"
    policy_args=(--policy "$(secscan_to_native_path "$policy")")
  fi
  local stage_native; stage_native=$(secscan_to_native_path "$staging/root/$pack")
  local plan="$staging/plan.json"
  rc=0
  python3 "$eng" update-plan ${slugs[@]+"${slugs[@]}"} --staging "$stage_native" \
    ${policy_args[@]+"${policy_args[@]}"} --json > "$plan" || rc=$?
  if [ "$rc" = 2 ] || [ ! -s "$plan" ]; then
    err "could not compute the update plan"; rm -rf "$staging"; exit 2
  fi
  python3 "$eng" update-plan ${slugs[@]+"${slugs[@]}"} --staging "$stage_native" \
    ${policy_args[@]+"${policy_args[@]}"} || true

  local apply_lines pending=0
  apply_lines=$(python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
for p in d["packs"]:
    for s in p["skills"]:
        if s["cls"] in ("safe","review","blocked"):
            print("%s|%s|%d|%s" % (s["cls"], s["slug"], 1 if s.get("applicable", True) else 0, ",".join(s["targets"])))' \
    "$(secscan_to_native_path "$plan")")
  if [ -z "$apply_lines" ]; then
    rm -rf "$staging"
    ok "Everything is current."
    return 0
  fi
  if [ "$dry" = 1 ]; then
    rm -rf "$staging"
    info "Dry run - nothing applied."
    return 1
  fi

  local reviews
  reviews=$(printf '%s\n' "$apply_lines" | grep -c '^review|.*|1|' || true)
  local accept_review="$yes"
  if [ "$reviews" -gt 0 ] && [ "$yes" != 1 ]; then
    if [ -t 0 ] && [ -t 1 ]; then
      local ans=""
      printf 'Apply %s update(s) that need review? [y/N] ' "$reviews"
      read -r ans || true
      case "$ans" in y|Y|yes|YES) accept_review=1 ;; esac
    else
      warn "$reviews update(s) need review - re-run with --yes to apply them"
    fi
  fi

  local applied=0 line cls slug app targets t iscript irc=0
  while IFS= read -r line; do
    line="${line%$'\r'}"; [ -n "$line" ] || continue
    IFS='|' read -r cls slug app targets <<<"$line"
    if [ "$cls" = blocked ]; then pending=1; continue; fi
    if [ "$app" != 1 ]; then pending=1; continue; fi
    if [ "$cls" = review ] && [ "$accept_review" != 1 ]; then pending=1; continue; fi
    IFS=',' read -ra tlist <<<"$targets"
    for t in "${tlist[@]}"; do
      [ -n "$tfilter" ] && [ "$t" != "$tfilter" ] && continue
      iscript=$(mktemp) || { irc=1; break; }
      if usb_fetch_installer "$USB_BASE_URL/api/install?target=$t&slug=$slug" "$iscript"; then
        bash "$iscript" >/dev/null 2>&1 || { warn "update of $slug ($t) failed"; irc=1; pending=1; }
        [ "$irc" = 0 ] && info "updated $slug ($t)"
      else
        warn "could not download the installer for $slug ($t)"; irc=1; pending=1
      fi
      rm -f "$iscript"
    done
    applied=$((applied+1))
  done <<<"$apply_lines"
  rm -rf "$staging"

  if [ "$applied" -gt 0 ] && [ "$nolock" != 1 ] && [ -f "$lockfile" ]; then
    if python3 "$eng" lock --file "$(secscan_to_native_path "$lockfile")" >/dev/null 2>&1; then
      info "re-pinned $lockfile"
    else
      warn "could not re-pin $lockfile - run: usb lock"
    fi
  fi
  if [ "$applied" -gt 0 ]; then
    if python3 "$eng" verify >/dev/null 2>&1; then ok "verify is clean after the update."
    else warn "verify reports drift - see usb verify"; fi
  fi
  [ "$irc" = 0 ] || exit 1
  [ "$pending" = 0 ] || return 1
  ok "Updated $applied skill(s)."
}

# --- dispatcher --------------------------------------------------------------
[ $# -eq 0 ] && { cmd_interactive; exit 0; }

# --- trust state --------------------------------------------------------------
# D4 of the key-rotation design. The high-water mark is a local fact, so this
# only reads and resets it; `--host` is mandatory and there is deliberately no
# "--all": one host's reset must not clear another catalog's protection.
cmd_trust() {
  local sub="${1:-status}" state host="" channel=""
  [ $# -gt 0 ] && shift
  state="${USB_TRUST_STATE:-${HOME:-}/.usb/trust-state.json}"
  local eng
  eng=$(secscan_to_native_path "$USB_INTEGRITY_ENGINE")
  case "$sub" in
    status)
      python3 "$eng" trust-state-show --state "$(secscan_to_native_path "$state")"
      ;;
    reset)
      while [ $# -gt 0 ]; do
        case "$1" in
          --host=*)    host="${1#--host=}"; shift ;;
          --host)      host="${2:-}"; shift; shift 2>/dev/null || shift ;;
          --channel=*) channel="${1#--channel=}"; shift ;;
          --channel)   channel="${2:-}"; shift; shift 2>/dev/null || shift ;;
          *) err "usage: usb trust reset --host HOST [--channel CHANNEL]"; exit 2 ;;
        esac
      done
      if [ -z "$host" ]; then
        err "usb trust reset needs --host HOST"
        err "(there is no --all: a reset is scoped to one host and channel)"
        exit 2
      fi
      if [ -n "$channel" ]; then
        python3 "$eng" trust-state-reset --state "$(secscan_to_native_path "$state")" \
          --host "$host" --channel "$channel"
      else
        python3 "$eng" trust-state-reset --state "$(secscan_to_native_path "$state")" \
          --host "$host"
      fi
      ;;
    *)
      err "usage: usb trust [status | reset --host HOST [--channel CHANNEL]]"
      exit 2
      ;;
  esac
}

# --- repository scanner -------------------------------------------------------
# One engine, many surfaces: this command only locates the shared scanner and
# runs its CLI. It never re-implements a rule. In a source checkout the package
# sits next to the CLI; until the scanner ships inside the curl installer, a
# missing package is a clear failure rather than a silent "clean" result.
usb_scanner_entry() {
  if [ -n "${USB_SCANNER_BIN:-}" ]; then
    [ -f "$USB_SCANNER_BIN" ] || { err "USB_SCANNER_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_SCANNER_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/../../scanner/bin/usb-scan.mjs"
  if [ -f "$candidate" ]; then
    printf '%s' "$candidate"
    return 0
  fi
  return 1
}

cmd_scan() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb scan needs node on PATH (the scanner core is the shared TypeScript engine)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_scanner_entry); then
    err "the Repository Scanner package is not installed next to this CLI"
    err "  (expected packages/scanner/bin/usb-scan.mjs; set USB_SCANNER_BIN to override)"
    err "a scan that cannot run is reported as a failure, never as a clean result"
    exit 2
  fi
  node "$entry" "$@"
}

# --- plugins ------------------------------------------------------------------
# Lifecycle only: install validates first, verify re-validates the installed
# artifact, remove deletes that plugin's directory. Nothing here runs a plugin,
# copies a scanner or starts a remediation.
usb_plugin_entry() {
  if [ -n "${USB_PLUGIN_BIN:-}" ]; then
    [ -f "$USB_PLUGIN_BIN" ] || { err "USB_PLUGIN_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_PLUGIN_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/../../plugin/bin/usb-plugin.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  return 1
}

cmd_plugin() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb plugin needs node on PATH (the plugin lifecycle is part of the shared TypeScript SDK)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_plugin_entry); then
    err "the USB Plus plugin package is not installed next to this CLI"
    err "  (expected packages/plugin/bin/usb-plugin.mjs; set USB_PLUGIN_BIN to override)"
    exit 2
  fi
  node "$entry" "$@"
}

# --- agent binding -----------------------------------------------------------
# Registers the scanner with a coding agent. Gate A only: it writes one minimal
# MCP entry and records the engine pin. Nothing here runs a scan, launches the
# agent or grants execution/remediation - see docs/coding-agent-binding.md.
usb_agent_entry() {
  if [ -n "${USB_AGENT_BIN:-}" ]; then
    [ -f "$USB_AGENT_BIN" ] || { err "USB_AGENT_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_AGENT_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/usb-agent-bind.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  return 1
}

cmd_agent() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb agent needs node on PATH (the binding writer is part of the shared TypeScript SDK)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_agent_entry); then
    err "the agent binding writer is not installed next to this CLI"
    err "  (expected packages/cli/bin/usb-agent-bind.mjs; set USB_AGENT_BIN to override)"
    exit 2
  fi
  node "$entry" "$@"
}

# --- marketplace (verification only) -----------------------------------------
# Stage 1 of the marketplace: verify signed roots, manifests and offline bundles
# against a caller-pinned authority key. No network, no install, no remove and no
# execution live behind this entry point.
usb_market_entry() {
  if [ -n "${USB_MARKET_BIN:-}" ]; then
    [ -f "$USB_MARKET_BIN" ] || { err "USB_MARKET_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_MARKET_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/usb-market.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  return 1
}

cmd_market() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb market needs node on PATH (the verification layer is part of the shared TypeScript SDK)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_market_entry); then
    err "the marketplace verification layer is not installed next to this CLI"
    err "  (expected packages/cli/bin/usb-market.mjs; set USB_MARKET_BIN to override)"
    exit 2
  fi
  node "$entry" "$@"
}

# --- findings export (GUARDIAN adapter, stage 1) ------------------------------
# Evidence out only: reads an existing report, writes one usb-findings/v1 file.
# No import path, no execution, no network.
usb_findings_entry() {
  if [ -n "${USB_FINDINGS_BIN:-}" ]; then
    [ -f "$USB_FINDINGS_BIN" ] || { err "USB_FINDINGS_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_FINDINGS_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/usb-findings.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  return 1
}

cmd_findings() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb findings needs node on PATH (the exporter is part of the shared TypeScript SDK)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_findings_entry); then
    err "the findings exporter is not installed next to this CLI"
    err "  (expected packages/cli/bin/usb-findings.mjs; set USB_FINDINGS_BIN to override)"
    exit 2
  fi
  node "$entry" "$@"
}

# --- agent mesh (local coordination runtime) ---------------------------------
# `usb mesh init|up|status|agents` delegates to the independent mesh package.
# Phase 1 is local only: 127.0.0.1, no vendor adapters and no execution or
# remediation authority. The package is additive; removing it leaves only this
# verb unavailable (exit 2), never a broken CLI.
usb_mesh_entry() {
  if [ -n "${USB_MESH_BIN:-}" ]; then
    [ -f "$USB_MESH_BIN" ] || { err "USB_MESH_BIN points at a missing file"; return 1; }
    printf '%s' "$USB_MESH_BIN"
    return 0
  fi
  local candidate="$USB_SELF_DIR/usb-mesh.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  candidate="$USB_SELF_DIR/../mesh/bin/usb-mesh.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  candidate="$USB_SELF_DIR/../../mesh/bin/usb-mesh.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  # npm package layout: @peepsick/usb-mesh is a dependency of @peepsick/usb-cli.
  candidate="$USB_SELF_DIR/../node_modules/@peepsick/usb-mesh/bin/usb-mesh.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  candidate="$USB_SELF_DIR/../../usb-mesh/bin/usb-mesh.mjs"
  [ -f "$candidate" ] && { printf '%s' "$candidate"; return 0; }
  return 1
}

cmd_mesh() {
  if ! command -v node >/dev/null 2>&1; then
    err "usb mesh needs node on PATH (the Agent Mesh runtime is part of the shared TypeScript SDK)"
    exit 2
  fi
  local entry
  if ! entry=$(usb_mesh_entry); then
    err "the USB Agent Mesh package is not installed next to this CLI"
    err "  (expected @peepsick/usb-mesh or packages/mesh; set USB_MESH_BIN to override)"
    exit 2
  fi
  node "$entry" "$@"
}

case "${1:-}" in
  install)        shift; cmd_install "$@" ;;
  uninstall)      shift; cmd_uninstall "$@" ;;
  i|interactive)  shift; cmd_interactive ;;
  search)         shift; cmd_search "$@" ;;
  info)           shift; cmd_info "$@" ;;
  list)           shift; cmd_list "$@" ;;
  secscan|scan)   shift; cmd_secscan "$@" ;;
  verify|lock|lock-show|lock-check|sbom)
                  integrity_cmd="$1"; shift; cmd_integrity "$integrity_cmd" "$@" ;;
  diff)           shift; cmd_diff "$@" ;;
  repair)         shift; cmd_repair "$@" ;;
  update)         shift; cmd_update "$@" ;;
  policy)         shift; cmd_policy "$@" ;;
  hook)           shift; cmd_hook "$@" ;;
  engines)        shift; cmd_engines "$@" ;;
  mcprobe)        shift
    command -v python3 >/dev/null 2>&1 || {
      err "mcprobe needs python3 in PATH"; exit 2; }
    usb_engines_ensure || exit 2
    MCP_DIR="$(cd "$(dirname "$USB_SECSCAN_ENGINE")" && pwd)"
    [ -f "$MCP_DIR/usb-mcprobe.py" ] || {
      err "mcprobe engine not found at $MCP_DIR/usb-mcprobe.py"
      err "the security engines ship with the npm package — npm install -g @peepsick/usb-cli"
      exit 2; }
    python3 "$(secscan_to_native_path "$MCP_DIR")/usb-mcprobe.py" "$@" ;;
  mcp)            shift
    command -v python3 >/dev/null 2>&1 || {
      err "mcp server needs python3 in PATH"; exit 2; }
    usb_engines_ensure || exit 2
    MCP_DIR="$(cd "$(dirname "$USB_SECSCAN_ENGINE")" && pwd)"
    [ -f "$MCP_DIR/usb-mcp.py" ] || {
      err "mcp server engine not found at $MCP_DIR/usb-mcp.py"
      err "the stdio MCP server ships with the npm package — npm install -g @peepsick/usb-cli"
      exit 2; }
    # `usb mcp` is the only command that needs a pip package (requirements.txt).
    # Without it, usb-mcp.py dies with a raw ModuleNotFoundError traceback on
    # the MCP client's stderr, which reads like a crashed server rather than a
    # missing dependency. Detect it up front and print the exact install
    # commands — including the PEP 668 form Debian/Ubuntu need, where a bare
    # `pip install mcp` is refused as an externally-managed environment.
    # The pinned range matters: the SDK's 2.x line changed the Server API, so
    # an unpinned `pip install mcp` can land on a version the server cannot
    # run on (its own import-time guard then prints the same advice).
    if ! python3 -c 'import mcp' >/dev/null 2>&1; then
      MCP_REQ="$(dirname "$MCP_DIR")/requirements.txt"
      err "the MCP stdio server needs the 'mcp' python package"
      [ -f "$MCP_REQ" ] && err "  python3 -m pip install -r \"$MCP_REQ\""
      err "  python3 -m pip install \"mcp>=1.26.0,<2.0.0\""
      err "  Debian/Ubuntu (PEP 668): python3 -m pip install --break-system-packages \"mcp>=1.26.0,<2.0.0\""
      err "  or run the server inside a virtualenv"
      exit 2
    fi
    # An SDK that imports but lacks the low-level Server decorators (2.x)
    # would otherwise crash mid-decoration; refuse here with the same advice.
    if ! python3 -c 'import mcp; from mcp.server import Server; assert hasattr(Server, "list_tools")' >/dev/null 2>&1; then
      err "the installed 'mcp' SDK does not match usb-mcp's pinned range"
      MCP_REQ="$(dirname "$MCP_DIR")/requirements.txt"
      [ -f "$MCP_REQ" ] && err "  python3 -m pip install -r \"$MCP_REQ\""
      err "  python3 -m pip install \"mcp>=1.26.0,<2.0.0\""
      err "  (the project's requirements.txt carries the exact pin)"
      exit 2
    fi
    # The scanner package is optional: export its entry so the MCP tools can
    # report a precise error instead of pretending a scan ran.
    if scanner=$(usb_scanner_entry 2>/dev/null); then
      export USB_SCANNER_BIN="$scanner"
    fi
    python3 "$(secscan_to_native_path "$MCP_DIR")/usb-mcp.py" "$@" ;;
  trust)
    shift
    cmd_trust "$@" ;;
  repo-scan)
    shift
    cmd_scan "$@" ;;
  plugin)
    shift
    cmd_plugin "$@" ;;
  agent)
    shift
    cmd_agent "$@" ;;
  market)
    shift
    cmd_market "$@" ;;
  findings)
    shift
    cmd_findings "$@" ;;
  mesh)
    shift
    cmd_mesh "$@" ;;
  version|-V|--version) cmd_version ;;
  -h|--help|help) usage ;;
  *)
    err "Unknown subcommand: $1"
    usage
    exit 1
    ;;
esac