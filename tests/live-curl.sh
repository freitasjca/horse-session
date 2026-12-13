#!/usr/bin/env bash
# ===========================================================================
#  live-curl.sh — horse-session live transport gate  (CrossSocket / FPC)
#  Builds HorseSessionDemo.lpr against CrossSocket, starts it, fires eleven
#  curl probes covering JWT auth, role enforcement, and API-key auth, then
#  runs a 20-request concurrency smoke.
#
#  Usage:
#    tests/live-curl.sh
#    HORSE_DIR=... DCS_DIR=... CS_PROVIDER_DIR=... tests/live-curl.sh
#
#  Environment (all optional):
#    FPC              compiler binary          default /usr/local/fpc-trunk/bin/fpc
#    HORSE_DIR        Horse checkout           default <repos>/horse
#    DCS_DIR          Delphi-Cross-Socket      default <repos>/Delphi-Cross-Socket
#    CS_PROVIDER_DIR  horse-provider-cs        default <repos>/horse-provider-crosssocket
#    LAZARUS_DIR      Lazarus source tree      used to find LazUtils/Masks
#    PORT             listen port              default 19098
#    OUT              temp dir for build artefacts
#
#  Exit codes:
#    0  gate passed
#    1  gate failed (probe mismatch, build error, server crash)
#    2  skipped (prerequisite missing — not a failure)
#
#  Build requirements (from Delphi-Cross-Socket/BUILDING-FPC.md):
#    * FPC 3.3.1 trunk — zLib.inc uses {$MODESWITCH FUNCTIONREFERENCES} absent in 3.2.2
#    * LazUtils source for Utils.IOUtils' Masks dependency
#    * -Fi$DCS_DIR for zLib.inc (lives at DCS root, not under Net/)
#    * -Sc for C-style assignment operators in lazutf8.pas
# ===========================================================================
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/.." && pwd)
REPOS=$(dirname "$REPO_ROOT")

FPC=${FPC:-/usr/local/fpc-trunk/bin/fpc}
HORSE_DIR=${HORSE_DIR:-$REPOS/horse}
DCS_DIR=${DCS_DIR:-$REPOS/Delphi-Cross-Socket}
CS_PROVIDER_DIR=${CS_PROVIDER_DIR:-$REPOS/horse-provider-crosssocket}
PORT=${PORT:-19098}
OUT=${OUT:-$(mktemp -d /tmp/horse-session-live.XXXXXX)}
PROGRAM="$HERE/HorseSessionDemo.lpr"

TEST_API_KEY='test-api-key-service'

PASSES=0
FAILS=0

# ── helpers ───────────────────────────────────────────────────────────────────
fail() {
  echo
  echo "--- server log ---"
  cat "$OUT/server.log" 2>/dev/null
  echo
  echo " LIVE GATE FAILED — $1"
  echo " (artifacts: $OUT)"
  exit 1
}
skip() { echo " SKIP — $1"; exit 2; }

# probe <label> <want-status> <want-body-substr> [curl-args...] <URL>
# Updates PASSES / FAILS in the caller's scope.
probe() {
  local label="$1" want_status="$2" want_body="$3"
  shift 3
  local body_file="$OUT/probe-${label}.txt"
  local actual_status actual_body ok=1
  actual_status=$(curl -s -S -w '%{http_code}' -o "$body_file" "$@" 2>/dev/null | tr -d '\r')
  actual_body=$(cat "$body_file" 2>/dev/null | tr -d '\r')
  if [ "$actual_status" != "$want_status" ]; then
    echo "  FAIL $label — HTTP $actual_status (want $want_status)  body: $actual_body"
    ok=0
  elif ! printf '%s' "$actual_body" | grep -qF "$want_body"; then
    echo "  FAIL $label — body '$actual_body' does not contain '$want_body'"
    ok=0
  else
    echo "  PASS $label"
  fi
  if [ "$ok" -eq 1 ]; then PASSES=$((PASSES+1)); else FAILS=$((FAILS+1)); fi
}

# check_jwt_format <label> <token-string>
# A valid JWT has exactly 2 dots (3 base64url segments).
check_jwt_format() {
  local label="$1" token="$2"
  local dots
  dots=$(printf '%s' "$token" | tr -cd '.' | wc -c)
  if [ "$dots" -eq 2 ]; then
    echo "  PASS $label (JWT: ${#token} chars)"
    PASSES=$((PASSES+1))
  else
    echo "  FAIL $label — not a 3-segment JWT: '${token:0:60}'"
    FAILS=$((FAILS+1))
  fi
}

# ── prerequisite checks ───────────────────────────────────────────────────────
[ -x "$FPC" ]                                 || skip "no compiler at $FPC (set FPC= to trunk; 3.2.2 cannot compile DCS)"
[ -f "$HORSE_DIR/src/Horse.pas" ]             || skip "no Horse at $HORSE_DIR (set HORSE_DIR=)"
[ -d "$DCS_DIR/Net" ]                         || skip "no CrossSocket at $DCS_DIR (set DCS_DIR=)"
[ -d "$CS_PROVIDER_DIR/src" ]                 || skip "no CS provider at $CS_PROVIDER_DIR (set CS_PROVIDER_DIR=)"
[ -f "$REPO_ROOT/src/Horse.Session.Jwt.pas" ] || skip "no horse-session src at $REPO_ROOT/src"
[ -f "$PROGRAM" ]                             || fail "no demo program at $PROGRAM"
command -v curl >/dev/null 2>&1               || skip "curl not installed"

# ── derive RTL path ───────────────────────────────────────────────────────────
FPC_VER=$("$FPC" -iV)
FPC_TARGET="$("$FPC" -iTP)-$("$FPC" -iTO)"
FPC_UNITS=""
for c in \
  "$(dirname "$(dirname "$FPC")")/lib/fpc/$FPC_VER/units/$FPC_TARGET" \
  "/usr/local/fpc-trunk/lib/fpc/$FPC_VER/units/$FPC_TARGET" \
  "/usr/lib/x86_64-linux-gnu/fpc/$FPC_VER/units/$FPC_TARGET" \
  "/usr/lib/fpc/$FPC_VER/units/$FPC_TARGET"; do
  if [ -f "$c/rtl/system.ppu" ]; then FPC_UNITS="$c"; break; fi
done
[ -n "$FPC_UNITS" ] || skip "no RTL for fpc $FPC_VER ($FPC_TARGET) — set FPC_UNITS="

# ── LazUtils for DCS Utils.IOUtils (Masks dependency) ────────────────────────
MASKS_DIR=""
if [ -z "$MASKS_DIR" ]; then
  _m=$(find "$FPC_UNITS" -maxdepth 2 -name 'masks.ppu' -print -quit 2>/dev/null)
  [ -n "$_m" ] && MASKS_DIR=$(dirname "$_m")
fi
if [ -z "$MASKS_DIR" ]; then
  for _c in \
    ${LAZARUS_DIR:+"$LAZARUS_DIR/components/lazutils"} \
    /usr/share/lazarus/*/components/lazutils \
    /usr/lib/lazarus/*/components/lazutils \
    /usr/local/share/lazarus/components/lazutils; do
    # shellcheck disable=SC2086
    for _d in $_c; do
      if [ -f "$_d/masks.pas" ]; then MASKS_DIR="$_d"; break 2; fi
    done
  done
fi
[ -n "$MASKS_DIR" ] || skip "no LazUtils (Masks) found — DCS needs it; install lazarus or set LAZARUS_DIR="

LIB_PATHS=()
for d in /usr/lib/x86_64-linux-gnu /lib/x86_64-linux-gnu; do
  [ -d "$d" ] && LIB_PATHS+=("-Fl$d")
done
mkdir -p "$OUT"

# ── build ─────────────────────────────────────────────────────────────────────
echo "=== horse-session live gate (CrossSocket / FPC) ==="
echo "compiler:  $FPC  $FPC_VER ($FPC_TARGET)"
echo "horse:     $HORSE_DIR"
echo "dcs:       $DCS_DIR"
echo "cs-prov:   $CS_PROVIDER_DIR"
echo "session:   $REPO_ROOT"
echo "masks:     $MASKS_DIR"
echo "port:      $PORT"
echo "out:       $OUT"
echo

echo "--- build ---"
"$FPC" -n -B -MDelphi -O2 -Sc \
  -dHORSE_PROVIDER_CROSSSOCKET \
  "-Fu$FPC_UNITS/*" \
  "-Fu$HORSE_DIR/src" \
  "-Fu$DCS_DIR/Net" \
  "-Fu$DCS_DIR/Utils" \
  "-Fu$DCS_DIR/DelphiToFPC" \
  "-Fu$CS_PROVIDER_DIR/src" \
  "-Fu$REPO_ROOT/src" \
  "-Fu$MASKS_DIR" \
  "-Fu$DCS_DIR/CnPack/Common" \
  "-Fu$DCS_DIR/CnPack/Crypto" \
  "-Fi$DCS_DIR" \
  "-Fi$DCS_DIR/CnPack/Common" \
  "${LIB_PATHS[@]}" \
  "-FU$OUT" "-FE$OUT" \
  "$PROGRAM" > "$OUT/build.log" 2>&1
BUILD_RC=$?
if [ "$BUILD_RC" -ne 0 ]; then
  echo "Build FAILED (fpc exit $BUILD_RC):"
  tail -30 "$OUT/build.log"
  fail "build failed — see $OUT/build.log"
fi
echo "build ok"

EXE="$OUT/HorseSessionDemo"
[ -x "$EXE" ] || fail "demo binary not found at $EXE"

# ── start server ──────────────────────────────────────────────────────────────
echo
echo "--- start server ---"
PORT=$PORT "$EXE" > "$OUT/server.log" 2>&1 &
SERVER_PID=$!
trap "kill '$SERVER_PID' 2>/dev/null; wait '$SERVER_PID' 2>/dev/null" EXIT

# Poll /ping with curl — proves the HTTP stack answers, not just the TCP port.
READY=0
for i in $(seq 1 40); do
  PING_STATUS=$(curl -s -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:${PORT}/ping" 2>/dev/null | tr -d '\r')
  if [ "$PING_STATUS" = "200" ]; then READY=1; break; fi
  sleep 0.5
done
if [ "$READY" -ne 1 ]; then
  echo "Server log:"
  cat "$OUT/server.log"
  fail "server did not answer /ping within 20 s on port $PORT"
fi
echo "server ready (pid $SERVER_PID)"

# ── capture JWTs ──────────────────────────────────────────────────────────────
echo
echo "--- capture JWTs ---"
JWT_ALICE=$(curl -s "http://127.0.0.1:${PORT}/auth/token/alice" 2>/dev/null | tr -d '\r\n')
JWT_BOB=$(curl -s "http://127.0.0.1:${PORT}/auth/token/bob"   2>/dev/null | tr -d '\r\n')

# ── probes ────────────────────────────────────────────────────────────────────
echo
echo "--- probes ---"

probe 'G1-ping' '200' 'pong' \
  "http://127.0.0.1:${PORT}/ping"

check_jwt_format 'G2-alice-jwt' "$JWT_ALICE"
check_jwt_format 'G3-bob-jwt'   "$JWT_BOB"

# JWT authentication
probe 'G4-me-alice' '200' 'user:alice' \
  -H "Authorization: Bearer $JWT_ALICE" \
  "http://127.0.0.1:${PORT}/me"

probe 'G5-me-noauth' '401' 'Unauthorized' \
  "http://127.0.0.1:${PORT}/me"

probe 'G6-me-tampered' '401' 'Unauthorized' \
  -H "Authorization: Bearer ${JWT_ALICE}X" \
  "http://127.0.0.1:${PORT}/me"

# Role enforcement
probe 'G7-admin-alice' '403' 'Forbidden' \
  -H "Authorization: Bearer $JWT_ALICE" \
  "http://127.0.0.1:${PORT}/admin"

probe 'G8-admin-bob' '200' 'admin-ok' \
  -H "Authorization: Bearer $JWT_BOB" \
  "http://127.0.0.1:${PORT}/admin"

# API-key authentication
probe 'G9-apikey' '200' 'service-ok' \
  -H "X-API-Key: $TEST_API_KEY" \
  "http://127.0.0.1:${PORT}/api/status"

probe 'G10-apikey-nokey' '401' 'Unauthorized' \
  "http://127.0.0.1:${PORT}/api/status"

probe 'G11-apikey-wrong' '401' 'Unauthorized' \
  -H "X-API-Key: wrong-key-does-not-exist" \
  "http://127.0.0.1:${PORT}/api/status"

# ── concurrency smoke ─────────────────────────────────────────────────────────
SMOKE_N=20
echo
echo "--- SMOKE: $SMOKE_N parallel /me with JWT_ALICE ---"
printf '%s\n' $(seq 1 $SMOKE_N) | \
  JWT_ALICE="$JWT_ALICE" PORT="$PORT" \
  xargs -P "$SMOKE_N" -I{} \
  sh -c 'curl -sS -w "%{http_code}\n" -o /dev/null \
    -H "Authorization: Bearer $JWT_ALICE" \
    "http://127.0.0.1:${PORT}/me" 2>/dev/null' \
  > "$OUT/smoke.txt" 2>&1
SMOKE_200=$(grep -c '^200$' "$OUT/smoke.txt" 2>/dev/null)
SMOKE_200=${SMOKE_200:-0}
if [ "$SMOKE_200" -eq "$SMOKE_N" ]; then
  echo "  PASS SMOKE ($SMOKE_200/$SMOKE_N parallel /me returned 200)"
  PASSES=$((PASSES+1))
else
  echo "  FAIL SMOKE ($SMOKE_200/$SMOKE_N returned 200; results follow)"
  cat "$OUT/smoke.txt"
  FAILS=$((FAILS+1))
fi

probe 'SMOKE-POST' '200' 'user:alice' \
  -H "Authorization: Bearer $JWT_ALICE" \
  "http://127.0.0.1:${PORT}/me"

# ── summary ───────────────────────────────────────────────────────────────────
echo
echo "--- server log ---"
cat "$OUT/server.log"
echo

TOTAL=$((PASSES + FAILS))
if [ "$FAILS" -gt 0 ]; then
  echo "==========================================================================="
  echo " LIVE GATE FAILED   ($PASSES/$TOTAL passed, $FAILS failed)"
  echo "==========================================================================="
  exit 1
fi

echo "==========================================================================="
echo " LIVE GATE PASSED   ($PASSES/$TOTAL)"
echo "==========================================================================="
exit 0
