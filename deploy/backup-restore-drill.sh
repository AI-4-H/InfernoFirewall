#!/usr/bin/env bash
# Backup and restore drill: make real audit traffic, dump the database, restore it
# into a *fresh Postgres cluster* (so nothing carries over from the source), and
# prove that the restore is whole:
#
#   1. `fw audit verify` passes on the source, pinned to the signing key's public half
#   2. pg_dump (custom format)  ->  new cluster, roles created by hand as the guide says
#   3. pg_restore               ->  same record counts, same chain head
#   4. `fw audit verify` passes on the restored copy, pinned to the same public key
#   5. the restored database enforces what the source did (the gateway's role cannot
#      change the audit log, cannot see another tenant) and the same API key still works
#   6. the chain continues across the restore: new traffic appends and verifies
#   7. a change made to the restored copy is detected
#
# It needs: the `fw`, `fw-gateway` and `fw-mockllm` binaries (cargo build --release
# -p fw-cli -p fw-gateway -p fw-mockllm), PostgreSQL 16 server binaries, and a running
# source cluster whose superuser URL is in SRC_ADMIN_URL. It creates and drops its
# own databases and a second cluster under $WORK.
#
#   SRC_ADMIN_URL='postgres://postgres@%2Ftmp%2Fpgtest:5433/postgres' deploy/backup-restore-drill.sh
set -euo pipefail

BIN=${BIN:-target/release}
PGBIN=${PGBIN:-/usr/lib/postgresql/16/bin}
WORK=${WORK:-/tmp/fw-drill}
SRC_ADMIN_URL=${SRC_ADMIN_URL:?set SRC_ADMIN_URL to a superuser URL of the source cluster}
DST_PORT=${DST_PORT:-5434}
GW_PORT=${GW_PORT:-18081}
LLM_PORT=${LLM_PORT:-19100}
APP_PW=drill-app-pw

# initdb and pg_ctl refuse to run as root; use the postgres account then.
as_pg() { if [ "$(id -u)" = 0 ]; then runuser -u postgres -- "$@"; else "$@"; fi; }

fail() { echo "DRILL FAILED: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }
db_url() { echo "${1%/*}/$2"; }   # swap the database name in a URL

rm -rf "$WORK"; mkdir -p "$WORK"
SRC_DB=fw_drill_src
SRC_OWNER=$(db_url "$SRC_ADMIN_URL" $SRC_DB)
# The same server, as the gateway's restricted login role.
SRC_APP=$(echo "$SRC_OWNER" | sed "s#//[^@]*@#//fw_gateway:$APP_PW@#")

cleanup() {
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null || true
  [ -n "${LLM_PID:-}" ] && kill "$LLM_PID" 2>/dev/null || true
  as_pg "$PGBIN/pg_ctl" -D "$WORK/pg/dst" stop -m fast >/dev/null 2>&1 || true
  psql "$SRC_ADMIN_URL" -qc "DROP DATABASE IF EXISTS $SRC_DB WITH (FORCE)" >/dev/null 2>&1 || true
  psql "$SRC_ADMIN_URL" -qc "DROP ROLE IF EXISTS fw_gateway" >/dev/null 2>&1 || true
}
trap cleanup EXIT

step "source database: migrate and seed"
psql "$SRC_ADMIN_URL" -qc "DROP DATABASE IF EXISTS $SRC_DB WITH (FORCE)"
psql "$SRC_ADMIN_URL" -qc "DROP ROLE IF EXISTS fw_gateway" || true
psql "$SRC_ADMIN_URL" -qc "CREATE DATABASE $SRC_DB"
FW_APP_ROLE=fw_gateway FW_APP_PASSWORD=$APP_PW "$BIN/fw" --database-url "$SRC_OWNER" migrate
"$BIN/fw" audit keygen > "$WORK/key.txt" 2>/dev/null
SEED=$(grep '^FW_AUDIT_SIGNING_KEY=' "$WORK/key.txt" | cut -d= -f2)
PUB=$(grep '^public key:' "$WORK/key.txt" | awk '{print $3}')
"$BIN/fw" --database-url "$SRC_OWNER" seed --upstream "http://127.0.0.1:$LLM_PORT" > "$WORK/seed.txt"
KEY=$(grep '^FW_DEMO_KEY_ALICE=' "$WORK/seed.txt" | cut -d= -f2)
[ -n "$KEY" ] || fail "seed printed no key"

step "traffic: allowed chat, an allowed tool call, a denied tool call"
MOCKLLM_LISTEN=127.0.0.1:$LLM_PORT "$BIN/fw-mockllm" > "$WORK/llm.log" 2>&1 & LLM_PID=$!
start_gateway() {  # $1 = application database URL
  DATABASE_URL="$1" FW_LISTEN=127.0.0.1:$GW_PORT FW_NODE_ID=drill-node \
    FW_AUDIT_SIGNING_KEY="$SEED" FW_AUDIT_CHECKPOINT_SECS=1 FW_LOG_FORMAT=json \
    "$BIN/fw-gateway" > "$WORK/gw-$2.log" 2>&1 & GW_PID=$!
  for _ in $(seq 1 50); do
    curl -fs "http://127.0.0.1:$GW_PORT/healthz" >/dev/null 2>&1 && return 0
    kill -0 $GW_PID 2>/dev/null || { cat "$WORK/gw-$2.log" >&2; fail "gateway exited"; }
    sleep 0.2
  done
  fail "gateway did not come up"
}
stop_gateway() { kill -TERM "$GW_PID"; wait "$GW_PID" 2>/dev/null || true; GW_PID=; }
chat() {
  curl -fs "http://127.0.0.1:$GW_PORT/v1/chat/completions" -H "Authorization: Bearer $KEY" \
    -H 'content-type: application/json' -H "x-fw-session: $2" \
    -d "{\"model\":\"demo-fast\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"
}
start_gateway "$SRC_APP" src
chat "hello" drill-1 | grep -q 'mock reply' || fail "plain chat failed"
chat "TOOL:read_file" drill-2 | grep -q tool_calls || fail "allowed tool call did not pass"
chat "TOOL:rm_rf" drill-3 | grep -q tool_calls && fail "a denied call went through"
sleep 3  # at least one signed checkpoint
stop_gateway

count() { psql "$1" -Atc "SELECT count(*) FROM decisions"; }
head_of() { psql "$1" -Atc "SELECT encode(record_hash,'hex') FROM decisions ORDER BY seq DESC LIMIT 1"; }
verify() { "$BIN/fw" --database-url "$1" audit verify --tenant demo --public-key "$PUB"; }

step "verify the source"
verify "$SRC_OWNER" | tee "$WORK/verify-src.txt"
SRC_COUNT=$(count "$SRC_OWNER"); SRC_HEAD=$(head_of "$SRC_OWNER")
echo "source: $SRC_COUNT decision records, chain head $SRC_HEAD"
[ "$SRC_COUNT" -ge 10 ] || fail "too little traffic to mean anything"

step "pg_dump (custom format, no owners; ACLs and row-level security are kept)"
"$PGBIN/pg_dump" --format=custom --no-owner --file="$WORK/fw.dump" "$SRC_OWNER"
ls -l "$WORK/fw.dump"

step "a fresh cluster on port $DST_PORT"
# The server's files, socket and log live in one directory it owns.
mkdir -p "$WORK/pg"
[ "$(id -u)" = 0 ] && chown postgres "$WORK/pg"
as_pg "$PGBIN/initdb" -D "$WORK/pg/dst" -U postgres --auth=trust >/dev/null
as_pg "$PGBIN/pg_ctl" -D "$WORK/pg/dst" -o "-p $DST_PORT -k $WORK/pg -c listen_addresses=''" -l "$WORK/pg/dst.log" -w start >/dev/null
DST_ADMIN="postgres://postgres@$(printf %s "$WORK/pg" | sed 's#/#%2F#g'):$DST_PORT/postgres"
# Roles are cluster-wide and are not in the dump; the guide says to create them first.
psql "$DST_ADMIN" -q <<SQL
CREATE ROLE fw_app NOLOGIN;
CREATE ROLE fw_gateway LOGIN PASSWORD '$APP_PW' IN ROLE fw_app;
CREATE DATABASE firewall;
SQL
DST_OWNER=$(db_url "$DST_ADMIN" firewall)
DST_APP=$(echo "$DST_OWNER" | sed "s#//[^@]*@#//fw_gateway:$APP_PW@#")

step "pg_restore"
"$PGBIN/pg_restore" --no-owner --exit-on-error --dbname="$DST_OWNER" "$WORK/fw.dump"
DST_COUNT=$(count "$DST_OWNER"); DST_HEAD=$(head_of "$DST_OWNER")
[ "$DST_COUNT" = "$SRC_COUNT" ] || fail "record counts differ: $SRC_COUNT vs $DST_COUNT"
[ "$DST_HEAD" = "$SRC_HEAD" ] || fail "chain heads differ"
echo "restored: $DST_COUNT records, same chain head"

step "verify the restored copy against the pinned public key"
verify "$DST_OWNER" | tee "$WORK/verify-dst.txt"

step "the restored database enforces what the source did"
"$BIN/fw" --database-url "$DST_OWNER" migrate | grep -q "migrations applied"   # nothing pending, no error
if psql "$DST_APP" -qc "UPDATE decisions SET verdict='allow'" 2>/dev/null; then fail "fw_gateway can change the audit log"; fi
if psql "$DST_APP" -qc "DELETE FROM decisions" 2>/dev/null; then fail "fw_gateway can delete audit records"; fi
SEEN=$(psql "$DST_APP" -Atc "SELECT count(*) FROM decisions")   # no tenant set: row-level security hides every row
[ "$SEEN" = 0 ] || fail "fw_gateway saw $SEEN rows with no tenant set"
echo "append-only and tenant isolation hold on the restored copy"

step "the same API key works, and the chain continues across the restore"
start_gateway "$DST_APP" dst
chat "hello after restore" drill-4 | grep -q 'mock reply' || fail "chat after restore failed"
chat "TOOL:rm_rf" drill-5 | grep -q tool_calls && fail "a denied call went through after restore"
sleep 3
stop_gateway
NEW=$(count "$DST_OWNER"); [ "$NEW" -gt "$DST_COUNT" ] || fail "no new records after restore"
verify "$DST_OWNER" | tee "$WORK/verify-dst2.txt"

step "a change to the restored copy is detected"
psql "$DST_OWNER" -qc "UPDATE decisions SET verdict='allow' WHERE seq = (SELECT min(seq) FROM decisions WHERE verdict='deny')"
if verify "$DST_OWNER" > "$WORK/verify-tampered.txt" 2>&1; then fail "tampering went unnoticed"; fi
tail -3 "$WORK/verify-tampered.txt"

echo
echo "DRILL PASSED: $SRC_COUNT records dumped, restored into a fresh cluster, verified, extended to $NEW, and a tampered copy was caught."
