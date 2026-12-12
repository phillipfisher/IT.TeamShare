#!/usr/bin/env bash
# TeamShare compose demo smoke test (Linux, or Windows Git Bash with Docker Desktop; needs the
# compose plugin, curl and jq).
#
# Builds the images, starts relay + publisher-server + 3 independent Agents, mints a TEST FIXTURE
# CMS JWT, publishes a random file and a short FFmpeg-generated VOD through the Publisher Server
# job API, enrolls the Agents with the root-signed demo invitation (pinning the Publisher Server's
# DHT key) and asserts that at least MIN_AGENTS Agents hold every chunk of both publications,
# replicated straight from the Publisher Server over the Agent peer protocol, and that the server
# reports verifiedReplicas >= MIN_AGENTS (it verifies replicas itself by fetching chunks). It then
# fetches every chunk of the file from an Agent over HyperDHT (hash-verified) and compares the
# SHA-256 of the reassembled bytes with the uploaded file. Tears everything down (including
# volumes) at the end.
#
# Env: KEEP=1 keeps the stack running; MIN_AGENTS (default 2); REPL_TIMEOUT seconds (default 420);
#      SKIP_VOD=1 skips the FFmpeg VOD; COMPOSE_BUILD=0 skips --build.
set -euo pipefail

# Git Bash (MSYS) rewrites arguments that look like POSIX paths (e.g. /tmp/x inside `docker exec`)
# into Windows paths; dc() disables that for docker, and our own files use a Windows-style path.
if pwd -W >/dev/null 2>&1; then
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -W)"
else
  HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
WORK="$HERE/.work"
MIN_AGENTS="${MIN_AGENTS:-2}"
REPL_TIMEOUT="${REPL_TIMEOUT:-420}"
API="http://127.0.0.1:8080"
AGENTS=(agent1 agent2 agent3)
dc() { MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker compose -f "$HERE/docker-compose.yml" "$@"; }
log() { printf '\n[smoke %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
fail() {
  printf '\n[smoke] FAILED: %s\n' "$*" >&2
  exit 1
}

diagnostics() {
  log "diagnostics"
  dc ps -a || true
  for a in "${AGENTS[@]}"; do
    echo "--- $a status"
    dc exec -T "$a" node dist/main.js status 2>&1 | head -c 20000 || true
  done
  dc logs --no-color --tail="${LOG_TAIL:-300}" || true
}

cleanup() {
  local code=$?
  if [ "$code" -ne 0 ]; then diagnostics; fi
  if [ "${KEEP:-0}" != "1" ]; then
    log "tearing down"
    dc --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$WORK"
  else
    log "KEEP=1: stack left running (docker compose -f $HERE/docker-compose.yml down -v to remove)"
  fi
  exit "$code"
}
trap cleanup EXIT

command -v jq >/dev/null || fail "jq is required"
command -v curl >/dev/null || fail "curl is required"
rm -rf "$WORK"
mkdir -p "$WORK"

# ---------------------------------------------------------------- build and start
log "building and starting the stack"
if [ "${COMPOSE_BUILD:-1}" = "1" ]; then dc build; fi
dc up -d --wait --wait-timeout 300 relay dht-nodes publisher-server "${AGENTS[@]}"
dc ps

log "checking non-root users"
for s in relay dht-nodes publisher-server "${AGENTS[@]}"; do
  uid="$(dc exec -T "$s" id -u)"
  [ "$uid" != "0" ] || fail "$s runs as root"
  echo "$s uid=$uid"
done

curl -fsS "http://127.0.0.1:8081/v1/health" | jq -c . || fail "relay health"
curl -fsS "$API/healthz" >/dev/null || fail "publisher-server health"
curl -fsS "$API/api/trust" | jq -c '{root, delegations: (.delegations | length)}'

# ---------------------------------------------------------------- TEST FIXTURE JWT
log "minting a TEST FIXTURE CMS JWT (not the real CMS)"
TOKEN="$(dc run --rm -T cms-fixture --role con_publisher --sub smoke-publisher | tr -d '\r\n')"
[ -n "$TOKEN" ] || fail "no token minted"
AUTH=(-H "Authorization: Bearer $TOKEN")
code="$(curl -s -o /dev/null -w '%{http_code}' "$API/api/jobs")"
[ "$code" = "401" ] || fail "unauthenticated /api/jobs returned $code (expected 401)"
curl -fsS "${AUTH[@]}" "$API/api/session" | jq -c '{user, canPublish}'
VIEWER="$(dc run --rm -T cms-fixture --role viewer --sub smoke-viewer | tr -d '\r\n')"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $VIEWER" "$API/api/jobs")"
[ "$code" = "403" ] || fail "viewer token on /api/jobs returned $code (expected 403)"

# ---------------------------------------------------------------- publish via the job API
upload_and_publish() { # <file> <name> <kind> <title>
  local file="$1" name="$2" kind="$3" title="$4" size up job
  size="$(stat -c %s "$file")"
  up="$(curl -fsS "${AUTH[@]}" -H 'content-type: application/json' \
    -d "{\"name\":\"$name\",\"size\":$size}" "$API/api/uploads" | jq -r .id)"
  curl -fsS "${AUTH[@]}" -X PUT -H 'content-type: application/octet-stream' \
    --data-binary "@$file" "$API/api/uploads/$up?offset=0" >/dev/null
  job="$(curl -fsS "${AUTH[@]}" -H 'content-type: application/json' \
    -d "{\"source\":{\"uploadId\":\"$up\"},\"kind\":\"$kind\",\"title\":\"$title\"}" \
    "$API/api/jobs" | jq -r .id)"
  echo "$job"
}

wait_job() { # <job id> -> prints publication id
  local job="$1" view status
  for _ in $(seq 1 180); do
    view="$(curl -fsS "${AUTH[@]}" "$API/api/jobs/$job")"
    status="$(jq -r .status <<<"$view")"
    case "$status" in
      done)
        jq -r .state.publication <<<"$view"
        return 0
        ;;
      failed | cancelled)
        echo "$view" >&2
        return 1
        ;;
    esac
    sleep 2
  done
  echo "job $job timed out: $view" >&2
  return 1
}

log "publishing a 3 MiB random file"
head -c $((3 * 1024 * 1024 + 12345)) /dev/urandom >"$WORK/demo-file.bin"
FILE_SHA="$(sha256sum "$WORK/demo-file.bin" | cut -d' ' -f1)"
FILE_JOB="$(upload_and_publish "$WORK/demo-file.bin" demo-file.bin file "Compose smoke file")"
FILE_PUB="$(wait_job "$FILE_JOB")" || fail "file job failed"
echo "file publication $FILE_PUB (sha256 $FILE_SHA)"
PUBS=("$FILE_PUB")

if [ "${SKIP_VOD:-0}" != "1" ]; then
  log "generating a 4 s test VOD with FFmpeg inside the publisher-server container"
  dc exec -T publisher-server ffmpeg -nostdin -hide_banner -loglevel error \
    -f lavfi -i testsrc=duration=4:size=320x240:rate=24 \
    -f lavfi -i sine=frequency=440:duration=4 \
    -c:v libx264 -pix_fmt yuv420p -c:a aac -shortest -y /tmp/demo-vod.mp4
  dc exec -T publisher-server cat /tmp/demo-vod.mp4 >"$WORK/demo-vod.mp4"
  dc exec -T publisher-server rm -f /tmp/demo-vod.mp4
  VOD_JOB="$(upload_and_publish "$WORK/demo-vod.mp4" demo-vod.mp4 vod "Compose smoke VOD")"
  VOD_PUB="$(wait_job "$VOD_JOB")" || fail "VOD job failed"
  echo "VOD publication $VOD_PUB"
  PUBS+=("$VOD_PUB")
fi

curl -fsS "$API/api/publications" | jq -c '.publications[] | {publication, kind, size}'
for p in "${PUBS[@]}"; do
  st="$(curl -fsS "${AUTH[@]}" "$API/api/publications/$p/status")"
  echo "$st" | jq -c .
  [ "$(jq -r .serverCopy.complete <<<"$st")" = "true" ] || fail "server copy of $p incomplete"
done

# ---------------------------------------------------------------- enroll the Agents
log "enrolling ${#AGENTS[@]} Agents with the root-signed demo invitation"
dc exec -T publisher-server cat /run/teamshare-demo/invitation.json >"$WORK/invitation.json"
jq -c '{creator, name, publisherKey, signed: (.sig != null)}' "$WORK/invitation.json"
DHT_KEY="$(curl -fsS "${AUTH[@]}" "$API/api/dashboard" | jq -r .dhtKey)"
[ "$(jq -r .publisherKey "$WORK/invitation.json")" = "$DHT_KEY" ] ||
  fail "invitation publisherKey is not the Publisher Server DHT key ($DHT_KEY)"
declare -A AGENT_ID
for a in "${AGENTS[@]}"; do
  dc exec -T "$a" sh -c 'cat > /data/invitation.json' <"$WORK/invitation.json"
  dc exec -T "$a" node dist/main.js enroll --invite /data/invitation.json --storage "256 MiB" --live "16 MiB" --yes
  AGENT_ID[$a]="$(dc exec -T "$a" node dist/main.js status | jq -r .agent.id)"
  echo "$a id ${AGENT_ID[$a]}"
done

# ---------------------------------------------------------------- replication
declare -A NCHUNKS
for p in "${PUBS[@]}"; do
  NCHUNKS[$p]="$(dc exec -T dht-nodes node /app/demo/tool.mjs manifest "$p" | jq -r .chunks)"
  echo "publication $p has ${NCHUNKS[$p]} chunks"
done

log "waiting up to ${REPL_TIMEOUT}s for >= $MIN_AGENTS Agents to hold every chunk"
deadline=$(($(date +%s) + REPL_TIMEOUT))
while :; do
  ok=1
  summary=""
  declare -A COMPLETE=()
  for a in "${AGENTS[@]}"; do
    s="$(dc exec -T "$a" node dist/main.js status 2>/dev/null || echo '{}')"
    for p in "${PUBS[@]}"; do
      held="$(jq -r --arg p "$p" '[.modules.teamshare.creators[]?.publications[]? | select(.publication==$p) | .chunks] | add // 0' <<<"$s")"
      summary+="$a:${p:0:8}=$held/${NCHUNKS[$p]} "
      if [ "$held" = "${NCHUNKS[$p]}" ]; then COMPLETE[$p]=$((${COMPLETE[$p]:-0} + 1)); fi
    done
  done
  for p in "${PUBS[@]}"; do
    [ "${COMPLETE[$p]:-0}" -ge "$MIN_AGENTS" ] || ok=0
  done
  echo "$summary"
  [ "$ok" = 1 ] && break
  [ "$(date +%s)" -lt "$deadline" ] || fail "replication did not reach $MIN_AGENTS complete Agents"
  sleep 5
done
log "replication target reached"

log "waiting for the Publisher Server to verify >= $MIN_AGENTS replicas itself"
deadline=$(($(date +%s) + REPL_TIMEOUT))
while :; do
  ok=1
  line=""
  for p in "${PUBS[@]}"; do
    n="$(curl -fsS "${AUTH[@]}" "$API/api/publications/$p/status" | jq -r .verifiedReplicas)"
    line+="${p:0:8} verifiedReplicas=$n "
    [ "$n" -ge "$MIN_AGENTS" ] || ok=0
  done
  echo "$line"
  [ "$ok" = 1 ] && break
  [ "$(date +%s)" -lt "$deadline" ] || fail "server did not verify $MIN_AGENTS replicas"
  sleep 5
done
curl -fsS "${AUTH[@]}" "$API/api/dashboard" |
  jq -c '{dhtKey, seeding, agents, warnings, publications: [.publications[] | {publication, verifiedReplicas, ready}]}' ||
  true

# ---------------------------------------------------------------- fetch back from an Agent
log "fetching every chunk of the file from Agents over HyperDHT and comparing hashes"
verified=0
for a in "${AGENTS[@]}"; do
  s="$(dc exec -T "$a" node dist/main.js status)"
  held="$(jq -r --arg p "$FILE_PUB" '[.modules.teamshare.creators[]?.publications[]? | select(.publication==$p) | .chunks] | add // 0' <<<"$s")"
  [ "$held" = "${NCHUNKS[$FILE_PUB]}" ] || continue
  out="$(dc exec -T dht-nodes node /app/demo/tool.mjs verify "${AGENT_ID[$a]}" "$FILE_PUB")" || fail "verify from $a"
  echo "$a: $out"
  [ "$(jq -r .sha256 <<<"$out")" = "$FILE_SHA" ] || fail "SHA-256 from $a does not match the uploaded file"
  verified=$((verified + 1))
done
[ "$verified" -ge "$MIN_AGENTS" ] || fail "only $verified Agents verified"
if [ -n "${VOD_PUB:-}" ]; then
  for a in "${AGENTS[@]}"; do
    out="$(dc exec -T dht-nodes node /app/demo/tool.mjs verify "${AGENT_ID[$a]}" "$VOD_PUB" 2>&1)" && {
      echo "$a VOD: $out"
      break
    }
  done
fi

log "agent summaries"
for a in "${AGENTS[@]}"; do
  dc exec -T "$a" node dist/main.js status |
    jq -c '{agent: .agent, peers: (.modules.teamshare.peers | length?), webrtc: .modules.teamshare.webrtc}' ||
    true
done

log "PASS: compose demo smoke test"
