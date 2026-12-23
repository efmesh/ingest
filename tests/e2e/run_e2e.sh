#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# End-to-end: mosquitto (efmesh-broker config, in Docker on a private network)
# -> TLS 8883 published on 127.0.0.1 only -> `python -m efmesh_ingest.run` on the host
# -> SQLite + internal busy JSON. Not part of the default pytest run.
#
# The ingester and the fake gateways run on the HOST, through a 127.0.0.1-only published
# port: the test cert's SAN covers 127.0.0.1, so TLS is fully verified (no --insecure),
# the existing .venv (meshtastic, paho) is reused, and nothing is reachable off this Mac.
#
#   BROKER_DIR=../efmesh-broker tests/e2e/run_e2e.sh
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
BROKER_DIR=${BROKER_DIR:-$(cd "$REPO/../efmesh-broker" && pwd)}
PY="$REPO/.venv/bin/python"
TAG="efm-e2e-$$"
NET="$TAG-net"; CT="$TAG-broker"
RUN="$HERE/.run-$$"            # under $HOME so colima can bind-mount it
IPID=""

cleanup() {
  [ -n "$IPID" ] && kill "$IPID" 2>/dev/null || true
  docker rm -f "$CT" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$RUN"
}
trap cleanup EXIT INT TERM

# Shared, loaded Mac: start containers only when the 1-min load is under 12 (wait up to 30 min).
waited=0
while :; do
  load=$(sysctl -n vm.loadavg | awk '{print $2}')
  awk "BEGIN{exit !($load < 12)}" && break
  [ $waited -ge 1800 ] && { echo "ABORT load $load >= 12 for 30 min"; exit 2; }
  echo "load $load >= 12, waiting"; sleep 30; waited=$((waited + 30))
done

mkdir -p "$RUN/config" "$RUN/certs"; chmod 700 "$RUN"
# Copies so the container (uid mosquitto) can read them; removed on exit.
cp "$BROKER_DIR/config/mosquitto.conf" "$BROKER_DIR/config/acl" "$BROKER_DIR/config/passwd" "$RUN/config/"
cp "$BROKER_DIR/certs/server.crt" "$BROKER_DIR/certs/server.key" "$RUN/certs/"
# The broker binds each camp login to its own gateway ids (efmesh-broker review M3). The e2e's fake
# trusted gateways (e2e.py TRUSTED_GWS, !ca0e2e01..05) use the example camp-sherwood login, so bind
# their ids in this TEST-ONLY copy of the ACL (never in the broker's config/acl).
{ printf '\n# TEST ONLY (efmesh-ingest e2e): fake camp gateway ids\nuser camp-sherwood\n'
  for n in 01 02 03 04 05; do for c in MediumFast forest-chat Weather; do
    printf 'topic write msh/EFT/2/e/%s/!ca0e2e%s\n' "$c" "$n"; done; done; } >> "$RUN/config/acl"
# Trusted camp logins: on their own listener 8884 when the broker config has one (passwd-camp),
# otherwise on 8883 with everyone else.
[ -f "$BROKER_DIR/config/passwd-camp" ] && cp "$BROKER_DIR/config/passwd-camp" "$RUN/config/"
chmod 644 "$RUN"/config/* "$RUN"/certs/*; chmod 755 "$RUN/config" "$RUN/certs"
freeport() { "$PY" -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
PORT=$(freeport)
CAMP_PORT=$PORT; CAMP_PUB=""
if [ -f "$RUN/config/passwd-camp" ]; then CAMP_PORT=$(freeport); CAMP_PUB="-p 127.0.0.1:$CAMP_PORT:8884"; fi

docker network create "$NET" >/dev/null
# Shared Mac (Colima VM 1 GiB): the only container here, with an explicit --memory (64 MB).
# shellcheck disable=SC2086
docker run -d --name "$CT" --memory 64m --network "$NET" -p "127.0.0.1:$PORT:8883" $CAMP_PUB \
  -v "$RUN/config:/mosquitto/config:ro" -v "$RUN/certs:/mosquitto/certs:ro" \
  eclipse-mosquitto:2 >/dev/null
echo "broker $CT on $NET, 127.0.0.1:$PORT (camps on $CAMP_PORT)"

# wait for a verified TLS handshake
i=0
until "$PY" - "$PORT" "$BROKER_DIR/certs/server.crt" <<'EOF' 2>/dev/null
import socket, ssl, sys
ctx = ssl.create_default_context(cafile=sys.argv[2])
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), 2) as s, ctx.wrap_socket(s, server_hostname="127.0.0.1"):
    pass
EOF
do i=$((i + 1)); [ $i -gt 30 ] && { echo "FAIL broker not up"; docker logs "$CT"; exit 1; }; sleep 1; done

cd "$REPO"
nice -n 10 "$PY" -m efmesh_ingest.run --host 127.0.0.1 --port "$PORT" \
  --cafile "$BROKER_DIR/certs/server.crt" --user ingest --password-file "$BROKER_DIR/test/.ingest.pw" \
  --db "$RUN/efmesh.db" --stages "$REPO/config/stages.fake.geojson" \
  --busy-json "$RUN/busy.json" --interval 5 --flush-seconds 0.5 --stats-json "$RUN/stats.json" \
  > "$RUN/ingest.log" 2>&1 &
IPID=$!
i=0; until grep -q "subscribed to 6 topics" "$RUN/ingest.log"; do
  i=$((i + 1)); [ $i -gt 30 ] && { echo "FAIL ingest did not subscribe"; cat "$RUN/ingest.log"; exit 1; }; sleep 0.5; done

rc=0
nice -n 10 "$PY" "$HERE/e2e.py" publish --port "$PORT" --cafile "$BROKER_DIR/certs/server.crt" \
  --password-file "$BROKER_DIR/test/.efgw.pw" --camp-port "$CAMP_PORT" \
  --camp-password-file "$BROKER_DIR/test/.camp.pw" --stats "$RUN/stats.json" --plan "$RUN/plan.json" || rc=1
[ -f "$RUN/busy.json" ] && echo "PASS busy JSON was written while running (periodic write)" \
  || { echo "FAIL no periodic busy JSON"; rc=1; }
kill -TERM "$IPID"; wait "$IPID" || true; IPID=""

if [ $rc -eq 0 ]; then
  nice -n 10 "$PY" "$HERE/e2e.py" check --plan "$RUN/plan.json" --db "$RUN/efmesh.db" \
    --stats "$RUN/stats.json" --busy "$RUN/busy.json" || rc=1
fi
# The ingest password must not appear in its own log (it is only ever read from the file).
if grep -qF -f "$BROKER_DIR/test/.ingest.pw" "$RUN/ingest.log"; then echo "FAIL password in ingest log"; rc=1
else echo "PASS ingest log does not contain the password"; fi
grep -E "WARNING|ERROR|Traceback" "$RUN/ingest.log" && echo "(ingest log warnings above)" || true
docker logs "$CT" 2>&1 | grep -v -i "warning.*owner\|world readable" | head -5 || true
echo "e2e result: $([ $rc -eq 0 ] && echo PASS || echo FAIL)"
exit $rc
