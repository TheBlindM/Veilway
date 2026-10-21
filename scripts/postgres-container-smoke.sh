#!/bin/sh
# Real release image -> PostgreSQL on an isolated, unpublished Docker network.
set -eu
image=${1:?usage: scripts/postgres-container-smoke.sh IMAGE}
postgres_image=postgres@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24
run_id="veilway-pg-smoke-$$-$(date +%s)"
scratch=$(mktemp -d)
server_id=
postgres_id=
network_created=false
identity_volume_created=false
identity_volume="$run_id-identity"
repository=$(cd "$(dirname "$0")/.." && pwd)
cleanup() {
    if [ -n "$server_id" ]; then docker rm --force "$server_id" >/dev/null 2>&1 || true; fi
    if [ -n "$postgres_id" ]; then docker rm --force "$postgres_id" >/dev/null 2>&1 || true; fi
    if [ "$network_created" = true ]; then docker network rm "$run_id" >/dev/null 2>&1 || true; fi
    if [ "$identity_volume_created" = true ]; then docker volume rm "$identity_volume" >/dev/null 2>&1 || true; fi
    rm -rf "$scratch"
}
trap cleanup EXIT HUP INT TERM
umask 077
fixture_password=$(openssl rand -hex 32)
printf 'POSTGRES_USER=veilway_fixture\nPOSTGRES_DB=veilway_fixture\nPOSTGRES_PASSWORD=%s\n' \
    "$fixture_password" > "$scratch/postgres.env"
printf 'VEILWAY_DATABASE_URL=postgres://veilway_fixture:%s@database:5432/veilway_fixture?sslmode=disable\n' \
    "$fixture_password" > "$scratch/database.env"
cat "$scratch/database.env" > "$scratch/server.env"
printf 'VEILWAY_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" >> "$scratch/server.env"
printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" >> "$scratch/server.env"
printf 'VEILWAY_AGENT_AUDIENCE=https://veilway-smoke.test\n' >> "$scratch/server.env"
printf 'VEILWAY_AGENT_ISSUER=https://issuer.veilway-smoke.test\nVEILWAY_AGENT_PUBLIC_BASE_URL=https://veilway-smoke.test\nVEILWAY_AGENT_KEYRING_PATH=/run/secrets/agent-jwt/keyring.json\n' >> "$scratch/server.env"

docker volume create --label "dev.veilway.test-run=$run_id" "$identity_volume" >/dev/null
identity_volume_created=true
sh "$repository/tools/agent-dpop-client/test/container-keyring.sh" "$image" "$identity_volume" "$run_id"

docker network create --internal --label "dev.veilway.test-run=$run_id" "$run_id" >/dev/null
network_created=true
postgres_id=$(docker run --detach --pull=never --network "$run_id" --network-alias database \
    --label "dev.veilway.test-run=$run_id" --env-file "$scratch/postgres.env" \
    --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=256m "$postgres_image")
attempt=0
until docker exec "$postgres_id" pg_isready --host 127.0.0.1 --username veilway_fixture \
    --dbname veilway_fixture >/dev/null 2>&1; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then exit 1; fi
    sleep 1
done

for pass in 1 2; do
    docker run --rm --network "$run_id" --read-only --cap-drop ALL \
        --security-opt no-new-privileges --label "dev.veilway.test-run=$run_id" \
        --env-file "$scratch/database.env" "$image" --migrate
done
start_server() {
    server_id=$(docker run --detach --network "$run_id" --read-only --cap-drop ALL \
        --security-opt no-new-privileges --tmpfs /tmp:rw,noexec,nosuid,size=16m \
        --mount "type=volume,source=$identity_volume,target=/run/secrets/agent-jwt,readonly" \
        --label "dev.veilway.test-run=$run_id" --env-file "$scratch/server.env" "$image")
    attempt=0
    until docker exec "$server_id" curl --fail --silent --max-time 2 \
        http://127.0.0.1:8080/readyz >/dev/null; do
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 30 ]; then docker logs "$server_id"; exit 1; fi
        sleep 1
    done
}
start_server
docker exec "$server_id" sh -c '
    test "$(curl --silent --output /tmp/result.json --write-out "%{http_code}" --max-time 5 \
        -H "Authorization: Bearer $VEILWAY_ADMIN_TOKEN" -H "content-type: application/json" \
        --data '\''{"slug":"release-probe","display_name":"Release probe"}'\'' \
        http://127.0.0.1:8080/api/v1/workspaces)" = 201
'
docker stop --time 10 "$server_id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$server_id")" = 0
docker rm "$server_id" >/dev/null
server_id=
start_server
docker exec "$server_id" sh -c '
    curl --fail --silent --max-time 5 -H "Authorization: Bearer $VEILWAY_ADMIN_TOKEN" \
        http://127.0.0.1:8080/api/v1/workspaces
' > "$scratch/workspaces.json"
grep -q '"slug":"release-probe"' "$scratch/workspaces.json"
printf 'PostgreSQL image smoke passed: migrate, HTTP write, restart and persisted HTTP read.\n'
