#!/bin/sh
# Isolated release-image probe. Only resources created by this invocation are removed.
set -eu
image=${1:?usage: scripts/container-smoke.sh IMAGE}
run_id="veilway-smoke-$$-$(date +%s)"
scratch=$(mktemp -d)
container_id=
volume_created=false
identity_volume_created=false
identity_volume="$run_id-identity"
repository=$(cd "$(dirname "$0")/.." && pwd)
cleanup() {
    if [ -n "$container_id" ]; then docker rm --force "$container_id" >/dev/null 2>&1 || true; fi
    if [ "$volume_created" = true ]; then docker volume rm "$run_id" >/dev/null 2>&1 || true; fi
    if [ "$identity_volume_created" = true ]; then docker volume rm "$identity_volume" >/dev/null 2>&1 || true; fi
    rm -rf "$scratch"
}
trap cleanup EXIT HUP INT TERM
umask 077
printf 'VEILWAY_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" > "$scratch/server.env"
printf 'VEILWAY_DATABASE_URL=sqlite:///data/control.db\n' >> "$scratch/server.env"
printf 'VEILWAY_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" >> "$scratch/server.env"
printf 'VEILWAY_AGENT_AUDIENCE=https://veilway-smoke.test\n' >> "$scratch/server.env"
printf 'VEILWAY_AGENT_ISSUER=https://issuer.veilway-smoke.test\nVEILWAY_AGENT_PUBLIC_BASE_URL=https://veilway-smoke.test\nVEILWAY_AGENT_KEYRING_PATH=/run/secrets/agent-jwt/keyring.json\n' >> "$scratch/server.env"

docker volume create --label "dev.veilway.test-run=$run_id" "$identity_volume" >/dev/null
identity_volume_created=true
sh "$repository/tools/agent-dpop-client/test/container-keyring.sh" "$image" "$identity_volume" "$run_id"

docker volume create --label "dev.veilway.test-run=$run_id" "$run_id" >/dev/null
volume_created=true
# Migrations require database access only and can be repeated without a listener.
for pass in 1 2; do
    docker run --rm --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges --label "dev.veilway.test-run=$run_id" \
        --mount "type=volume,source=$run_id,target=/data" \
        --env VEILWAY_DATABASE_URL=sqlite:///data/control.db "$image" --migrate
done

container_id=$(docker run --detach --name "$run_id" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges \
    --label "dev.veilway.test-run=$run_id" \
    --mount "type=volume,source=$run_id,target=/data" \
    --mount "type=volume,source=$identity_volume,target=/run/secrets/agent-jwt,readonly" \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --env-file "$scratch/server.env" "$image")

attempt=0
until docker exec "$container_id" curl --fail --silent --max-time 2 \
    http://127.0.0.1:8080/readyz >/dev/null; do
    attempt=$((attempt + 1))
    if [ "$attempt" -ge 30 ]; then
        docker logs "$container_id"
        exit 1
    fi
    sleep 1
done

test "$(docker exec "$container_id" id -u)" = 10001
test "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$container_id")" = true
docker exec "$container_id" sh -c 'test ! -w /app && test ! -w /usr/local/bin/veilway-server'
docker exec "$container_id" curl --fail --silent --max-time 2 \
    http://127.0.0.1:8080/settings > "$scratch/page.html"
grep -Eq '<div id="app"|<div id=app' "$scratch/page.html"
status=$(docker exec "$container_id" curl --silent --output /dev/null \
    --write-out '%{http_code}' --max-time 2 http://127.0.0.1:8080/api/v1/workspaces)
test "$status" = 401
docker stop --time 10 "$container_id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$container_id")" = 0
printf 'Image smoke passed: migration, non-root/read-only runtime, readiness, SPA, auth and SIGTERM.\n'
