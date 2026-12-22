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
local_volume_created=false
local_volume="$run_id-local"
repository=$(cd "$(dirname "$0")/.." && pwd)
cleanup() {
    if [ -n "$container_id" ]; then docker rm --force "$container_id" >/dev/null 2>&1 || true; fi
    if [ "$volume_created" = true ]; then docker volume rm "$run_id" >/dev/null 2>&1 || true; fi
    if [ "$identity_volume_created" = true ]; then docker volume rm "$identity_volume" >/dev/null 2>&1 || true; fi
    if [ "$local_volume_created" = true ]; then docker volume rm "$local_volume" >/dev/null 2>&1 || true; fi
    rm -rf "$scratch"
}
trap cleanup EXIT HUP INT TERM
umask 077
test "$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$image")" = "https://github.com/TheBlindM/Veilway"
test "$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$image")" = "Apache-2.0"
VEILWAY_MASTER_KEY="$(openssl rand -hex 32)" docker compose -f "$repository/compose.yaml" config >/dev/null
printf 'VEILWAY_ADMIN_AUTH_MODE=local\n' > "$scratch/server.env"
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
    --write-out '%{http_code}' --max-time 2 -H 'Host: veilway-smoke.test' \
    http://127.0.0.1:8080/api/v1/workspaces)
test "$status" = 401
docker stop --time 10 "$container_id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$container_id")" = 0
printf 'Image smoke passed: migration, non-root/read-only runtime, readiness, SPA, auth and SIGTERM.\n'

docker rm "$container_id" >/dev/null
container_id=
docker volume create --label "dev.veilway.test-run=$run_id" "$local_volume" >/dev/null
local_volume_created=true
owner_password="Owner-$(openssl rand -hex 24)!"
printf '{"username":"smoke_owner","display_name":"Smoke Owner","password":"%s"}\n' "$owner_password" > "$scratch/setup.json"
printf '{"username":"smoke_owner","password":"%s"}\n' "$owner_password" > "$scratch/sign-in.json"
for pass in 1 2; do
    container_id=$(docker run --detach --name "$run_id" --read-only \
        --cap-drop ALL --security-opt no-new-privileges \
        --mount "type=volume,source=$local_volume,target=/data" \
        --publish 127.0.0.1::8080 "$image")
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
    if [ "$pass" = 1 ]; then
        docker exec "$container_id" curl --fail --silent http://127.0.0.1:8080/api/v1/auth/config \
            | grep -q '"needs_setup":true'
        docker exec -i "$container_id" curl --fail --silent --max-time 10 \
            -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' \
            --data-binary @- http://127.0.0.1:8080/api/v1/auth/setup \
            < "$scratch/setup.json" > "$scratch/owner.json"
    else
        docker exec -i "$container_id" curl --fail --silent --max-time 10 \
            -H 'Origin: http://127.0.0.1:8080' -H 'Content-Type: application/json' \
            --data-binary @- http://127.0.0.1:8080/api/v1/auth/sign-in \
            < "$scratch/sign-in.json" > "$scratch/owner.json"
    fi
    grep -q '"username":"smoke_owner"' "$scratch/owner.json"
    docker exec "$container_id" curl --fail --silent http://127.0.0.1:8080/api/v1/auth/config \
        | grep -q '"needs_setup":false'
    docker exec "$container_id" curl --fail --silent http://127.0.0.1:8080/api/v1/agent-runtime/settings \
        | grep -q '"runtime_version":"0.1.1"'
    docker exec "$container_id" sh -c 'test ! -e /data/master.key && sha256sum /data/agent-identity/private.pem' \
        > "$scratch/keys-$pass"
    docker stop --time 10 "$container_id" >/dev/null
    docker rm "$container_id" >/dev/null
    container_id=
done
cmp "$scratch/keys-1" "$scratch/keys-2"
printf 'Local image smoke passed: empty-volume account initialization and account/key persistence across recreation.\n'
