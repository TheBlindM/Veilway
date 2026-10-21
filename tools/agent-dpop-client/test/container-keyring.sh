#!/bin/sh
# Stage PUBLIC TEST KEYS in an owned test volume for the non-root image smoke.
# Never use this helper or these keys for deployment.
set -eu
image=${1:?test image required}
volume=${2:?owned test volume required}
owner=${3:?test owner label required}
repository=$(cd "$(dirname "$0")/../../.." && pwd)
docker run --rm --network none --read-only --user 0:0 \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE \
    --security-opt no-new-privileges --label "dev.veilway.test-run=$owner" \
    --mount "type=bind,source=$repository/fixtures/agent-identity,target=/public-test-keys,readonly" \
    --mount "type=volume,source=$volume,target=/agent-keys" \
    --entrypoint sh "$image" -eu -c '
        umask 077
        cp /public-test-keys/rsa-private.pem /agent-keys/private.pem
        cp /public-test-keys/rsa-public.pem /agent-keys/public.pem
        cat > /agent-keys/keyring.json <<JSON
{"active_kid":"smoke-test-only","signing_private_key_file":"/run/secrets/agent-jwt/private.pem","verification_keys":[{"kid":"smoke-test-only","public_key_pem_file":"/run/secrets/agent-jwt/public.pem"}]}
JSON
        chmod 700 /agent-keys
        chmod 600 /agent-keys/private.pem /agent-keys/public.pem /agent-keys/keyring.json
        chown -R 10001:10001 /agent-keys
    '
