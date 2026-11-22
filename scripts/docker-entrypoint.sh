#!/bin/sh
set -eu

# Explicit deployments and maintenance commands use the existing server entry.
if [ "$#" -gt 0 ] || [ -n "${VEILWAY_AGENT_KEYRING_PATH:-}" ]; then
    exec veilway-server "$@"
fi

umask 077
identity=/data/agent-identity
if [ ! -e "$identity" ]; then
    staging=$(mktemp -d /data/.agent-identity.XXXXXXXX)
    trap 'rm -rf "$staging"' EXIT
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$staging/private.pem" 2>/dev/null
    openssl pkey -in "$staging/private.pem" -pubout -out "$staging/public.pem"
    cat > "$staging/keyring.json" <<'EOF'
{"active_kid":"local","signing_private_key_file":"/data/agent-identity/private.pem","verification_keys":[{"kid":"local","public_key_pem_file":"/data/agent-identity/public.pem"}]}
EOF
    mv -T "$staging" "$identity"
    trap - EXIT
fi

export VEILWAY_AGENT_KEYRING_PATH="$identity/keyring.json"
export VEILWAY_DATA_DIR=/data
export VEILWAY_DATABASE_URL="${VEILWAY_DATABASE_URL:-sqlite:///data/veilway.db}"

export VEILWAY_AGENT_PUBLIC_BASE_URL="${VEILWAY_AGENT_PUBLIC_BASE_URL:-${VEILWAY_PUBLIC_ORIGIN:-http://127.0.0.1:8080}}"
case "$VEILWAY_AGENT_PUBLIC_BASE_URL" in
    https://*)
        export VEILWAY_DEV_MODE=false
        unset VEILWAY_CONTAINER_LOOPBACK
        ;;
    http://127.0.0.1:*|http://localhost:*)
        export VEILWAY_DEV_MODE=true
        export VEILWAY_CONTAINER_LOOPBACK=true
        ;;
    *)
        printf '%s\n' "Set an HTTPS public origin or a development loopback origin." >&2
        exit 2
        ;;
esac
export VEILWAY_AGENT_AUDIENCE="${VEILWAY_AGENT_AUDIENCE:-$VEILWAY_AGENT_PUBLIC_BASE_URL}"
export VEILWAY_AGENT_ISSUER="${VEILWAY_AGENT_ISSUER:-$VEILWAY_AGENT_PUBLIC_BASE_URL/issuer}"

exec veilway-server
