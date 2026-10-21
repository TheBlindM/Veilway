#!/bin/bash
# Test runtime: reports kernel enforcement, never asks Core for a credential.
while IFS= read -r request; do
    suffix=${request#*"\"id\":"}
    id=${suffix%%,*}
    case "$request" in
        *'"method":"initialize"'*)
            if [ "${1:-}" = startup-slow ]; then sleep 60; fi
            result='{"plugin_api":"1.0","plugin_id":"com.example.container"}' ;;
        *'"method":"health"'*) result='{"status":"healthy"}' ;;
        *'"method":"shutdown"'*)
            printf '{"plugin_rpc":"1.0","id":%s,"result":{}}\n' "$id"
            exit 0 ;;
        *'"method":"invoke"'*)
            if [ "${1:-}" = slow ] || [ "${1:-}" = crash ]; then
                touch /tmp/veilway-invocation-started
                sleep 60
            fi
            uid=$(id -u)
            caps=unknown; no_new_privs=unknown; seccomp=unknown
            while read -r key value rest; do
                case "$key" in
                    CapEff:) caps=$value ;;
                    NoNewPrivs:) no_new_privs=$value ;;
                    Seccomp:) seccomp=$value ;;
                esac
            done </proc/self/status
            read -r memory </sys/fs/cgroup/memory.max
            read -r pids </sys/fs/cgroup/pids.max
            root_readonly=true; program_readonly=true; network_none=true; tmp_writable=false; tmp_noexec=true
            root_mount_ro=false; program_mount_ro=false
            while read -r mount_id parent device root mountpoint options rest; do
                case ",$options," in
                    *,ro,*)
                        [ "$mountpoint" = / ] && root_mount_ro=true
                        [ "$mountpoint" = /veilway/plugin ] && program_mount_ro=true ;;
                esac
            done </proc/self/mountinfo
            if ! $root_mount_ro; then root_readonly=false; fi
            if ! $program_mount_ro; then program_readonly=false; fi
            if (printf x >/veilway-sandbox-probe) 2>/dev/null; then root_readonly=false; fi
            if (printf x >>/veilway/plugin) 2>/dev/null; then program_readonly=false; fi
            # Linux can expose dormant tunnel devices even with --network=none.
            # They are not egress paths; no non-loopback interface may be UP.
            for interface in /sys/class/net/*; do
                [ -r "$interface/flags" ] || continue
                read -r flags <"$interface/flags"
                if [ "${interface##*/}" != lo ] && (( flags & 1 )); then network_none=false; fi
            done
            if printf '#!/bin/bash\nexit 0\n' >/tmp/probe; then tmp_writable=true; fi
            chmod 700 /tmp/probe
            if /tmp/probe 2>/dev/null; then tmp_noexec=false; fi
            rm -f /tmp/probe
            result=$(printf '{"body":{"uid":%s,"caps":"%s","no_new_privs":%s,"seccomp":%s,"memory":%s,"pids":%s,"root_readonly":%s,"program_readonly":%s,"network_none":%s,"tmp_writable":%s,"tmp_noexec":%s}}' "$uid" "$caps" "$no_new_privs" "$seccomp" "$memory" "$pids" "$root_readonly" "$program_readonly" "$network_none" "$tmp_writable" "$tmp_noexec") ;;
        *) exit 2 ;;
    esac
    printf '{"plugin_rpc":"1.0","id":%s,"result":%s}\n' "$id" "$result"
done
