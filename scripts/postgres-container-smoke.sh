#!/bin/sh
# Obsolete control-plane storage smoke test. See docs/adr/0023-sqlite-storage-and-proxy-boundary.md.
printf '%s\n' 'Obsolete: Veilway control-plane storage uses SQLite. Use scripts/container-smoke.sh.' >&2
exit 2
