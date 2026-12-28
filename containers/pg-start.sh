#!/bin/sh
set -eu
# Never let the Alpine entrypoint change permissions or initialize over a Debian volume.
if [ "$(id -u)" != 70 ] || [ "$(stat -c %u "$PGDATA")" != 70 ]; then
    echo "Unexpected PostgreSQL volume owner. Stop and follow the logical migration in OPERATIONS.md." >&2
    exit 1
fi
exec /usr/local/bin/docker-entrypoint.sh "$@"
