#!/usr/bin/env bash
set -euo pipefail

readonly expected_uid="${PODMAN_TOOLS_HOST_UID:?PODMAN_TOOLS_HOST_UID is required}"
readonly expected_gid="${PODMAN_TOOLS_HOST_GID:?PODMAN_TOOLS_HOST_GID is required}"

[[ "$expected_uid" =~ ^[0-9]+$ ]] || {
    printf 'invalid host UID\n' >&2
    exit 64
}
[[ "$expected_gid" =~ ^[0-9]+$ ]] || {
    printf 'invalid host GID\n' >&2
    exit 64
}
[[ $# -gt 0 ]] || set -- bash --login

current_uid=$(id -u)
current_gid=$(id -g)

if [[ "$current_uid" != 0 ]]; then
    if [[ "$current_uid" != "$expected_uid" || "$current_gid" != "$expected_gid" ]]; then
        printf 'container identity %s:%s does not match requested host identity %s:%s\n' \
            "$current_uid" "$current_gid" "$expected_uid" "$expected_gid" >&2
        exit 70
    fi
    export HOME=/home/dev USER=dev LOGNAME=dev
    exec "$@"
fi

if [[ "$expected_uid" == 0 ]]; then
    export HOME=/root USER=root LOGNAME=root
    exec "$@"
fi

groupmod --gid "$expected_gid" dev
usermod --uid "$expected_uid" --gid "$expected_gid" --home /home/dev dev
# Only the new UID-specific volume root is adjusted. Existing trees are never
# recursively re-owned.
chown "$expected_uid:$expected_gid" /home/dev

export HOME=/home/dev USER=dev LOGNAME=dev
exec setpriv \
    --reuid="$expected_uid" \
    --regid="$expected_gid" \
    --init-groups \
    --inh-caps=-all \
    --bounding-set=-all \
    -- "$@"
