#!/bin/sh
set -eu

config="${WARDEN_CONFIG:-/etc/warden/warden.toml}"
default_config=/usr/local/share/warden/warden.toml

if [ ! -s "$config" ]; then
    echo "warden: creating default config at $config" >&2
    mkdir -p "$(dirname "$config")"
    cp "$default_config" "$config"
fi

exec /usr/local/bin/warden "$@"
