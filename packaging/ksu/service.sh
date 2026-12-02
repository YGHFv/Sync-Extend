#!/system/bin/sh

MODDIR=${0%/*}
. "$MODDIR/common.sh" || exit 1
module_enabled || exit 0
# Never create a replacement identity while credential-encrypted storage is locked.
attempt=0
while [ "$(getprop sys.boot_completed)" != 1 ] ||
      [ "$(getprop sys.user.0.ce_available)" != true ]; do
    module_enabled || exit 0
    attempt=$((attempt + 1))
    [ "$attempt" -lt 180 ] || exit 1
    sleep 5
done
module_enabled || exit 0
private_state && load_config || exit 1
[ "$enabled" = true ] || exit 0
[ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
private_control || exit 1
file_sha256() {
    file=$1
    [ -f "$file" ] && [ ! -L "$file" ] || return 1
    command -v sha256sum >/dev/null 2>&1 || {
        fail 'sha256sum is unavailable; refusing to bind a boot-time configuration'
        return 1
    }
    digest_output=$(sha256sum "$file") || return 1
    digest=${digest_output%% *}
    [ "${#digest}" -eq 64 ] || return 1
    case "$digest" in *[!0-9a-f]*) return 1 ;; esac
    printf '%s\n' "$digest"
}
startup_config_sha256=$(file_sha256 "$CONFIG") || exit 1
if [ "$mode" = deployment ]; then
    validate_deployment || exit 1
    startup_deployment_config=$deployment_config
    deployment_config_sha256=$(file_sha256 "$deployment_config") || exit 1
    "$MODDIR/bin/syncd" deployment-check --config "$deployment_config" || exit 1
    current_config_sha256=$(file_sha256 "$CONFIG") || exit 1
    [ "$current_config_sha256" = "$startup_config_sha256" ] || {
        fail 'private configuration changed during deployment preflight'
        exit 1
    }
    load_config read-only || exit 1
    [ "$enabled" = true ] && [ "$mode" = deployment ] || exit 0
    validate_deployment read-only || exit 1
    [ "$deployment_config" = "$startup_deployment_config" ] &&
        [ "$(file_sha256 "$deployment_config")" = "$deployment_config_sha256" ] || {
        fail 'deployment configuration path or bytes changed during preflight'
        exit 1
    }
    current_config_sha256=$(file_sha256 "$CONFIG") || exit 1
    [ "$current_config_sha256" = "$startup_config_sha256" ] || {
        fail 'private configuration changed while deployment settings were being checked'
        exit 1
    }
    module_enabled || exit 0
    # Role identities and pairings must be provisioned separately before boot.
    # Execute the same daemon; no shell restart loop or implicit initialization.
    exec "$MODDIR/bin/syncd" --control-directory "$CONTROL" deployment-run --config "$deployment_config"
fi
attempt=0
startup_enabled=$enabled
startup_worktree_setting=$worktree
startup_worktree=$worktree
startup_scan_interval_secs=$scan_interval_secs
startup_mode=$mode
startup_peer_device=$peer_device
startup_listen=$listen
startup_address=$address
startup_metadata_rounds=$metadata_rounds
startup_deployment_config=$deployment_config
refresh_startup_config() {
    before_digest=$(file_sha256 "$CONFIG") || return 1
    [ "$before_digest" = "$startup_config_sha256" ] || {
        fail 'private configuration bytes changed during startup; refusing to use stale settings'
        return 1
    }
    load_config read-only || return 1
    [ "$enabled" = true ] || return 2
    if [ "$enabled" != "$startup_enabled" ] ||
       [ "$worktree" != "$startup_worktree_setting" ] ||
       [ "$scan_interval_secs" != "$startup_scan_interval_secs" ] ||
       [ "$mode" != "$startup_mode" ] ||
       [ "$peer_device" != "$startup_peer_device" ] ||
       [ "$listen" != "$startup_listen" ] ||
       [ "$address" != "$startup_address" ] ||
       [ "$metadata_rounds" != "$startup_metadata_rounds" ] ||
       [ "$deployment_config" != "$startup_deployment_config" ]; then
        fail 'configuration changed during startup; refusing to use stale settings'
        return 1
    fi
    after_digest=$(file_sha256 "$CONFIG") || return 1
    [ "$after_digest" = "$startup_config_sha256" ] || {
        fail 'private configuration changed while it was being checked'
        return 1
    }
    # Keep the original validated runtime path after config parsing resets the
    # shell variable to its textual setting.
    worktree=$startup_worktree
}
while [ ! -d "$worktree" ]; do
    module_enabled || exit 0
    refresh_startup_config
    config_status=$?
    [ "$config_status" -eq 0 ] || {
        [ "$config_status" -eq 2 ] && exit 0
        exit 1
    }
    attempt=$((attempt + 1))
    [ "$attempt" -lt 180 ] || exit 1
    sleep 5
done
refresh_startup_config
config_status=$?
[ "$config_status" -eq 0 ] || {
    [ "$config_status" -eq 2 ] && exit 0
    exit 1
}
validate_worktree || exit 1
startup_worktree=$worktree
module_enabled || exit 0

refresh_startup_config
config_status=$?
[ "$config_status" -eq 0 ] || {
    [ "$config_status" -eq 2 ] && exit 0
    exit 1
}
if [ ! -e "$DATA/journal.sqlite" ]; then
    "$MODDIR/bin/syncd" init --data-dir "$DATA" --root "$worktree" || exit 1
fi
refresh_startup_config
config_status=$?
[ "$config_status" -eq 0 ] || {
    [ "$config_status" -eq 2 ] && exit 0
    exit 1
}
# Reopening verifies the existing secret and worktree marker, never rotates identity.
"$MODDIR/bin/syncd" status --data-dir "$DATA" || exit 1
refresh_startup_config
config_status=$?
[ "$config_status" -eq 0 ] || {
    [ "$config_status" -eq 2 ] && exit 0
    exit 1
}
# The Rust daemon holds the data/worktree locks for its lifetime. A duplicate
# service invocation fails there; no stale shell PID file can kill another process.
# No unattended retry on a safety error. Reconfigure and reboot to retry.
module_enabled || exit 0
set -- "$MODDIR/bin/syncd" --control-directory "$CONTROL"
if [ "$mode" = files ]; then
    # Pairing must already exist in the private data directory; no implicit trust.
    exec "$@" serve-files --data-dir "$DATA" \
        --peer-device "$peer_device" --listen "$listen"
fi
if [ "$mode" = metadata-client ]; then
    exec "$@" run-metadata --data-dir "$DATA" \
        --peer-device "$peer_device" --address "$address" \
        --rounds "$metadata_rounds" --interval-secs "$scan_interval_secs"
fi
if [ "$mode" = metadata-server ]; then
    exec "$@" serve-metadata --data-dir "$DATA" \
        --peer-device "$peer_device" --listen "$listen" \
        --max-rounds "$metadata_rounds"
fi
exec "$@" run --data-dir "$DATA" --scan-interval-secs "$scan_interval_secs"
