#!/system/bin/sh

MODDIR=${0%/*}
. "$MODDIR/common.sh" || exit 1

usage() {
    printf '%s\n' 'Usage: action.sh [status|stop|wait-stopped|start-webdav|run|config|webdav-exports|probe-webdav EXPORT]' >&2
    exit 2
}

if [ "${1-}" = probe-webdav ]; then
    [ "$#" -eq 2 ] || usage
    case "$2" in ''|*[!A-Za-z0-9_-]*) usage ;; esac
    [ "${#2}" -le 64 ] || usage
    module_enabled || exit 1
    control probe-webdav "--export=$2"
    exit $?
fi
[ "$#" -le 1 ] || usage
case "${1-status}" in
    status|stop|wait-stopped) control "${1-status}" ;;
    start-webdav)
        # This bridge returns a request receipt, never a fabricated ready state.
        # The normal service retains the actual control owner before opening DAV.
        module_enabled || exit 1
        [ "$(getprop sys.boot_completed)" = 1 ] &&
            [ "$(getprop sys.user.0.ce_available)" = true ] || exit 1
        load_config read-only && [ "$enabled" = true ] && [ "$mode" = deployment ] || exit 1
        validate_deployment read-only || exit 1
        [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
        "$MODDIR/bin/syncd" ksu-webdav-toggle --context >/dev/null || exit 1
        control wait-stopped >/dev/null || exit 1
        (/system/bin/sh "$MODDIR/service.sh") </dev/null >/dev/null 2>&1 &
        printf '%s\n' '{"format_version":1,"scope":"fixed_ksu_instance","start_requested":true,"service_started":false,"remote_backup_complete":false}'
        ;;
    webdav-exports) exec /system/bin/sh "$MODDIR/webroot/gateway.sh" ;;
    run) exec /system/bin/sh "$MODDIR/service.sh" ;;
    config)
        load_config || exit 1
        printf 'enabled=%s mode=%s worktree=%s scan_interval_secs=%s\n' \
            "$enabled" "$mode" "$worktree" "$scan_interval_secs"
        if [ "$mode" = deployment ]; then
            printf 'deployment_config=%s\n' "$deployment_config"
        fi ;;
    *) usage ;;
esac
