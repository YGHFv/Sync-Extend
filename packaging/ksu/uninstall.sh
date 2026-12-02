#!/system/bin/sh

# KSU removes the module itself. Persistent device identity, history, user config
# and the configured worktree are deliberately left untouched.
MODDIR=${0%/*}
if [ ! -r "$MODDIR/common.sh" ]; then
    printf 'SyncExtend: private state helpers are unavailable; uninstall cleanup is incomplete.\n' >&2
    exit 1
fi
if ! . "$MODDIR/common.sh"; then
    printf 'SyncExtend: private state helpers could not be loaded; uninstall cleanup is incomplete.\n' >&2
    exit 1
fi
if [ -z "${STATE-}" ] || [ -z "${CONFIG-}" ] || [ -z "${CONTROL-}" ] ||
   [ "$CONTROL" != "$STATE/control" ] || [ "${STATE#/}" = "$STATE" ]; then
    fail 'private state paths are incomplete or inconsistent; uninstall cleanup is incomplete.'
    exit 1
fi
if [ ! -d "$STATE" ] || [ -L "$STATE" ]; then
    fail 'private state directory is missing or redirected; uninstall cleanup is incomplete.'
    exit 1
fi
if [ ! -e "$CONTROL" ] && [ ! -L "$CONTROL" ]; then
    # The stock installer starts disabled. With no owner directory, only that
    # explicit disabled state proves service.sh never created a local owner.
    if ! load_config read-only || [ "$enabled" != false ]; then
        fail 'private control directory is missing and no disabled-state proof is available; uninstall cleanup is incomplete.'
        exit 1
    fi
    printf 'SyncExtend: module is disabled and no local owner control directory exists.\n'
else
    if [ ! -d "$CONTROL" ] || [ -L "$CONTROL" ]; then
        fail 'private control directory is not a real directory; uninstall cleanup is incomplete.'
        exit 1
    fi
    if control stop >/dev/null 2>&1; then
        printf 'SyncExtend: requested a graceful stop of the authenticated owner.\n'
    fi
    attempt=0
    while ! control wait-stopped >/dev/null 2>&1; do
        attempt=$((attempt + 1))
        [ "$attempt" -lt 30 ] || {
            fail 'the authenticated service did not reach its stopped state; uninstall cleanup is incomplete.'
            exit 1
        }
        sleep 1
    done
    printf 'SyncExtend: authenticated service stop completed.\n'
fi
printf 'SyncExtend: persistent /data/adb/sync-extend and all user files are preserved.\n'
