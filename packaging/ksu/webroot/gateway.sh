#!/system/bin/sh

# Only fixed operations, bounded hex requests, or one explicit inspect scope.
operation=webdav
preview_hex=
preview_space=
case "$#" in
    0) ;;
    1)
        case "$1" in
            preview-context|toggle-context|account-context) operation=$1 ;;
            *) exit 2 ;;
        esac
        ;;
    2)
        case "$1" in
            account|account-disclose)
                operation=$1
                preview_hex=$2
                case "$preview_hex" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#preview_hex}" -le 16384 ] && [ "$((${#preview_hex} % 2))" -eq 0 ] || exit 2
                ;;
            export-context)
                operation=export-context
                preview_space=$2
                case "$preview_space" in ''|*[!A-Za-z0-9_-]*) exit 2 ;; esac
                [ "${#preview_space}" -le 64 ] || exit 2
                ;;
            export)
                operation=export
                preview_hex=$2
                case "$preview_hex" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#preview_hex}" -le 65536 ] && [ "$((${#preview_hex} % 2))" -eq 0 ] || exit 2
                ;;
            toggle)
                operation=toggle
                preview_hex=$2
                case "$preview_hex" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#preview_hex}" -le 4096 ] && [ "$((${#preview_hex} % 2))" -eq 0 ] || exit 2
                ;;
            preview)
                operation=preview
                preview_hex=$2
                case "$preview_hex" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#preview_hex}" -le 131072 ] && [ "$((${#preview_hex} % 2))" -eq 0 ] || exit 2
                ;;
            preview-context)
                operation=preview-context
                preview_space=$2
                case "$preview_space" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#preview_space}" -eq 32 ] || exit 2
                ;;
            *) exit 2 ;;
        esac
        ;;
    5)
        [ "$1" = mkdir-once ] || exit 2
        operation=mkdir-once
        directory_space=$2
        directory_expected=$3
        directory_path=$4
        directory_seconds=$5
        case "$directory_space" in ''|*[!0-9a-f]*) exit 2 ;; esac
        [ "${#directory_space}" -eq 32 ] || exit 2
        case "$directory_expected" in ''|*[!0-9a-f]*) exit 2 ;; esac
        [ "${#directory_expected}" -eq 64 ] || exit 2
        case "$directory_seconds" in ''|0*|*[!0-9]*) exit 2 ;; esac
        [ "${#directory_seconds}" -le 3 ] && [ "$directory_seconds" -ge 6 ] && [ "$directory_seconds" -le 600 ] || exit 2
        LC_ALL=C
        export LC_ALL
        [ -n "$directory_path" ] && [ "${#directory_path}" -le 4096 ] || exit 2
        directory_without_controls=$(printf '%s' "$directory_path" | tr -d '\001-\037\177') || exit 2
        [ "$directory_path" = "$directory_without_controls" ] || exit 2
        # Full Unicode NFC/portable-name validation remains the Rust CLI gate.
        ;;
    6)
        if [ "$1" = delete-once ]; then
            operation=delete-once
            delete_space=$2
            delete_entry=$3
            delete_expected=$4
            delete_path=$5
            delete_seconds=$6
            for delete_id in "$delete_space" "$delete_entry"; do
                case "$delete_id" in ''|*[!0-9a-f]*) exit 2 ;; esac
                [ "${#delete_id}" -eq 32 ] || exit 2
            done
            case "$delete_expected" in ''|*[!0-9a-f]*) exit 2 ;; esac
            [ "${#delete_expected}" -eq 64 ] || exit 2
            case "$delete_seconds" in ''|0*|*[!0-9]*) exit 2 ;; esac
            [ "${#delete_seconds}" -le 3 ] && [ "$delete_seconds" -ge 6 ] && [ "$delete_seconds" -le 600 ] || exit 2
            LC_ALL=C
            export LC_ALL
            [ -n "$delete_path" ] && [ "${#delete_path}" -le 4096 ] || exit 2
            delete_without_controls=$(printf '%s' "$delete_path" | tr -d '\001-\037\177') || exit 2
            [ "$delete_path" = "$delete_without_controls" ] || exit 2
        else
        case "$1" in replace-inspect|replace-observe-native) operation=$1 ;; *) exit 2 ;; esac
        inspect_space=$2
        inspect_attempt=$3
        inspect_digest=$4
        inspect_path=$5
        inspect_seconds=$6
        for inspect_id in "$inspect_space" "$inspect_attempt"; do
            case "$inspect_id" in ''|*[!0-9a-f]*) exit 2 ;; esac
            [ "${#inspect_id}" -eq 32 ] || exit 2
        done
        case "$inspect_digest" in ''|*[!0-9a-f]*) exit 2 ;; esac
        [ "${#inspect_digest}" -eq 64 ] || exit 2
        case "$inspect_seconds" in ''|0*|*[!0-9]*) exit 2 ;; esac
        [ "${#inspect_seconds}" -le 3 ] && [ "$inspect_seconds" -ge 6 ] && [ "$inspect_seconds" -le 600 ] || exit 2
        # Byte bounds precede even the bounded control-character filter.
        # Full NFC/portable component semantics remain the Rust CLI's gate.
        LC_ALL=C
        export LC_ALL
        [ -n "$inspect_path" ] && [ "${#inspect_path}" -le 4096 ] || exit 2
        inspect_without_controls=$(printf '%s' "$inspect_path" | tr -d '\001-\037\177') || exit 2
        [ "$inspect_path" = "$inspect_without_controls" ] || exit 2
        fi
        ;;
    7)
        [ "$1" = copy-once ] || exit 2
        operation=copy-once
        copy_space=$2
        copy_entry=$3
        copy_expected=$4
        copy_source=$5
        copy_destination=$6
        copy_seconds=$7
        for copy_id in "$copy_space" "$copy_entry"; do
            case "$copy_id" in ''|*[!0-9a-f]*) exit 2 ;; esac
            [ "${#copy_id}" -eq 32 ] || exit 2
        done
        case "$copy_expected" in ''|*[!0-9a-f]*) exit 2 ;; esac
        [ "${#copy_expected}" -eq 64 ] || exit 2
        case "$copy_seconds" in ''|0*|*[!0-9]*) exit 2 ;; esac
        [ "${#copy_seconds}" -le 3 ] && [ "$copy_seconds" -ge 6 ] && [ "$copy_seconds" -le 600 ] || exit 2
        LC_ALL=C
        export LC_ALL
        for copy_path in "$copy_source" "$copy_destination"; do
            [ -n "$copy_path" ] && [ "${#copy_path}" -le 4096 ] || exit 2
            copy_without_controls=$(printf '%s' "$copy_path" | tr -d '\001-\037\177') || exit 2
            [ "$copy_path" = "$copy_without_controls" ] || exit 2
        done
        [ "$copy_source" != "$copy_destination" ] || exit 2
        # Full canonical/collision and native admission remain the Rust gate.
        ;;
    *) exit 2 ;;
esac
MODDIR=${0%/webroot/gateway.sh}
[ "$MODDIR" = /data/adb/modules/sync_extend ] || exit 1
. "$MODDIR/common.sh" || exit 1

unavailable() {
    if [ "$operation" = webdav ]; then
        printf '%s\n' '{"format_version":1,"webdav":null}'
    elif [ "$operation" = account ] || [ "$operation" = account-context ] || [ "$operation" = account-disclose ] || [ "$operation" = toggle ] || [ "$operation" = toggle-context ] || [ "$operation" = export ] || [ "$operation" = export-context ]; then
        printf '%s\n' '{"format_version":1,"scope":"fixed_ksu_instance","available":false,"configuration_changed":false,"service_started":false,"remote_backup_complete":false}'
    else
        printf '%s\n' '{"preview_context_format_version":2,"available":false,"reason":"configured_management_unavailable","restoration_performed":false,"native_authority":false,"cleanup_authority":false,"pending_resume_authority":false,"execution_available_from_preview":false}'
    fi
}

if ! module_enabled; then
    [ "$operation" != copy-once ] || exit 1
    [ "$operation" != delete-once ] || exit 1
    [ "$operation" != mkdir-once ] || exit 1
    [ "$operation" != replace-observe-native ] || exit 1
    [ "$operation" != replace-inspect ] || exit 1
    unavailable
    exit 0
fi

if [ "$operation" = copy-once ]; then
    [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
    exec "$MODDIR/bin/syncd" android-original-copy \
        --space-id "$copy_space" --source-entry-id "$copy_entry" --expected-snapshot "$copy_expected" \
        "--source=$copy_source" "--destination=$copy_destination" --seconds "$copy_seconds"
fi

if [ "$operation" = delete-once ]; then
    [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
    # Explicit local original-owner DELETE, not an HTTP credential or grant.
    exec "$MODDIR/bin/syncd" android-original-delete \
        --space-id "$delete_space" --entry-id "$delete_entry" --expected-snapshot "$delete_expected" \
        "--path=$delete_path" --seconds "$delete_seconds"
fi

if [ "$operation" = mkdir-once ]; then
    [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
    # Explicit local root administration, not an HTTP credential or grant.
    exec "$MODDIR/bin/syncd" android-original-mkcol \
        --space-id "$directory_space" --expected-snapshot "$directory_expected" \
        "--path=$directory_path" --seconds "$directory_seconds"
fi

if [ "$operation" = replace-observe-native ]; then
    [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
    exec "$MODDIR/bin/syncd" android-original-replace-observe-native \
        --space-id "$inspect_space" --attempt "$inspect_attempt" \
        --intent-digest "$inspect_digest" "--path=$inspect_path" --seconds "$inspect_seconds"
fi

if [ "$operation" = replace-inspect ]; then
    [ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
    # One foreground original. No deployment config, listener, retry, secret
    # request file or new deadline. --path= keeps a leading dash a literal.
    exec "$MODDIR/bin/syncd" android-original-replace-inspect \
        --space-id "$inspect_space" --attempt "$inspect_attempt" \
        --intent-digest "$inspect_digest" "--path=$inspect_path" --seconds "$inspect_seconds"
fi

load_config read-only || exit 1
if [ "$enabled" != true ] || [ "$mode" != deployment ]; then
    unavailable
    exit 0
fi

validate_deployment read-only || exit 1
[ -x "$MODDIR/bin/syncd" ] && [ ! -L "$MODDIR/bin/syncd" ] || exit 1
case "$operation" in
    account-context) exec "$MODDIR/bin/syncd" ksu-webdav-account --context ;;
    account) exec "$MODDIR/bin/syncd" ksu-webdav-account --request-hex "$preview_hex" ;;
    # Deliberate local secret output only to this one bridge invocation. Never
    # tee/log/cache it or include plaintext in arguments/environment.
    account-disclose) exec "$MODDIR/bin/syncd" ksu-webdav-account --disclose --request-hex "$preview_hex" ;;
    webdav) exec "$MODDIR/bin/syncd" deployment-check --config "$deployment_config" --describe-webdav ;;
    export-context) exec "$MODDIR/bin/syncd" ksu-webdav-export --context --export-name "$preview_space" ;;
    export) exec "$MODDIR/bin/syncd" ksu-webdav-export --request-hex "$preview_hex" ;;
    toggle-context) exec "$MODDIR/bin/syncd" ksu-webdav-toggle --context ;;
    toggle) exec "$MODDIR/bin/syncd" ksu-webdav-toggle --request-hex "$preview_hex" ;;
    preview-context)
        if [ -n "$preview_space" ]; then
            exec "$MODDIR/bin/syncd" management-restore-preview --deployment "$deployment_config" --context --space-id "$preview_space"
        fi
        exec "$MODDIR/bin/syncd" management-restore-preview --deployment "$deployment_config" --context
        ;;
    preview) exec "$MODDIR/bin/syncd" management-restore-preview --deployment "$deployment_config" --request-hex "$preview_hex" ;;
esac
