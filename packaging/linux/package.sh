#!/bin/sh
# Offline Linux package assembler. It only packages an already-built local syncd.
set -eu

usage() {
    cat <<'EOF'
Usage: package.sh --target x86_64|aarch64 --syncd PATH --output-dir DIR

Packages the adjacent systemd user launcher and unit with an existing Linux
syncd binary. No compiler, download, deployment config, or identity is used.
The ELF machine/class/endianness must match the explicit target. The resulting
tar contains a fixed MANIFEST.sha256 and gets a sibling archive SHA-256 file.
GNU tar, sha256sum, od, install, mktemp, and a POSIX shell are required.
Architecture is checked; libc, kernel baseline, and runtime compatibility are
the package operator's responsibility. Existing outputs are never overwritten.
EOF
}

fail() {
    printf 'Linux package: %s\n' "$*" >&2
    exit 1
}

target=
syncd_input=
output_input=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --target)
            [ "$#" -ge 2 ] && [ -z "$target" ] || { usage >&2; exit 2; }
            target=$2
            shift 2
            ;;
        --syncd)
            [ "$#" -ge 2 ] && [ -z "$syncd_input" ] || { usage >&2; exit 2; }
            syncd_input=$2
            shift 2
            ;;
        --output-dir)
            [ "$#" -ge 2 ] && [ -z "$output_input" ] || { usage >&2; exit 2; }
            output_input=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *) usage >&2; exit 2 ;;
    esac
done

case "$target" in
    x86_64) expected_machine=3e ;;
    aarch64) expected_machine=b7 ;;
    '') usage >&2; exit 2 ;;
    *) fail "unsupported target '$target' (choose x86_64 or aarch64)" ;;
esac
[ -n "$syncd_input" ] && [ -n "$output_input" ] || { usage >&2; exit 2; }

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd -P) || fail 'cannot resolve package source directory'
launcher=$script_dir/sync-extend-client
unit=$script_dir/sync-extend.service
[ -f "$launcher" ] && [ ! -L "$launcher" ] || fail 'launcher source is missing or is a symlink'
[ -f "$unit" ] && [ ! -L "$unit" ] || fail 'systemd unit source is missing or is a symlink'
[ -f "$syncd_input" ] && [ ! -L "$syncd_input" ] && [ -x "$syncd_input" ] ||
    fail 'syncd must be an existing executable regular file, not a symlink'
syncd_dir=$(CDPATH= cd -- "$(dirname -- "$syncd_input")" 2>/dev/null && pwd -P) || fail 'cannot resolve syncd parent directory'
syncd=$syncd_dir/$(basename -- "$syncd_input")

set -- $(LC_ALL=C od -An -v -N20 -t x1 "$syncd" 2>/dev/null) || fail 'cannot inspect syncd ELF header'
[ "$#" -eq 20 ] || fail 'syncd is not a complete ELF executable'
[ "$1$2$3$4" = 7f454c46 ] || fail 'syncd is not an ELF executable'
[ "$5" = 02 ] && [ "$6" = 01 ] && [ "$7" = 01 ] ||
    fail 'syncd must be a 64-bit little-endian ELF executable'
case "$8" in 00|03) ;; *) fail 'syncd ELF OS ABI is not Linux/SYSV-compatible' ;; esac
case "${17}:${18}" in 02:00|03:00) ;; *) fail 'syncd ELF type is not executable or PIE' ;; esac
[ "${19}" = "$expected_machine" ] && [ "${20}" = 00 ] ||
    fail "syncd ELF machine does not match target $target"

for tool in od tar sha256sum install mktemp awk ln grep; do
    command -v "$tool" >/dev/null 2>&1 || fail "required package tool is unavailable: $tool"
done
tar --version 2>/dev/null | grep -q 'GNU tar' || fail 'GNU tar is required for stable package metadata'

mkdir -p -- "$output_input" || fail 'cannot create output directory'
[ -d "$output_input" ] && [ ! -L "$output_input" ] || fail 'output path must be a real directory'
output_dir=$(CDPATH= cd -- "$output_input" 2>/dev/null && pwd -P) || fail 'cannot resolve output directory'
archive_name=sync-extend-linux-$target.tar
checksum_name=$archive_name.sha256
archive=$output_dir/$archive_name
checksum=$output_dir/$checksum_name
[ ! -e "$archive" ] && [ ! -L "$archive" ] && [ ! -e "$checksum" ] && [ ! -L "$checksum" ] ||
    fail 'package output already exists; refusing to overwrite it'

stage_dir=
archive_tmp=
checksum_tmp=
cleanup() {
    [ -z "$stage_dir" ] || rm -rf -- "$stage_dir"
    [ -z "$archive_tmp" ] || rm -f -- "$archive_tmp"
    [ -z "$checksum_tmp" ] || rm -f -- "$checksum_tmp"
}
trap cleanup 0
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/sync-extend-linux-package.XXXXXX") || fail 'cannot create package staging directory'
install -m 0755 -- "$launcher" "$stage_dir/sync-extend-client" || fail 'cannot stage launcher'
install -m 0644 -- "$unit" "$stage_dir/sync-extend.service" || fail 'cannot stage systemd unit'
install -m 0755 -- "$syncd" "$stage_dir/syncd" || fail 'cannot stage syncd'
(
    cd -- "$stage_dir"
    for file in sync-extend-client sync-extend.service syncd; do
        file_digest=$(sha256sum -- "$file" | awk '{print $1}') || exit 1
        [ "${#file_digest}" -eq 64 ] || exit 1
        printf '%s  %s\n' "$file_digest" "$file" || exit 1
    done > MANIFEST.sha256
) || fail 'cannot write package manifest'

archive_tmp=$(mktemp "$output_dir/.$archive_name.XXXXXX") || fail 'cannot stage archive in output directory'
tar --format=ustar --mtime='@0' --owner=0 --group=0 --numeric-owner --mode=0644 \
    -cf "$archive_tmp" -C "$stage_dir" MANIFEST.sha256 sync-extend.service ||
    fail 'cannot create package metadata and unit archive entries'
tar --format=ustar --mtime='@0' --owner=0 --group=0 --numeric-owner --mode=0755 \
    -rf "$archive_tmp" -C "$stage_dir" sync-extend-client syncd ||
    fail 'cannot create package archive'
checksum_tmp=$(mktemp "$output_dir/.$checksum_name.XXXXXX") || fail 'cannot stage archive checksum'
digest=$(sha256sum "$archive_tmp" | awk '{print $1}') || fail 'cannot calculate archive checksum'
[ "${#digest}" -eq 64 ] || fail 'sha256sum returned an invalid digest'
printf '%s  %s\n' "$digest" "$archive_name" > "$checksum_tmp" || fail 'cannot write archive checksum'

ln -- "$archive_tmp" "$archive" || fail 'cannot publish archive without overwriting an existing file'
rm -f -- "$archive_tmp" || fail 'cannot remove temporary archive link'
archive_tmp=
if ! ln -- "$checksum_tmp" "$checksum"; then
    fail "archive was created at $archive, but checksum publication failed"
fi
rm -f -- "$checksum_tmp" || fail 'cannot remove temporary checksum link'
checksum_tmp=
printf 'Created %s and %s\n' "$archive" "$checksum"
