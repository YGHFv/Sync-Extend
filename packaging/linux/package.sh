#!/bin/sh
# Offline Linux package assembler. It only packages an already-built local syncd.
set -eu

usage() {
    cat <<'EOF'
Usage: package.sh --target x86_64|aarch64 --syncd PATH --output-dir DIR \\
  --source-commit HEX --source-tree HEX

Packages the adjacent systemd user launcher and unit with an existing Linux
syncd binary. No compiler, download, deployment config, or identity is used.
The executable ELF64 structure and Linux GNU/musl interpreter must match the
explicit target. Android/Bionic and static ELF inputs are unsupported. The resulting
tar contains SOURCE.json and a fixed MANIFEST.sha256, plus a sibling archive SHA-256 file.
Git, GNU tar, sha256sum, Python 3, install, mktemp, cmp, and a POSIX shell are required.
Python is used only on the packaging host, not by the installed client.
The source IDs must match the adjacent clean tracked Git checkout.
They identify package source inputs; this script does not certify that the
caller-supplied binary was compiled from that tree.
ELF validation does not certify libc, kernel baseline, or runtime compatibility;
these remain the operator's responsibility. Existing outputs are never overwritten.
EOF
}

fail() {
    printf 'Linux package: %s\n' "$*" >&2
    exit 1
}

target=
syncd_input=
output_input=
source_commit=
source_tree=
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
        --source-commit)
            [ "$#" -ge 2 ] && [ -z "$source_commit" ] || { usage >&2; exit 2; }
            source_commit=$2
            shift 2
            ;;
        --source-tree)
            [ "$#" -ge 2 ] && [ -z "$source_tree" ] || { usage >&2; exit 2; }
            source_tree=$2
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
    x86_64|aarch64) ;;
    '') usage >&2; exit 2 ;;
    *) fail "unsupported target '$target' (choose x86_64 or aarch64)" ;;
esac
[ -n "$syncd_input" ] && [ -n "$output_input" ] &&
    [ -n "$source_commit" ] && [ -n "$source_tree" ] || { usage >&2; exit 2; }
case "$source_commit:$source_tree" in
    *[!0-9a-f:]*) fail 'source commit and tree must be lowercase hexadecimal object IDs' ;;
esac
[ "${#source_commit}" -eq 40 ] && [ "${#source_tree}" -eq 40 ] ||
    fail 'source commit and tree must be full 40-character Git object IDs'

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd -P) || fail 'cannot resolve package source directory'
source_root=$(CDPATH= cd -- "$script_dir/../.." 2>/dev/null && pwd -P) || fail 'cannot resolve source root'
launcher=$script_dir/sync-extend-client
unit=$script_dir/sync-extend.service

verify_source() {
    [ -z "$(git -C "$source_root" rev-parse --show-prefix)" ] || fail 'package must reside at its Git source root'
    actual_commit=$(git -C "$source_root" rev-parse --verify HEAD) || fail 'cannot read source commit'
    actual_tree=$(git -C "$source_root" rev-parse --verify 'HEAD^{tree}') || fail 'cannot read source tree'
    [ "$actual_commit" = "$source_commit" ] && [ "$actual_tree" = "$source_tree" ] ||
        fail 'declared source commit/tree differ from the adjacent Git checkout'
    tracked_status=$(git -C "$source_root" status --porcelain --untracked-files=no) || fail 'cannot inspect tracked source status'
    [ -z "$tracked_status" ] || fail 'package creation requires a clean tracked source checkout'
    # Check each actual input against its committed blob as well as status, so
    # assume-unchanged flags cannot conceal altered package source files.
    for input in packaging/linux/package.sh packaging/linux/verify-elf.py packaging/linux/sync-extend-client packaging/linux/sync-extend.service; do
        [ -f "$source_root/$input" ] && [ ! -L "$source_root/$input" ] || fail 'package source is not a regular file'
        expected_blob=$(git -C "$source_root" rev-parse --verify "$source_commit:$input") || fail 'package input is absent from the declared tree'
        actual_blob=$(git -C "$source_root" hash-object --path="$input" "$source_root/$input") || fail 'cannot bind package source bytes'
        [ "$actual_blob" = "$expected_blob" ] || fail 'package input differs from its declared Git tree'
    done
}
command -v git >/dev/null 2>&1 || fail 'Git is required to verify source provenance'
verify_source
[ -f "$launcher" ] && [ ! -L "$launcher" ] || fail 'launcher source is missing or is a symlink'
[ -f "$unit" ] && [ ! -L "$unit" ] || fail 'systemd unit source is missing or is a symlink'
[ -f "$syncd_input" ] && [ ! -L "$syncd_input" ] && [ -x "$syncd_input" ] ||
    fail 'syncd must be an existing executable regular file, not a symlink'
syncd_dir=$(CDPATH= cd -- "$(dirname -- "$syncd_input")" 2>/dev/null && pwd -P) || fail 'cannot resolve syncd parent directory'
syncd=$syncd_dir/$(basename -- "$syncd_input")

command -v python3 >/dev/null 2>&1 || fail 'Python 3 is required to verify Linux ELF inputs'
binary_interpreter=$(python3 "$script_dir/verify-elf.py" --target "$target" "$syncd") ||
    fail 'syncd failed Linux GNU/musl ELF validation'

for tool in tar sha256sum install mktemp awk ln grep cmp; do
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
staged_interpreter=$(python3 "$script_dir/verify-elf.py" --target "$target" "$stage_dir/syncd") ||
    fail 'staged syncd failed Linux GNU/musl ELF validation'
[ "$staged_interpreter" = "$binary_interpreter" ] || fail 'staged Linux interpreter changed'
launcher_digest=$(sha256sum -- "$stage_dir/sync-extend-client" | awk '{print $1}') || fail 'cannot hash launcher'
unit_digest=$(sha256sum -- "$stage_dir/sync-extend.service" | awk '{print $1}') || fail 'cannot hash service unit'
syncd_digest=$(sha256sum -- "$stage_dir/syncd" | awk '{print $1}') || fail 'cannot hash syncd'
cmp -s -- "$launcher" "$stage_dir/sync-extend-client" &&
    cmp -s -- "$unit" "$stage_dir/sync-extend.service" &&
    cmp -s -- "$syncd" "$stage_dir/syncd" || fail 'an input changed while being staged'
launcher_bytes=$(wc -c < "$stage_dir/sync-extend-client") || fail 'cannot size launcher'
unit_bytes=$(wc -c < "$stage_dir/sync-extend.service") || fail 'cannot size service unit'
syncd_bytes=$(wc -c < "$stage_dir/syncd") || fail 'cannot size syncd'
cat > "$stage_dir/SOURCE.json" <<EOF
{"format_version":1,"application":"SyncExtend","source_commit":"$source_commit","source_tree":"$source_tree","target":"$target","binary_build_provenance":"unverified_external_input","binary_abi_validation":"ELF64 structure and Linux GNU/musl interpreter; runtime compatibility unverified","binary_interpreter":"$binary_interpreter","package_files":[{"path":"sync-extend-client","sha256":"$launcher_digest","bytes":$launcher_bytes},{"path":"sync-extend.service","sha256":"$unit_digest","bytes":$unit_bytes},{"path":"syncd","sha256":"$syncd_digest","bytes":$syncd_bytes}]}
EOF
(
    cd -- "$stage_dir"
    for file in SOURCE.json sync-extend-client sync-extend.service syncd; do
        file_digest=$(sha256sum -- "$file" | awk '{print $1}') || exit 1
        [ "${#file_digest}" -eq 64 ] || exit 1
        printf '%s  %s\n' "$file_digest" "$file" || exit 1
    done > MANIFEST.sha256
) || fail 'cannot write package manifest'

archive_tmp=$(mktemp "$output_dir/.$archive_name.XXXXXX") || fail 'cannot stage archive in output directory'
tar --format=ustar --mtime='@0' --owner=0 --group=0 --numeric-owner --mode=0644 \
    -cf "$archive_tmp" -C "$stage_dir" MANIFEST.sha256 SOURCE.json sync-extend.service ||
    fail 'cannot create package metadata and unit archive entries'
tar --format=ustar --mtime='@0' --owner=0 --group=0 --numeric-owner --mode=0755 \
    -rf "$archive_tmp" -C "$stage_dir" sync-extend-client syncd ||
    fail 'cannot create package archive'
checksum_tmp=$(mktemp "$output_dir/.$checksum_name.XXXXXX") || fail 'cannot stage archive checksum'
digest=$(sha256sum "$archive_tmp" | awk '{print $1}') || fail 'cannot calculate archive checksum'
[ "${#digest}" -eq 64 ] || fail 'sha256sum returned an invalid digest'
printf '%s  %s\n' "$digest" "$archive_name" > "$checksum_tmp" || fail 'cannot write archive checksum'

# Recheck after archive assembly and before either public output is linked.
verify_source
cmp -s -- "$launcher" "$stage_dir/sync-extend-client" &&
    cmp -s -- "$unit" "$stage_dir/sync-extend.service" &&
    cmp -s -- "$syncd" "$stage_dir/syncd" || fail 'an input changed before publication'
ln -- "$archive_tmp" "$archive" || fail 'cannot publish archive without overwriting an existing file'
rm -f -- "$archive_tmp" || fail 'cannot remove temporary archive link'
archive_tmp=
if ! ln -- "$checksum_tmp" "$checksum"; then
    fail "archive was created at $archive, but checksum publication failed"
fi
rm -f -- "$checksum_tmp" || fail 'cannot remove temporary checksum link'
checksum_tmp=
printf 'Created %s and %s\n' "$archive" "$checksum"
