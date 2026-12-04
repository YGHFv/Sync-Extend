#!/usr/bin/env python3
"""Assemble two verified local OCI archives, without Docker or registry access.

Requires Python 3.9+ and a filesystem supporting same-directory hard links.
Inputs must be uncompressed USTAR layouts with one OCI image each. PAX/GNU
extensions, foreign layers, external URLs, attestations and nested indexes are
unsupported. Layer bytes are verified by digest, never extracted or executed.
This checks archive integrity and declared platforms, not signatures, source
provenance, layer diff IDs, payload architecture or runtime compatibility.
"""

import argparse
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
import tempfile


INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYERS = {"application/vnd.oci.image.layer.v1.tar",
          "application/vnd.oci.image.layer.v1.tar+gzip",
          "application/vnd.oci.image.layer.v1.tar+zstd"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
BLOB = re.compile(r"blobs/sha256/[0-9a-f]{64}\Z")
CHUNK = 1024 * 1024
MAX_JSON = CHUNK
MAX_MEMBERS = 4096
MAX_LAYERS = 512
MAX_ARCHIVE = 8 * 1024**3
MAX_MERGED = 16 * 1024**3


class Refused(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode() + b"\n"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parse_json(data):
    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_constant=lambda _: require(False, "nonfinite JSON"))

    def inspect(node, depth=0):
        require(depth <= 64, "JSON nesting limit exceeded")
        if isinstance(node, dict):
            require("urls" not in node, "external URLs are unsupported")
            for child in node.values():
                inspect(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                inspect(child, depth + 1)
        elif isinstance(node, float):
            require(math.isfinite(node), "nonfinite JSON")
    inspect(value)
    require(isinstance(value, dict), "JSON object required")
    return value


def keys(value, required, optional=()):
    require(isinstance(value, dict) and set(required) <= value.keys()
            and value.keys() <= set(required) | set(optional),
            "missing or unsupported OCI metadata fields")
    if "annotations" in value:
        annotations = value["annotations"]
        require(isinstance(annotations, dict) and all(
            isinstance(k, str) and isinstance(v, str) for k, v in annotations.items()),
            "annotations must map strings to strings")


def unchanged(before, after, path_check=False):
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns")
    # Windows Python versions can expose creation time in lstat but last-write
    # time in fstat's legacy ctime field. Compare ctime between FDs consistently;
    # retain it for path comparisons on POSIX as well.
    if not path_check or os.name != "nt":
        fields += ("st_ctime_ns",)
    return all(getattr(before, key) == getattr(after, key) for key in fields)


class Archive:
    def __init__(self, path, platform, limit):
        self.path, self.platform = Path(path), platform
        before = os.lstat(self.path)
        require(stat.S_ISREG(before.st_mode), "input must be a regular non-symlink file")
        # Avoid serving stale buffered bytes when rehashing during assembly.
        self.stream = self.path.open("rb", buffering=0)
        try:
            self.initial = os.fstat(self.stream.fileno())
            require(unchanged(before, self.initial, path_check=True), "input changed while opening")
            self.length = self.initial.st_size
            require(1024 <= self.length <= limit and self.length % 512 == 0,
                    "archive size outside the configured bound or not block aligned")
            self.members = {}
            self.scan()
            self.verify()
            self.recheck()
        except BaseException:
            self.stream.close()
            raise

    def read(self, offset, size):
        require(0 <= offset <= self.length and 0 <= size <= self.length - offset,
                "tar member exceeds archive length")
        self.stream.seek(offset)
        data = self.stream.read(size)
        require(len(data) == size, "input truncated while reading")
        return data

    def scan(self):
        offset = 0
        seen = set()
        while offset + 512 <= self.length:
            header = self.read(offset, 512)
            if header == bytes(512):
                require(self.length - offset <= 10240, "excessive trailing tar padding")
                require(self.read(offset + 512, 512) == bytes(512),
                        "tar requires two end blocks")
                offset += 1024
                while offset < self.length:
                    data = self.read(offset, min(CHUNK, self.length - offset))
                    require(not any(data), "nonzero data after tar end marker")
                    offset += len(data)
                break
            require(header[257:265] == b"ustar\x0000", "only plain USTAR headers supported")
            member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            require(len(seen) < MAX_MEMBERS, "tar member limit exceeded")
            name = member.name
            require(name and name not in seen and "\\" not in name
                    and not name.startswith("/") and ".." not in name.split("/")
                    and "." not in name.split("/") and "//" not in name,
                    "duplicate or unsafe tar path")
            seen.add(name)
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)
                    and not member.linkname, "tar links, special files and extensions unsupported")
            require(member.size >= 0, "negative tar size")
            if member.isdir():
                require(name in ("blobs", "blobs/sha256") and member.size == 0,
                        "unexpected tar directory")
            else:
                require(name in ("oci-layout", "index.json") or BLOB.fullmatch(name),
                        "unexpected tar file")
                self.members[name] = (offset + 512, member.size)
            padded = (member.size + 511) // 512 * 512
            require(padded <= self.length - offset - 512, "truncated tar payload")
            if padded != member.size:
                require(not any(self.read(offset + 512 + member.size, padded - member.size)),
                        "nonzero tar member padding")
            offset += 512 + padded
        else:
            raise Refused("missing tar end marker")

    def metadata(self, path):
        require(path in self.members, "missing OCI metadata or blob")
        offset, size = self.members[path]
        require(size <= MAX_JSON, "OCI JSON byte limit exceeded")
        return parse_json(self.read(offset, size))

    def descriptor(self, desc, allowed, platform=False):
        keys(desc, ("mediaType", "digest", "size"),
             ("annotations", "platform") if platform else ("annotations",))
        require(isinstance(desc["mediaType"], str) and desc["mediaType"] in allowed
                and isinstance(desc["digest"], str)
                and DIGEST.fullmatch(desc["digest"])
                and type(desc["size"]) is int and desc["size"] >= 0,
                "unsupported media type, digest or descriptor size")
        path = "blobs/sha256/" + desc["digest"][7:]
        require(path in self.members and self.members[path][1] == desc["size"],
                "missing blob or descriptor size mismatch")
        self.reachable.add(path)
        if path not in self.hashed:
            offset, size = self.members[path]
            digest = hashlib.sha256()
            while size:
                data = self.read(offset, min(CHUNK, size))
                digest.update(data)
                offset, size = offset + len(data), size - len(data)
            require(digest.hexdigest() == desc["digest"][7:], "blob digest mismatch")
            self.hashed.add(path)
        return path

    def verify(self):
        require(self.metadata("oci-layout") == {"imageLayoutVersion": "1.0.0"},
                "unsupported OCI layout version")
        index = self.metadata("index.json")
        keys(index, ("schemaVersion", "mediaType", "manifests"), ("annotations",))
        require(type(index["schemaVersion"]) is int and index["schemaVersion"] == 2
                and index["mediaType"] == INDEX and isinstance(index["manifests"], list)
                and len(index["manifests"]) == 1, "one OCI image manifest required")
        self.reachable, self.hashed = set(), set()
        desc = index["manifests"][0]
        path = self.descriptor(desc, {MANIFEST}, platform=True)
        platform = desc.get("platform")
        keys(platform, ("os", "architecture"), ("variant",))
        require(platform["os"] == "linux" and platform["architecture"] == self.platform
                and ("variant" not in platform or
                     self.platform == "arm64" and platform["variant"] == "v8"),
                "input platform differs from its assigned Linux architecture")
        manifest = self.metadata(path)
        keys(manifest, ("schemaVersion", "mediaType", "config", "layers"), ("annotations",))
        require(type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 2
                and manifest["mediaType"] == MANIFEST, "invalid OCI image manifest")
        config_path = self.descriptor(manifest["config"], {CONFIG})
        config = self.metadata(config_path)
        keys(config, ("architecture", "os", "rootfs"),
             ("variant", "created", "author", "config", "history"))
        require(config.get("os") == "linux" and config.get("architecture") == self.platform
                and ("variant" not in config or self.platform == "arm64"
                     and config["variant"] == "v8"), "actual config platform mismatch")
        layers = manifest["layers"]
        require(isinstance(layers, list) and len(layers) <= MAX_LAYERS, "layer count exceeded")
        rootfs = config.get("rootfs")
        keys(rootfs, ("type", "diff_ids"))
        require(rootfs["type"] == "layers" and isinstance(rootfs["diff_ids"], list)
                and len(rootfs["diff_ids"]) == len(layers) and all(
                    isinstance(d, str) and DIGEST.fullmatch(d) for d in rootfs["diff_ids"]),
                "invalid layer diff ID inventory")
        for layer in layers:
            self.descriptor(layer, LAYERS)
        require(set(self.members) == self.reachable | {"oci-layout", "index.json"},
                "unreferenced blob or extra image data")
        self.output_descriptor = {key: desc[key] for key in ("mediaType", "digest", "size")}
        self.output_descriptor["platform"] = {"os": "linux", "architecture": self.platform}
        if "variant" in platform:
            self.output_descriptor["platform"]["variant"] = platform["variant"]

    def recheck(self):
        require(unchanged(self.initial, os.fstat(self.stream.fileno()))
                and unchanged(self.initial, os.lstat(self.path), path_check=True),
                "input archive changed")


def equal_blob(left, right, path):
    lo, size = left.members[path]
    ro, other_size = right.members[path]
    require(size == other_size, "shared digest has inconsistent size")
    while size:
        count = min(CHUNK, size)
        require(left.read(lo, count) == right.read(ro, count), "shared digest has inconsistent bytes")
        lo, ro, size = lo + count, ro + count, size - count


class VerifiedCopy:
    def __init__(self, stream, size):
        self.stream, self.remaining = stream, size
        self.digest = hashlib.sha256()

    def read(self, size):
        require(0 <= size <= CHUNK and size <= self.remaining, "copy read exceeds blob bounds")
        data = self.stream.read(size)
        require(len(data) == size, "blob changed or was truncated during copy")
        self.digest.update(data)
        self.remaining -= size
        return data


def assemble(archives, destination, limit):
    blobs = {}
    for archive in archives:
        for path in sorted(archive.reachable):
            if path in blobs:
                equal_blob(blobs[path], archive, path)
            else:
                blobs[path] = archive
    require(sum(a.members[p][1] for p, a in blobs.items()) <= limit,
            "merged blob byte limit exceeded")
    index = canonical({"schemaVersion": 2, "mediaType": INDEX,
                       "manifests": [a.output_descriptor for a in archives]})
    destination = Path(os.path.abspath(destination))
    require(destination.parent.is_dir() and not os.path.lexists(destination),
            "output needs an existing parent and a new path")
    fd, temporary = tempfile.mkstemp(prefix=".sync-extend-oci-", suffix=".tar",
                                     dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as output:
                def add(path, size, data):
                    member = tarfile.TarInfo(path)
                    member.size, member.mode = size, 0o644
                    output.addfile(member, data)
                layout = canonical({"imageLayoutVersion": "1.0.0"})
                add("oci-layout", len(layout), io.BytesIO(layout))
                add("index.json", len(index), io.BytesIO(index))
                for path, archive in sorted(blobs.items()):
                    offset, size = archive.members[path]
                    archive.stream.seek(offset)
                    verified = VerifiedCopy(archive.stream, size)
                    add(path, size, verified)
                    require(verified.remaining == 0 and verified.digest.hexdigest() == path[13:],
                            "blob digest changed during output copy")
            stream.flush()
            os.fsync(stream.fileno())
        for archive in archives:
            archive.recheck()
        digest = hashlib.sha256()
        with open(temporary, "rb") as stream:
            while data := stream.read(CHUNK):
                digest.update(data)
        # An exclusive hard link publishes complete bytes atomically and never
        # replaces an output created while validation or assembly was running.
        os.link(temporary, destination)
        return {"format_version": 1, "output": str(destination),
                "artifact_sha256": digest.hexdigest(),
                "index_digest": "sha256:" + hashlib.sha256(index).hexdigest(),
                "manifests": [a.output_descriptor for a in archives],
                "blob_count": len(blobs), "registry_published": False,
                "signature_verified": False, "runtime_tested": False}
    finally:
        os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--amd64", required=True, help="existing single linux/amd64 OCI tar")
    parser.add_argument("--arm64", required=True, help="existing single linux/arm64 OCI tar")
    parser.add_argument("--output", required=True, help="new local OCI tar; never overwritten")
    parser.add_argument("--max-archive-bytes", type=int, default=MAX_ARCHIVE,
                        help="per-input limit, at most 8 GiB")
    parser.add_argument("--max-merged-blob-bytes", type=int, default=MAX_MERGED,
                        help="unique output blob limit, at most 16 GiB")
    args = parser.parse_args()
    archives = []
    try:
        require(1024 <= args.max_archive_bytes <= MAX_ARCHIVE
                and 0 <= args.max_merged_blob_bytes <= MAX_MERGED, "invalid resource limits")
        require(not os.path.lexists(args.output), "output already exists")
        for path, platform in ((args.amd64, "amd64"), (args.arm64, "arm64")):
            archives.append(Archive(path, platform, args.max_archive_bytes))
        print(json.dumps(assemble(archives, args.output, args.max_merged_blob_bytes), indent=2))
    except (OSError, ValueError, tarfile.TarError, RecursionError) as error:
        print(f"OCI assembly refused: {error}", file=sys.stderr)
        return 1
    finally:
        for archive in archives:
            archive.stream.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
