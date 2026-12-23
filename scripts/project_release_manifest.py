"""Common Infra-owned release manifest contract; no packaging or publication."""
import hashlib
import json

MAX_MANIFEST = 2 * 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_receipt(data: bytes) -> dict:
    return {"sha256": digest(data), "bytes": len(data)}


def matches_file(row, data: bytes) -> bool:
    return (isinstance(row, dict) and type(row.get("bytes")) is int
            and row == file_receipt(data))


def metadata(*, application, environment, source_sha, source_digest,
             authentication, files, source_repository=None):
    value = {
        "schema": 1, "application": application, "environment": environment,
        "source_sha": source_sha, "source_artifact_digest": source_digest,
        "authentication": dict(authentication), "files": dict(sorted(files.items())),
    }
    if source_repository is not None:
        value["source_repository"] = source_repository
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest field")
        result[key] = value
    return result


def read_manifest(path, *, error):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_MANIFEST:
            raise ValueError("Invalid manifest path or size")
        with path.open("rb") as stream:
            raw = stream.read(MAX_MANIFEST + 1)
        if not 0 < len(raw) <= MAX_MANIFEST:
            raise ValueError("Invalid manifest size")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs)
    except (OSError, ValueError, RecursionError):
        raise error("Invalid release manifest") from None


def verify_identity(value, *, application, environment, source_sha, source_digest,
                    authentication, error, source_repository=None):
    expected = metadata(application=application, environment=environment,
                        source_sha=source_sha, source_digest=source_digest,
                        authentication=authentication, files={},
                        source_repository=source_repository)
    if (not isinstance(value, dict) or set(value) != set(expected)
            or type(value["schema"]) is not int
            or any(value[key] != expected[key] for key in expected if key != "files")
            or type(value["authentication"].get("required")) is not bool):
        raise error("Wrong release identity or authentication")
    if not isinstance(value["files"], dict):
        raise error("Invalid release file manifest")
    return value["files"]


def write_manifest(path, value):
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
                    encoding="utf-8")
