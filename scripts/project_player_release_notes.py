"""Optional, informational player-facing notes tied to an immutable source SHA."""
import json
import re
import unicodedata

PATH = "release-notes.json"
MAX_BYTES = 4096
MAX_ITEMS = 12
SHA = re.compile(r"[0-9a-f]{40}\Z")
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
KINDS = {"new", "improvement", "fix"}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Invalid player release notes")
        result[key] = value
    return result


def validate(data: bytes, source_sha: str) -> dict:
    """Reject invalid optional metadata using a fixed diagnostic, never its body."""
    try:
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_BYTES:
            raise ValueError()
        if not isinstance(source_sha, str) or not SHA.fullmatch(source_sha):
            raise ValueError()
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if (not isinstance(value, dict) or set(value) != {"schema", "source_sha", "entries"}
                or type(value["schema"]) is not int or value["schema"] != 1
                or value["source_sha"] != source_sha
                or not isinstance(value["entries"], list) or len(value["entries"]) > MAX_ITEMS):
            raise ValueError()
        seen = set()
        for row in value["entries"]:
            if (not isinstance(row, dict) or set(row) != {"id", "kind", "text"}
                    or not isinstance(row["id"], str) or not ID.fullmatch(row["id"])
                    or row["id"] in seen or not isinstance(row["kind"], str) or row["kind"] not in KINDS):
                raise ValueError()
            message = row["text"]
            if (not isinstance(message, str) or not 1 <= len(message) <= 160
                    or message != message.strip() or "<" in message or ">" in message
                    or "://" in message or any(unicodedata.category(c).startswith("C") for c in message)):
                raise ValueError()
            seen.add(row["id"])
        return value
    except (ValueError, TypeError, RecursionError):
        raise ValueError("Invalid player release notes") from None
