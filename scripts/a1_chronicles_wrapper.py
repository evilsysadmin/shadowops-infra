"""Single fixed read-only wrapper observation for staging controller and deploy."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

from oci_control_plane import InventoryError

# A second *fixed*, non-privileged host read: one installed root-owned file.
# Never send a caller-controlled path, command, or trusted expected SHA to A1.
WRAPPER_COMMAND = """set -eu
helper=/usr/local/sbin/shadowops-chronicles-api
if [ ! -e "$helper" ] && [ ! -L "$helper" ]; then
  printf '%s\n' 'CHRONICLES_API_WRAPPER_MISSING'
  exit 0
fi
if [ ! -f "$helper" ] || [ -L "$helper" ] || [ ! -x "$helper" ] ||
   [ "$(stat -c %u -- "$helper")" != 0 ]; then
  printf '%s\n' 'CHRONICLES_API_WRAPPER_UNSAFE'
  exit 0
fi
mode="$(stat -c %a -- "$helper")"
case "$mode" in
  [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7]) ;;
  *) printf '%s\n' 'CHRONICLES_API_WRAPPER_UNSAFE'; exit 0 ;;
esac
if [ "$((0$mode & 022))" -ne 0 ]; then
  printf '%s\n' 'CHRONICLES_API_WRAPPER_UNSAFE'
  exit 0
fi
hash="$(sha256sum -- "$helper")"
printf 'CHRONICLES_API_WRAPPER_SHA256 %s\n' "${hash%% *}"
"""
WRAPPER_HASH = re.compile(r"CHRONICLES_API_WRAPPER_SHA256 ([0-9a-f]{64})")
WRAPPER_ABSENT = {"CHRONICLES_API_WRAPPER_MISSING", "CHRONICLES_API_WRAPPER_UNSAFE"}

def local_wrapper_digest() -> str:
    """Hash trusted checkout bytes, not a remote-supplied path."""
    source = Path(__file__).resolve().parents[1] / "host/chronicles-api-deploy.py"
    if not source.is_file() or source.is_symlink():
        raise InventoryError("Trusted Chronicles wrapper source missing or unsafe")
    return hashlib.sha256(source.read_bytes()).hexdigest()


def wrapper_verdict(output: str, expected_digest: str) -> str:
    """Convert an exact one-line host observation to a safe finite verdict."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise InventoryError("Invalid expected wrapper digest")
    lines = output.splitlines()
    if len(lines) != 1:
        raise InventoryError("Untrusted wrapper observation")
    if lines[0] in WRAPPER_ABSENT:
        return lines[0]
    match = WRAPPER_HASH.fullmatch(lines[0])
    if match is None:
        raise InventoryError("Untrusted wrapper observation")
    return ("CHRONICLES_API_WRAPPER_CURRENT" if match.group(1) == expected_digest
            else "CHRONICLES_API_WRAPPER_OUTDATED")


def staging_guard(expected_digest: str) -> str:
    """Embed the same finite observation in the admitted staging Run Command.

    The expected SHA-256 comes only from the reviewed checkout. A failed
    observation stops before the existing fixed sudo invocation. No raw
    host hash is emitted or interpreted as a shell argument.
    """
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise InventoryError("Invalid expected wrapper digest")
    return (
        'set +e\nobserved="$(\n' + WRAPPER_COMMAND + ')"\n'
        'probe_status=$?\nset -e\nif [ "$probe_status" -ne 0 ]; then\n'
        "  printf '%s\\n' 'CHRONICLES_API_OCI_DEPLOY_BLOCKED type=WrapperError reason=WRAPPER_UNVERIFIED' >&2\n"
        "  exit 66\n"
        "fi\n"
        'case "$observed" in\n'
        "  'CHRONICLES_API_WRAPPER_SHA256 " + expected_digest + "') ;;\n"
        "  CHRONICLES_API_WRAPPER_MISSING) printf '%s\\n' 'CHRONICLES_API_OCI_DEPLOY_BLOCKED type=WrapperError reason=WRAPPER_MISSING' >&2; exit 66 ;;\n"
        "  CHRONICLES_API_WRAPPER_UNSAFE) printf '%s\\n' 'CHRONICLES_API_OCI_DEPLOY_BLOCKED type=WrapperError reason=WRAPPER_UNSAFE' >&2; exit 66 ;;\n"
        '  *) if [[ "$observed" =~ ^CHRONICLES_API_WRAPPER_SHA256[[:space:]][a-f0-9]{64}$ ]]; then\n'
        "       printf '%s\\n' 'CHRONICLES_API_OCI_DEPLOY_BLOCKED type=WrapperError reason=WRAPPER_OUTDATED' >&2\n"
        "     else\n"
        "       printf '%s\\n' 'CHRONICLES_API_OCI_DEPLOY_BLOCKED type=WrapperError reason=WRAPPER_UNVERIFIED' >&2\n"
        "     fi; exit 66 ;;\n"
        "esac\n"
    )
