"""Optional SHA-pinned player notes and reviewed staging-only UI injection."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import urllib.error
import urllib.request

import bridgesquad_source_snapshot as snapshot
import project_player_release_notes as common

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = 'player-release-notice.js'
SCRIPT_PATH = ROOT / 'assets' / 'bridge-staging' / SCRIPT
JOURNAL = '/player-release-journal.json'
EXTRA_FILES = {common.PATH, SCRIPT}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def receipt(data):
    return {'sha256': digest(data), 'bytes': len(data)}


def fetch_journal(sha, *, opener=None):
    if not common.SHA.fullmatch(sha):
        raise ValueError('Invalid source SHA')
    url = snapshot.RAW + sha + JOURNAL
    client = opener or urllib.request.build_opener(snapshot.NoRedirect())
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'ShadowOps-BridgeSquad-SHA-Snapshot/1.0'})
    try:
        with client.open(req, timeout=15) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError('Journal source rejected')
            raw = response.read(common.MAX_BYTES + 1)
    except urllib.error.HTTPError as error:
        if error.code == 404 and error.geturl() == url:
            return None
        raise ValueError('Journal source unavailable') from None
    except (OSError, TimeoutError):
        raise ValueError('Journal source unavailable') from None
    return raw


def stamp(raw, sha):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 3900:
        raise ValueError('Invalid player journal')
    rows = json.loads(raw.decode('utf-8'), object_pairs_hook=common._unique_pairs)
    data = (json.dumps({'schema': 1, 'source_sha': sha, 'entries': rows}, ensure_ascii=False,
                       separators=(',', ':')) + '\n').encode('utf-8')
    common.validate(data, sha)
    return data


def tag(notes, sha):
    rows = common.validate(notes, sha)['entries']
    ids = ','.join(row['id'] for row in rows)
    return (f'<script defer src="/{SCRIPT}" data-source-sha="{sha}" data-note-ids="{ids}"></script>\n').encode('ascii')


def inject(html, notes, sha):
    if html.count(b'</body>') != 1 or SCRIPT.encode() in html:
        raise ValueError('Unique staging injection point required')
    return html.replace(b'</body>', tag(notes, sha) + b'</body>')


def recover(html, notes, sha):
    injection = tag(notes, sha)
    if html.count(injection) != 1:
        raise ValueError('Staging update injection mismatch')
    raw = html.replace(injection, b'')
    if inject(raw, notes, sha) != html:
        raise ValueError('Staging source HTML mismatch')
    return raw


def trusted_script():
    if SCRIPT_PATH.is_symlink() or not SCRIPT_PATH.is_file():
        raise ValueError('Missing reviewed staging notice')
    data = SCRIPT_PATH.read_bytes()
    if not 0 < len(data) <= 16384:
        raise ValueError('Invalid staging notice size')
    return data
