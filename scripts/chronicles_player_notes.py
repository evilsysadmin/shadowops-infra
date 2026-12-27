#!/usr/bin/env python3
"""Staging-only player note metadata validation; no network or publication authority."""
import hashlib
import json
from pathlib import Path
import sys
import project_player_release_notes as notes


def validate_dist(root, sha):
    root = Path(root)
    manifest_path = root / 'release.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    if not isinstance(manifest, dict) or manifest.get('build') != sha or not notes.SHA.fullmatch(sha):
        raise ValueError('Wrong staging release identity')
    path = root / notes.PATH
    if not path.exists() and not path.is_symlink():
        if 'player_notes' in manifest:
            raise ValueError('Notes receipt has no file')
        return None
    if path.is_symlink() or not path.is_file() or not 1 <= path.stat().st_size <= notes.MAX_BYTES:
        raise ValueError('Invalid staging notes file size or type')
    raw=path.read_bytes()
    notes.validate(raw,sha)
    receipt={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
    if manifest.get('player_notes')!=receipt:
        raise ValueError('Staging notes receipt differs from exact file')
    return receipt


def verify_manifest(root, sha, published):
    receipt=validate_dist(root,sha)
    manifest=json.loads(Path(published).read_text(encoding='utf-8'))
    if (not isinstance(manifest,dict) or manifest.get('build')!=sha or
        ('player_notes' in manifest)!=(receipt is not None) or manifest.get('player_notes')!=receipt):
        raise ValueError('Published staging notes receipt differs from admitted build')
    return receipt


def main(argv):
    try:
        if len(argv)==3:receipt=validate_dist(argv[1],argv[2])
        elif len(argv)==4:receipt=verify_manifest(argv[1],argv[2],argv[3])
        else:raise ValueError('Invalid staging notes invocation')
        print('CHRONICLES_STAGING_PLAYER_NOTES_RECEIPT_OK present='+str(receipt is not None).lower())
    except (OSError,ValueError,TypeError):
        print('CHRONICLES_STAGING_PLAYER_NOTES_BLOCKED',file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':raise SystemExit(main(sys.argv))
