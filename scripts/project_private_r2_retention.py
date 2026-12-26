#!/usr/bin/env python3
"""Retire the oldest private releases, only when the next one would not fit.

The bucket keeps every release until the storage budget is reached. Then whole
releases go, oldest upload first, and no more of them than the candidate needs.
Never retired: the candidate, the release the live source was stamped into, and
the two most recently uploaded others. Nothing is deleted unless the live
release is found and the whole plan makes the candidate fit.
"""
import json

import project_private_r2_publish as objects

SPARES = 2
MAX_INDEX = 1 << 20


class RetentionError(objects.PublishError):
    pass


def live_markers(sha):
    """The calls a game export may stamp into index.html with its source SHA.

    Bare until Black Protocol added player notes, which it passes after the SHA.
    """
    call = "mountReleaseNotice(" + json.dumps(sha)
    return ((call + ");").encode(), (call + ",document,window,").encode())


def _serves(s3, bucket, key, markers):
    try:
        body = s3.get_object(Bucket=bucket, Key=key)["Body"]
        try:
            data = body.read(MAX_INDEX + 1)
        finally:
            body.close()
    except Exception:
        raise RetentionError("Release entry page unreadable; nothing retired") from None
    if len(data) > MAX_INDEX:
        raise RetentionError("Release entry page too large; nothing retired")
    return any(marker in data for marker in markers)


def plan(s3, bucket, manifest, entries, live_sha):
    """Release IDs to retire, oldest first, with their keys. Empty when all fits."""
    uploaded = {}
    existing = objects.inventory(s3, bucket, manifest["profile"], uploaded=uploaded)
    new = sum(data["bytes"] for key, (_, data) in entries.items() if key not in existing)
    excess = sum(existing.values()) + new - objects.MAX_BUCKET_BYTES
    if excess <= 0:
        return existing, []
    releases = {}
    for key in existing:
        releases.setdefault(objects.RELEASE_KEY.fullmatch(key).group(1), []).append(key)
    markers = live_markers(live_sha)
    live = {release for release, keys in releases.items()
            for key in keys if key.endswith("/index.html") and _serves(s3, bucket, key, markers)}
    if not live:
        raise RetentionError("Live release not found in the bucket; nothing retired")
    if any(key not in uploaded for key in existing):
        raise RetentionError("Upload times unavailable; nothing retired")
    others = sorted((r for r in releases if r not in live and r != manifest["release"]),
                    key=lambda r: (max(uploaded[k] for k in releases[r]), r))
    retired = []
    for release in others[:-SPARES]:
        if excess <= 0:
            break
        retired.append((release, sorted(releases[release])))
        excess -= sum(existing[key] for key in releases[release])
    if excess > 0:
        raise RetentionError("Private bucket storage budget exceeded even after retention")
    return existing, retired


def retire(s3, bucket_client, manifest, entries, live_sha, *, guard):
    """Delete the planned releases. Returns their IDs."""
    bucket = bucket_client.bucket
    objects.require_private(bucket_client)
    existing, retired = plan(s3, bucket, manifest, entries, live_sha)
    if not retired:
        return []
    remaining = dict(existing)
    for release, keys in retired:
        guard()
        for key in keys:
            try:
                s3.delete_object(Bucket=bucket, Key=key)
            except Exception:
                raise RetentionError("Retirement uncertain; stop and re-inventory") from None
            del remaining[key]
    if objects.inventory(s3, bucket, manifest["profile"]) != remaining:
        raise RetentionError("Inventory differs after retirement; stop before upload")
    return [release for release, _ in retired]
