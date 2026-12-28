# Protected private R2 staging updates

The first publication workflow binds the isolated staging consumer and R2
bucket exactly once. Subsequent releases must use
`project-private-r2-update.yml`; never rerun the first binding.

1. Every push to the game's protected main produces an admitted web export.
2. Dispatch the Infra update on exact reviewed main, providing the project
   (`shadowops-black-protocol`), its currently published exact source SHA,
   the intended newer admitted source SHA and confirmation
   `UPDATE_PRIVATE_R2_STAGING`.
3. The update verifies strict forward source ancestry, exact domain
   ownership, existing private bindings and canonical guest denial. It
   rechecks the canonical SHA/UUID/tag before and after the create-only
   runtime upload and before one Worker-only Pages deploy.
4. An exact canonical composite receipt and guest denial on canonical and
   old/new aliases is mandatory. The private release inventory remains
   private. The prior deployment ID is printed before any write. An
   ambiguous write or delete is not retried; inspect the canonical receipt
   and the bucket before doing anything else.

## Retention

Old releases stay until the next one would not fit the bucket's 1 GiB
budget. Only then, before uploading, the update deletes whole releases,
oldest upload first and no more than the new one needs. It never deletes:

- the release being published;
- the live release, found by the source SHA stamped into its `index.html`;
- the two most recently uploaded releases besides those.

If the live release cannot be found, or the new release would still not fit,
nothing is deleted and the update stops. A Pages rollback is only good for a
deployment whose release is still in the bucket.

The compiled Worker serves `/release.json` only after live session
authorization. It contains the pinned source SHA, release identity and
staging authentication contract, not object keys or credentials. The
game browser monitors its embedded export SHA, renews a transient 401
silently once, and offers reload only on user request. A successful
deployment receipt is not authenticated gameplay; confirm a real open
tab sees a real newer release before marking the notification proven.

Every response is `no-store` except, for Black Protocol only, `index.wasm` and
`index.pck` (`REVALIDATED` in `scripts/project_private_r2_worker.py`). Those are
`private, no-cache`: the browser keeps them on the player's disk and asks again
each time, so the gate authorizes the live session before answering 304. The
`ETag` is the file's content digest, and ranges stay refused
(`Accept-Ranges: none`). Signing out does not delete the copy on disk; it only
stops the game from being served with it.

## Delivery on push

The shared staging signal (`docs/game-staging-notification.md`) requests this
update after a green `web-export.yml` push run, with `previous_sha` empty. The
publisher then reads the live source from the canonical deployment. It does
nothing when the candidate is already live or live has moved past it, and every
other check above applies unchanged.

Bursts supersede: the game cancels its older export, and this workflow's
concurrency group lets the running publication finish while only the newest
request waits. This is deliberate and differs from the `queue: max` contract in
`docs/game-deployment-queue.md`: intermediate builds are not wanted.

## Tactics of Matthias: expand the same routine publisher

After the first protected publication has proved the canonical source and
guest denial, the owner dispatcher accepts the exact staging-only command

```
/shadowops staging backend-r2-update tactics-of-matthias <infra-main-sha> <new-source-main-sha> <currently-live-source-sha>
```

This reuses the same create-only R2/object and Worker-only transition as the
existing Black Protocol updater, with current-main and explicit predecessor
fences. It does not repeat first binding, modify Identity/DNS or touch A1.
Tactics requires the existing signed-origin refusal and the protected relay
guest refusal before and after the change. All Vite generations are preserved:
the storage budget blocks instead of retiring anything under the Godot-specific
retention rule. An ambiguous postflight is inspected, never blindly retried.
A canonical receipt and guest denial are not authenticated gameplay proof.
Black Protocol's existing entrypoint, retention and queued source handling
remain unchanged. No production path is admitted.

### Live authenticated Tactics proof

The fixed owner dispatcher accepts
`/shadowops staging tactics-browser-verify <infra-main-sha> <source-main-sha> <release-id>`.
The existing staging `portal_e2e` fixture logs in through the real Identity,
opens the canonical game on desktop and a fresh mobile browser, checks the
same server-assigned campaign/checkpoint without submitting any game action,
and validates the exact protected release-notes digest. The app itself may
create the fixture's default campaign on first access. Both sessions log out
and close. No raw account, checkpoint, cookie, credential, screenshot, trace or
browser state is logged or uploaded. This is separate from deployment,
provides no mutation permission for production, and can be repeated after
a new release without republishing it.
