<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.9.0

You can now compare a completed desktop lookup with a saved snapshot without
sending another request. The CLI and desktop also make it clearer when a
comparison could only check part of the result.

## See what changed

1. After a single lookup, choose **Changes** on the toolbar or
   **Tools → Changes Since Snapshot…**.
2. If you need a baseline, give the result an optional label and choose
   **Save Active Result**. Whodis only saves a snapshot when you ask.
3. After your next lookup, open **Changes** again. Whodis selects the newest
   snapshot matching the target, operation and lookup settings. You can
   select an older snapshot by date or label.

Review registration, DNS, certificate and service changes side by side.
**Copy change summary** copies the outcome and counts by section. It leaves
out names, labels, paths, before and after values, and provider messages.

If the active result expires, close the dialog and choose **Run Again** to
start a new lookup with your current settings.

## Understand incomplete comparisons

- CLI text, Markdown and desktop results reserve “No material changes” for
  complete comparisons. If a provider fails, Whodis still shows confirmed
  changes in the sections it could compare.
- Different targets or lookup settings produce a “Not comparable” message.
- CLI JSON and exit codes remain compatible. A confirmed change returns
  `5`, including when another section is incomplete. An inconclusive
  comparison with no confirmed changes returns `6`.

## Desktop and packages

- Nuski v0.4.0 keeps the Desktop interface and Compact buttons as defaults.
- Linux packaging validates AppStream metadata and screenshot files offline.
  Startup checks wait for the first nonblank X11 frame.
- Existing snapshots need no migration. Report Schema v6 and Desktop Engine
  Protocol v6 remain in use. The new desktop action requires a helper that
  advertises the active comparison capability.
- Desktop packages remain unsigned. The release includes SHA-256 checksums,
  software bills of materials and GitHub build attestations.
