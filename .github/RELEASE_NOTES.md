<!-- Update this heading and body before each stable release. The release
workflow uses this file only when the heading matches the tag. -->
# Whodis v2.8.0

Whodis can now show you what a lookup would do before you run it. The
desktop app also adds appearance settings and prebuilt Arch and Artix packages.

## Preview a lookup

- Add `--dry-run` to a CLI lookup or open **Privacy preview** in the main or
  batch window. The preview lists possible service contacts, optional
  providers, local storage, and any reason a snapshot cannot be saved.
- Try `whodis inspect example.com --dry-run --save`. The plan goes to
  standard output without running the lookup or writing the snapshot.
  Add `--json` for scripts or `--redact` to hide public endpoint names.
- CLI and desktop lookups use cached cloud ranges. Refresh them explicitly
  in **Advanced** or with `whodis data refresh cloud-ranges`.

## Customize the desktop

Open **View → Appearance…** or press **Ctrl+K** and search for **Appearance**.
Nuski v0.3.0 offers six interface styles, seven button styles, three densities,
and System, Light, and Dark colors. New profiles use the Desktop interface,
Compact buttons, Standard density, and the system color scheme.

Changes preview across open windows. Choose **Save** to keep them or press
**Esc** to undo the preview. **Restore defaults** brings back the starting look.

## Exports and saved results

- The CLI, bundles, and desktop use a shared redaction policy for raw
  responses, contact fields, private resolver endpoints, and sensitive URL
  components. Review the remaining public names and records before sharing.
- The desktop keeps displayed results readable when the helper drops cached
  data. Run the lookup again to export or retry after expiry. The helper
  retains results for up to 30 minutes and may evict them earlier to stay
  within its memory and item limits.

## Packages and compatibility

- Arch and Artix users can install the desktop app from the x86_64 or
  aarch64 `.pkg.tar.zst` packages. Each includes the private lookup engine.
- Go callers can use `Request.Permissions()`, `audit.ValidateSnapshotRequest`,
  and `whodis.RedactForExport` to inspect a request, check snapshot eligibility,
  and create a redacted copy with explicit error handling.
- Report Schema v6 and Desktop Engine Protocol v6 remain in use. Older helpers
  can negotiate v5. The desktop hides preview controls when unsupported.
